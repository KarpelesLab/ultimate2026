//! SPEC §2.2–§2.7: THash, KMAC256, TKDF, TMAC, TStream and the DEM record layer.

use purecrypto::cipher::{Aes256, BlockCipher, Camellia256, Ctr, XChaCha20};
use purecrypto::hash::{Blake3, Digest, Hmac, Kmac256, Sha3_512, Sha512, XofReader};

use crate::encoding::{Put, Reader, ct_eq, xor_into};
use crate::error::{Error, Result};

/// Maximum TKDF output length (255 HKDF-SHA-512 blocks).
pub const TKDF_MAX: usize = 16320;
/// BLAKE3 derive_key context of TKDF.
pub const BLAKE3_TKDF_CONTEXT: &str = "ultimate2026 2026-12-03 TKDF v1";
pub const TMAC_KEY_LEN: usize = 128;
pub const TMAC_TAG_LEN: usize = 96;
pub const TSTREAM_KEY_LEN: usize = 128;
/// Largest plaintext per TStream chunk index.
pub const MAX_CHUNK: usize = 1 << 24;
pub const THASH_LEN: usize = 192;

// ------------------------------------------------------------------ §2.2 THash

/// Streaming THash: SHA-512 ‖ SHA3-512 ‖ BLAKE3-512.
#[derive(Clone)]
pub struct THasher {
    a: Sha512,
    b: Sha3_512,
    c: Blake3,
}

impl Default for THasher {
    fn default() -> Self {
        Self::new()
    }
}

impl THasher {
    pub fn new() -> Self {
        THasher { a: Sha512::new(), b: Sha3_512::new(), c: Blake3::new() }
    }
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        Digest::update(&mut self.a, data);
        Digest::update(&mut self.b, data);
        self.c.update(data);
        self
    }
    pub fn finalize(self) -> [u8; THASH_LEN] {
        let mut out = [0u8; THASH_LEN];
        out[..64].copy_from_slice(Digest::finalize(self.a).as_ref());
        out[64..128].copy_from_slice(Digest::finalize(self.b).as_ref());
        self.c.finalize_xof().read(&mut out[128..]);
        out
    }
}

/// `THash(x)`, 192 bytes.
pub fn thash(x: &[u8]) -> [u8; THASH_LEN] {
    let mut h = THasher::new();
    h.update(x);
    h.finalize()
}

/// THash of the concatenation of `parts`.
pub fn thash_parts(parts: &[&[u8]]) -> [u8; THASH_LEN] {
    let mut h = THasher::new();
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

// ------------------------------------------------------------------ §2.3 KMAC256

/// `KMAC256(K, X, 8·out_len, S)` with a key of any length (including empty).
pub fn kmac256(key: &[u8], data: &[u8], out_len: usize, custom: &[u8]) -> Vec<u8> {
    let mut k = Kmac256::new(key, custom);
    k.update(data);
    let mut out = vec![0u8; out_len];
    k.finalize_into(&mut out);
    out
}

// ------------------------------------------------------------------ §2.4 TKDF

/// HKDF-SHA-512 (RFC 5869).
pub fn hkdf_sha512(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    purecrypto::kdf::hkdf::<Sha512>(salt, ikm, info, &mut out);
    out
}

/// BLAKE3 derive_key with an output of `len` bytes.
pub fn blake3_derive(context: &str, material: &[&[u8]], len: usize) -> Vec<u8> {
    let mut h = Blake3::new_derive_key(context);
    for m in material {
        h.update(m);
    }
    let mut out = vec![0u8; len];
    h.finalize_xof().read(&mut out);
    out
}

/// `TKDF(ikm, label, L)`, `1 ≤ L ≤ 16320`.
pub fn tkdf(ikm: &[u8], label: &[u8], len: usize) -> Vec<u8> {
    assert!((1..=TKDF_MAX).contains(&len), "TKDF length out of range");
    let mut a = hkdf_sha512(b"U26-TKDF-v1", ikm, label, len);
    let b = kmac256(ikm, label, len, b"U26-TKDF-v1");
    let llen = (label.len() as u32).to_be_bytes();
    let c = blake3_derive(BLAKE3_TKDF_CONTEXT, &[&llen, label, ikm], len);
    xor_into(&mut a, &b);
    xor_into(&mut a, &c);
    a
}

/// TKDF with an `ikm` that is the concatenation of `parts`.
pub fn tkdf_parts(parts: &[&[u8]], label: &[u8], len: usize) -> Vec<u8> {
    tkdf(&parts.concat(), label, len)
}

// ------------------------------------------------------------------ §2.5 TMAC

/// `TMAC(K, x)`, 96-byte tag.
pub fn tmac(key: &[u8], x: &[u8]) -> [u8; TMAC_TAG_LEN] {
    tmac_parts(key, &[x])
}

/// TMAC over the concatenation of `parts`.
pub fn tmac_parts(key: &[u8], parts: &[&[u8]]) -> [u8; TMAC_TAG_LEN] {
    assert_eq!(key.len(), TMAC_KEY_LEN, "TMAC key must be 128 bytes");
    let (k_h, rest) = key.split_at(64);
    let (k_k, k_b) = rest.split_at(32);
    let mut out = [0u8; TMAC_TAG_LEN];

    let mut h = Hmac::<Sha512>::new(k_h);
    let mut k = Kmac256::new(k_k, b"U26-TMAC-v1");
    let mut b = Blake3::new_keyed(k_b.try_into().expect("32 bytes"));
    for p in parts {
        h.update(p);
        k.update(p);
        b.update(p);
    }
    out[..32].copy_from_slice(&h.finalize().as_ref()[..32]);
    k.finalize_into(&mut out[32..64]);
    b.finalize_xof().read(&mut out[64..96]);
    out
}

/// Constant-time TMAC verification over all 96 bytes.
pub fn tmac_verify(key: &[u8], x: &[u8], tag: &[u8]) -> bool {
    ct_eq(&tmac(key, x), tag)
}

// ------------------------------------------------------------------ §2.6 TStream

fn ctr_block(iv8: &[u8], i: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(iv8);
    b[8..12].copy_from_slice(&i.to_be_bytes());
    b
}

/// XORs `TStream(K, i, len(buf))` into `buf`.
pub fn tstream_xor(key: &[u8], i: u32, buf: &mut [u8]) -> Result<()> {
    if key.len() != TSTREAM_KEY_LEN {
        return Err(Error::param("TStream key must be 128 bytes"));
    }
    if buf.len() > MAX_CHUNK {
        return Err(Error::param("TStream chunk larger than 2^24 bytes"));
    }
    if buf.is_empty() {
        return Ok(());
    }
    let ka: &[u8; 32] = key[0..32].try_into().unwrap();
    let kc: &[u8; 32] = key[32..64].try_into().unwrap();
    let kx: &[u8; 32] = key[64..96].try_into().unwrap();
    let (iva, ivc, nx) = (&key[96..104], &key[104..112], &key[112..128]);

    Ctr::new(Aes256::new(ka), &ctr_block(iva, i)).apply_keystream(buf);
    Ctr::new(Camellia256::new(kc), &ctr_block(ivc, i)).apply_keystream(buf);
    let mut nonce = [0u8; 24];
    nonce[..16].copy_from_slice(nx);
    nonce[16..].copy_from_slice(&(i as u64).to_be_bytes());
    XChaCha20::new(kx)
        .apply_keystream(&nonce, 0, buf)
        .map_err(|_| Error::param("XChaCha20 counter overflow"))?;
    Ok(())
}

/// `TStream(K, i, n)`.
pub fn tstream(key: &[u8], i: u32, n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    tstream_xor(key, i, &mut v)?;
    Ok(v)
}

// Silence "unused trait" if BlockCipher is only needed for bounds.
#[allow(dead_code)]
fn _bc<C: BlockCipher>() {}

// ------------------------------------------------------------------ §2.7 DEM

/// `(K_enc, K_mac)` of `DEMKeys(secret, label, binding)`.
#[derive(Clone)]
pub struct DemKeys {
    pub k_enc: Vec<u8>,
    pub k_mac: Vec<u8>,
}

impl DemKeys {
    /// `DEMKeys(secret, label, binding) = TKDF(secret, label || binding, 256)`.
    pub fn derive(secret: &[u8], label: &[u8], binding: &[u8]) -> Self {
        let k = tkdf(secret, &[label, binding].concat(), 256);
        Self::from_256(&k)
    }
    /// Splits a 256-byte key into `K_enc = [0:128]`, `K_mac = [128:256]`.
    pub fn from_256(k: &[u8]) -> Self {
        assert_eq!(k.len(), 256);
        DemKeys { k_enc: k[..128].to_vec(), k_mac: k[128..].to_vec() }
    }
}

fn dem_tag_parts(binding: &[u8], aad_hash: &[u8], i: u32, fin: u8, c: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(10 + binding.len() + 192 + 9 + c.len());
    v.put(b"U26-DEM-v1");
    v.put(binding);
    v.put(aad_hash);
    v.put_u32(i);
    v.put_u8(fin);
    v.put_lbytes(c);
    v
}

/// `DEMSeal(K_enc, K_mac, binding, aad, i, final, p)`.
pub fn dem_seal(keys: &DemKeys, binding: &[u8], aad: &[u8], i: u32, fin: bool, p: &[u8]) -> Result<Vec<u8>> {
    dem_seal_h(keys, binding, &thash(aad), i, fin, p)
}

/// DEMSeal with a precomputed `THash(aad)`.
pub fn dem_seal_h(keys: &DemKeys, binding: &[u8], aad_hash: &[u8], i: u32, fin: bool, p: &[u8]) -> Result<Vec<u8>> {
    let mut c = p.to_vec();
    tstream_xor(&keys.k_enc, i, &mut c)?;
    let tag = tmac(&keys.k_mac, &dem_tag_parts(binding, aad_hash, i, fin as u8, &c));
    let mut out = Vec::with_capacity(1 + 4 + c.len() + TMAC_TAG_LEN);
    out.put_u8(fin as u8);
    out.put_lbytes(&c);
    out.put(&tag);
    Ok(out)
}

/// One parsed DEM record.
pub struct DemRecord<'a> {
    pub fin: bool,
    pub c: &'a [u8],
    pub tag: &'a [u8],
}

/// Parses one record (`u8(final) || bytes(c) || tag`) from `r`.
pub fn dem_parse<'a>(r: &mut Reader<'a>) -> Result<DemRecord<'a>> {
    let f = r.u8()?;
    if f > 1 {
        return Err(Error::decode("bad DEM final flag"));
    }
    let c = r.lbytes()?;
    if c.len() > MAX_CHUNK {
        return Err(Error::decode("DEM chunk too large"));
    }
    let tag = r.take(TMAC_TAG_LEN)?;
    Ok(DemRecord { fin: f == 1, c, tag })
}

/// Verifies and decrypts one record at index `i`. Nothing is released before
/// the tag verifies.
pub fn dem_open(keys: &DemKeys, binding: &[u8], aad_hash: &[u8], i: u32, rec: &DemRecord<'_>) -> Result<Vec<u8>> {
    let want = tmac(&keys.k_mac, &dem_tag_parts(binding, aad_hash, i, rec.fin as u8, rec.c));
    if !ct_eq(&want, rec.tag) {
        return Err(Error::crypto(format!("chunk {i}: authentication failed")));
    }
    let mut p = rec.c.to_vec();
    tstream_xor(&keys.k_enc, i, &mut p)?;
    Ok(p)
}

/// Opens a record that must be the single, final record (index 0) of its stream.
pub fn dem_open_single(keys: &DemKeys, binding: &[u8], aad: &[u8], record: &[u8]) -> Result<Vec<u8>> {
    let mut r = Reader::new(record);
    let rec = dem_parse(&mut r)?;
    r.end()?;
    if !rec.fin {
        return Err(Error::decode("expected a single final record"));
    }
    dem_open(keys, binding, &thash(aad), 0, &rec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tstream_xor_roundtrip() {
        let key = [7u8; 128];
        let mut buf = vec![0x55u8; 1000];
        tstream_xor(&key, 3, &mut buf).unwrap();
        tstream_xor(&key, 3, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x55));
    }

    #[test]
    fn dem_roundtrip_and_tamper() {
        let k = DemKeys::derive(b"secret", b"label", b"binding");
        let rec = dem_seal(&k, b"binding", b"aad", 0, true, b"hello").unwrap();
        assert_eq!(dem_open_single(&k, b"binding", b"aad", &rec).unwrap(), b"hello");
        assert!(dem_open_single(&k, b"binding", b"aaX", &rec).is_err());
        let mut bad = rec.clone();
        bad[6] ^= 1;
        assert!(dem_open_single(&k, b"binding", b"aad", &bad).is_err());
    }
}
