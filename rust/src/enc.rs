//! SPEC §6.4: U26-ENC multi-recipient encryption, anonymous recipients,
//! chunking, and signed-and-encrypted messages.

use crate::components::{Kind, PROFILE_KEM_MAX};
use crate::encoding::{Put, Reader, header, obj, xor_into};
use crate::error::{Error, Result};
use crate::kem;
use crate::keys::{PrivateKey, PublicKey};
use crate::rng::random;
use crate::sig;
use crate::sym::{DemKeys, TMAC_TAG_LEN, dem_open, dem_parse, dem_seal_h, thash, tkdf, tmac, tmac_verify};

pub const DEM_SUITE: u8 = 0x01;
pub const DEFAULT_CHUNK: u32 = 1 << 20;
pub const ZERO_FPR: [u8; 192] = [0u8; 192];
pub const SIGNCRYPT_CTX: &[u8] = b"U26-signcrypt-v1";

/// One recipient entry of the header.
#[derive(Clone, Debug)]
pub struct Recipient {
    pub fpr: [u8; 192],
    pub ct: Vec<(u16, Vec<u8>)>,
    pub wrapped_cek: [u8; 64],
    pub wrap_tag: [u8; TMAC_TAG_LEN],
}

/// Parsed EncMessage header.
#[derive(Clone, Debug)]
pub struct EncHeader {
    pub profile: u16,
    pub chunk_size: u32,
    pub nonce: [u8; 32],
    pub recipients: Vec<Recipient>,
    /// Length of `HeaderBytes`.
    pub len: usize,
}

fn chunk_size_ok(c: u32) -> bool {
    c.is_power_of_two() && ((1 << 16)..=(1 << 24)).contains(&c)
}

fn wrap_keys(ms: &[u8], j: u16) -> Vec<u8> {
    let mut label = b"U26-ENC-v1 wrap".to_vec();
    label.put_u16(j);
    tkdf(ms, &label, 192)
}

fn wrap_input(j: u16, wrapped: &[u8]) -> Vec<u8> {
    let mut v = b"U26-ENC-v1 wrap".to_vec();
    v.put_u16(j);
    v.put(wrapped);
    v
}

/// Encrypts `m` to every recipient in order. `anonymous[j]` hides recipient j.
pub fn encrypt(recipients: &[PublicKey], m: &[u8], aad: &[u8], chunk_size: u32, anonymous: &[bool]) -> Result<Vec<u8>> {
    if recipients.is_empty() {
        return Err(Error::param("at least one recipient required"));
    }
    if recipients.len() > u16::MAX as usize {
        return Err(Error::param("too many recipients"));
    }
    if !chunk_size_ok(chunk_size) {
        return Err(Error::param("chunk_size must be a power of two in [2^16, 2^24]"));
    }
    if !anonymous.is_empty() && anonymous.len() != recipients.len() {
        return Err(Error::param("anonymous flags do not match the recipients"));
    }
    for pk in recipients {
        if pk.kind() != Kind::Kem || pk.profile != PROFILE_KEM_MAX {
            return Err(Error::param("recipients must be U26-KEM-MAX public keys"));
        }
    }
    let nonce = random(32);
    let cek = tkdf(&[random(64), nonce.clone()].concat(), b"U26-ENC-v1 cek", 64);
    let mut head = header(obj::ENC_MSG);
    head.put_u16(PROFILE_KEM_MAX);
    head.put_u8(DEM_SUITE);
    head.put_u32(chunk_size);
    head.put(&nonce);
    head.put_u16(recipients.len() as u16);
    for (j, pk) in recipients.iter().enumerate() {
        let (ct, ms) = kem::encaps(pk)?;
        let w = wrap_keys(&ms, j as u16);
        let mut wrapped = cek.clone();
        xor_into(&mut wrapped, &w[..64]);
        let anon = anonymous.get(j).copied().unwrap_or(false);
        head.put(&if anon { ZERO_FPR } else { pk.fingerprint() });
        head.put(&ct);
        head.put(&wrapped);
        head.put(&tmac(&w[64..], &wrap_input(j as u16, &wrapped)));
    }
    let h = thash(&head);
    let keys = DemKeys::derive(&cek, b"U26-ENC-v1 dem", &h);
    let aad_hash = thash(aad);
    let mut out = head;
    let cs = chunk_size as usize;
    let n_chunks = if m.is_empty() { 1 } else { m.len().div_ceil(cs) };
    if n_chunks as u64 > (1u64 << 32) {
        return Err(Error::param("message too long"));
    }
    for i in 0..n_chunks {
        let chunk = &m[(i * cs).min(m.len())..((i + 1) * cs).min(m.len())];
        out.extend_from_slice(&dem_seal_h(&keys, &h, &aad_hash, i as u32, i + 1 == n_chunks, chunk)?);
    }
    Ok(out)
}

/// Parses the header of an EncMessage.
pub fn parse_header(data: &[u8]) -> Result<EncHeader> {
    let mut r = Reader::new(data);
    r.header(obj::ENC_MSG)?;
    let profile = r.u16()?;
    if profile != PROFILE_KEM_MAX {
        return Err(Error::decode("unsupported KEM profile for U26-ENC"));
    }
    if r.u8()? != DEM_SUITE {
        return Err(Error::decode("unsupported DEM suite"));
    }
    let chunk_size = r.u32()?;
    if !chunk_size_ok(chunk_size) {
        return Err(Error::decode("bad chunk size"));
    }
    let nonce = r.take_array()?;
    let n = r.u16()?;
    if n == 0 {
        return Err(Error::decode("no recipients"));
    }
    let mut recipients = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let fpr = r.take_array()?;
        let ct = kem::parse_ct(&mut r, profile)?;
        let wrapped_cek = r.take_array()?;
        let wrap_tag = r.take_array()?;
        recipients.push(Recipient { fpr, ct, wrapped_cek, wrap_tag });
    }
    Ok(EncHeader { profile, chunk_size, nonce, recipients, len: r.pos() })
}

/// Decrypts with the recipient's KEM private key.
pub fn decrypt(sk: &PrivateKey, data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let hdr = parse_header(data)?;
    if sk.profile() != hdr.profile {
        return Err(Error::crypto("key profile does not match the message"));
    }
    let me = sk.public.fingerprint();
    let candidates = hdr
        .recipients
        .iter()
        .enumerate()
        .filter(|(_, rc)| rc.fpr == me)
        .chain(hdr.recipients.iter().enumerate().filter(|(_, rc)| rc.fpr == ZERO_FPR));
    let mut cek = None;
    for (j, rc) in candidates {
        let (ms, _) = kem::decaps_parts(sk, &rc.ct)?;
        if let Some(c) = unwrap_cek(&ms, j as u16, rc) {
            cek = Some(c);
            break;
        }
    }
    let cek = cek.ok_or_else(|| Error::crypto("no recipient entry could be opened with this key"))?;
    open_payload(data, &hdr, &cek, aad)
}

/// Checks entry `j`'s wrap tag under master secret `ms`; returns the CEK.
pub fn unwrap_cek(ms: &[u8], j: u16, rc: &Recipient) -> Option<Vec<u8>> {
    let w = wrap_keys(ms, j);
    if tmac_verify(&w[64..], &wrap_input(j, &rc.wrapped_cek), &rc.wrap_tag) {
        let mut c = rc.wrapped_cek.to_vec();
        xor_into(&mut c, &w[..64]);
        Some(c)
    } else {
        None
    }
}

/// Opens the chunk stream of an EncMessage with a known CEK.
pub fn open_payload(data: &[u8], hdr: &EncHeader, cek: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let h = thash(&data[..hdr.len]);
    let keys = DemKeys::derive(cek, b"U26-ENC-v1 dem", &h);
    let aad_hash = thash(aad);
    let mut r = Reader::new(&data[hdr.len..]);
    let mut out = Vec::new();
    let mut i: u64 = 0;
    loop {
        if r.remaining() == 0 {
            return Err(Error::crypto("truncated: stream ended without a final chunk"));
        }
        if i >= 1 << 32 {
            return Err(Error::crypto("too many chunks"));
        }
        let rec = dem_parse(&mut r).map_err(|e| Error::crypto(format!("{e}")))?;
        let cs = hdr.chunk_size as usize;
        if (!rec.fin && rec.c.len() != cs) || rec.c.len() > cs {
            return Err(Error::crypto("chunk with wrong size"));
        }
        out.extend_from_slice(&dem_open(&keys, &h, &aad_hash, i as u32, &rec)?);
        i += 1;
        if rec.fin {
            break;
        }
    }
    if r.remaining() != 0 {
        return Err(Error::crypto("data after the final chunk"));
    }
    Ok(out)
}

/// Verifies the signature inside a decrypted signcrypted payload.
pub fn verify_signcrypted(inner: &[u8], hdr: &EncHeader, sender: &PublicKey) -> Result<Vec<u8>> {
    let mut r = Reader::new(inner);
    let s = r.lbytes().map_err(|_| Error::crypto("signcrypted payload too short"))?;
    let plaintext = &inner[r.pos()..];
    let mut msg = recipient_digest(hdr.recipients.iter().map(|rc| rc.fpr).collect()).to_vec();
    msg.extend_from_slice(plaintext);
    if !sig::verify(sender, &msg, s, SIGNCRYPT_CTX)? {
        return Err(Error::crypto("sender signature invalid"));
    }
    Ok(plaintext.to_vec())
}

fn recipient_digest(mut fprs: Vec<[u8; 192]>) -> [u8; 192] {
    fprs.sort();
    thash(&fprs.concat())
}

/// Sign-then-encrypt (SPEC §6.4).
pub fn signcrypt(
    sender: &PrivateKey,
    recipients: &[PublicKey],
    plaintext: &[u8],
    aad: &[u8],
    chunk_size: u32,
    anonymous: &[bool],
) -> Result<Vec<u8>> {
    let fprs: Vec<[u8; 192]> = recipients
        .iter()
        .enumerate()
        .map(|(j, pk)| if anonymous.get(j).copied().unwrap_or(false) { ZERO_FPR } else { pk.fingerprint() })
        .collect();
    let mut msg = recipient_digest(fprs).to_vec();
    msg.extend_from_slice(plaintext);
    let s = sig::sign(sender, &msg, SIGNCRYPT_CTX)?;
    let mut inner = crate::encoding::lbytes(&s);
    inner.extend_from_slice(plaintext);
    encrypt(recipients, &inner, aad, chunk_size, anonymous)
}

/// Decrypts, then verifies the sender's signature. Returns the plaintext.
pub fn decrypt_verify(sk: &PrivateKey, data: &[u8], sender: &PublicKey, aad: &[u8]) -> Result<Vec<u8>> {
    let inner = decrypt(sk, data, aad)?;
    let hdr = parse_header(data)?;
    verify_signcrypted(&inner, &hdr, sender)
}
