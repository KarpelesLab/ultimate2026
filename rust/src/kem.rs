//! SPEC §6.2 / §6.3: U26-KEM composite encapsulation with implicit rejection.

use crate::components::{self, Kind};
use crate::encoding::{Put, Reader};
use crate::error::{Error, Result};
use crate::keys::{PrivateKey, PublicKey};
use crate::sym::tkdf;

/// Per-component `(alg, ct_i, ss_i)`.
pub type Item = (u16, Vec<u8>, Vec<u8>);

/// `MS = TKDF(T, "U26-KEM-v1 combine", 64)`.
pub fn combine(profile: u16, pk_fpr: &[u8], items: &[Item]) -> Vec<u8> {
    let mut t = Vec::new();
    t.put(b"U26-KEM-v1");
    t.put_u16(profile);
    t.put(pk_fpr);
    for (a, ct, ss) in items {
        t.put_u16(*a);
        t.put_lbytes(ct);
        t.put_lbytes(ss);
    }
    tkdf(&t, b"U26-KEM-v1 combine", 64)
}

/// `CT = u16(n) || n × (u16(alg) || bytes(ct_i))`.
pub fn encode_ct(parts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut v = Vec::new();
    crate::keys::encode_components(&mut v, parts);
    v
}

/// Parses a composite CT for `profile` from `r`, checking exact component lengths.
pub fn parse_ct(r: &mut Reader<'_>, profile: u16) -> Result<Vec<(u16, Vec<u8>)>> {
    let parts = crate::keys::parse_components(r, profile)?;
    for (a, ct) in &parts {
        let want = components::kem(*a).expect("registered").info().out_len;
        if ct.len() != want {
            return Err(Error::decode(format!("KEM ciphertext component 0x{a:04x} has the wrong length")));
        }
    }
    Ok(parts)
}

/// Returns `(CT, MS, items)`.
pub fn encaps_parts(pk: &PublicKey) -> Result<(Vec<u8>, Vec<u8>, Vec<Item>)> {
    if pk.kind() != Kind::Kem {
        return Err(Error::param("not a KEM public key"));
    }
    components::require_supported(pk.profile)?;
    let mut items = Vec::with_capacity(pk.parts.len());
    for (a, pk_i) in &pk.parts {
        let (ct, ss) = components::kem(*a).expect("registered").encaps(pk_i)?;
        items.push((*a, ct, ss));
    }
    let ms = combine(pk.profile, &pk.fingerprint(), &items);
    let ct = encode_ct(&items.iter().map(|(a, c, _)| (*a, c.clone())).collect::<Vec<_>>());
    Ok((ct, ms, items))
}

/// `Encap(PK)` → `(CT, MS)`.
pub fn encaps(pk: &PublicKey) -> Result<(Vec<u8>, Vec<u8>)> {
    let (ct, ms, _) = encaps_parts(pk)?;
    Ok((ct, ms))
}

/// `TKDF(SK.secret, "U26-KEM-v1 implicit-reject" || u16(alg) || ct_i, len)`.
pub fn implicit_reject(sk: &PrivateKey, alg: u16, ct_i: &[u8], len: usize) -> Vec<u8> {
    let mut label = Vec::with_capacity(28 + ct_i.len());
    label.put(b"U26-KEM-v1 implicit-reject");
    label.put_u16(alg);
    label.put(ct_i);
    tkdf(&sk.secret, &label, len)
}

/// Decapsulates an encoded CT. Structural errors are explicit; component
/// failures are absorbed by implicit rejection.
pub fn decaps(sk: &PrivateKey, ct: &[u8]) -> Result<Vec<u8>> {
    let mut r = Reader::new(ct);
    let parts = parse_ct(&mut r, sk.profile())?;
    r.end()?;
    decaps_parts(sk, &parts).map(|(ms, _)| ms)
}

/// Decapsulates parsed CT components; returns `(MS, items)`.
pub fn decaps_parts(sk: &PrivateKey, parts: &[(u16, Vec<u8>)]) -> Result<(Vec<u8>, Vec<Item>)> {
    if sk.kind() != Kind::Kem {
        return Err(Error::param("not a KEM private key"));
    }
    components::require_supported(sk.profile())?;
    if parts.len() != sk.parts.len() {
        return Err(Error::decode("wrong number of KEM ciphertext components"));
    }
    let mut items = Vec::with_capacity(parts.len());
    for ((a, ct_i), (a_sk, sk_i)) in parts.iter().zip(&sk.parts) {
        if a != a_sk {
            return Err(Error::decode("KEM ciphertext component out of order"));
        }
        let c = components::kem(*a).expect("registered");
        if ct_i.len() != c.info().out_len {
            return Err(Error::decode("KEM ciphertext component has the wrong length"));
        }
        // Every component is always run.
        let ss = match c.decaps(sk_i, ct_i)? {
            Some(ss) => ss,
            None => implicit_reject(sk, *a, ct_i, c.info().ss_len),
        };
        items.push((*a, ct_i.clone(), ss));
    }
    let ms = combine(sk.profile(), &sk.public.fingerprint(), &items);
    Ok((ms, items))
}
