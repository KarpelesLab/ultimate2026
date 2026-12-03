//! SPEC §5: U26-SIG composite AND-signatures.

use crate::components::{self, Kind};
use crate::encoding::{Put, Reader, header, obj};
use crate::error::{Error, Result};
use crate::keys::{PrivateKey, PublicKey, encode_components, parse_components};
use crate::rng::random;
use crate::sym::{THASH_LEN, THasher, tkdf};

const DOMAIN: &[u8] = b"U26-SIG-v1";

/// `μ = THash("U26-SIG-v1 msg" || R || m)`, streaming.
pub struct MessageDigest(THasher);

impl MessageDigest {
    pub fn new(r: &[u8]) -> Self {
        let mut h = THasher::new();
        h.update(b"U26-SIG-v1 msg");
        h.update(r);
        MessageDigest(h)
    }
    pub fn update(&mut self, m: &[u8]) {
        self.0.update(m);
    }
    pub fn finalize(self) -> [u8; THASH_LEN] {
        self.0.finalize()
    }
}

/// `μ` of a whole message.
pub fn message_digest(r: &[u8], m: &[u8]) -> [u8; THASH_LEN] {
    let mut d = MessageDigest::new(r);
    d.update(m);
    d.finalize()
}

/// `M' = "U26-SIG-v1" || u16(profile) || fpr(PK) || u8(len(ctx)) || ctx || R || μ`.
pub fn m_prime(profile: u16, pk_fpr: &[u8], ctx: &[u8], r: &[u8], mu: &[u8]) -> Result<Vec<u8>> {
    if ctx.len() > 255 {
        return Err(Error::param("ctx must be at most 255 bytes"));
    }
    let mut v = Vec::with_capacity(10 + 2 + 192 + 1 + ctx.len() + 64 + 192);
    v.put(DOMAIN);
    v.put_u16(profile);
    v.put(pk_fpr);
    v.put_u8(ctx.len() as u8);
    v.put(ctx);
    v.put(r);
    v.put(mu);
    Ok(v)
}

/// `input_i = "U26-SIG-v1/" || u16(alg_id) || M'`.
pub fn component_input(alg: u16, mp: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(13 + mp.len());
    v.put(b"U26-SIG-v1/");
    v.put_u16(alg);
    v.put(mp);
    v
}

/// A decoded signature object (type 0x05).
#[derive(Clone, Debug)]
pub struct Signature {
    pub profile: u16,
    pub pk_fpr: [u8; THASH_LEN],
    pub r: [u8; 64],
    pub parts: Vec<(u16, Vec<u8>)>,
}

impl Signature {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = header(obj::SIGNATURE);
        out.put_u16(self.profile);
        out.put(&self.pk_fpr);
        out.put(&self.r);
        encode_components(&mut out, &self.parts);
        out
    }

    /// Canonical parsing, including the exact component signature lengths.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut rd = Reader::new(data);
        rd.header(obj::SIGNATURE)?;
        let profile = rd.u16()?;
        match components::profile(profile) {
            Some((Kind::Sig, _)) => {}
            _ => return Err(Error::decode("not a signature profile")),
        }
        let pk_fpr = rd.take_array()?;
        let r = rd.take_array()?;
        let parts = parse_components(&mut rd, profile)?;
        rd.end()?;
        for (a, s) in &parts {
            let want = components::info(*a).expect("registered").out_len;
            if s.len() != want {
                return Err(Error::decode(format!("component 0x{a:04x}: signature has the wrong length")));
            }
        }
        Ok(Signature { profile, pk_fpr, r, parts })
    }
}

/// Signs `message` with context `ctx`. Returns the encoded signature.
pub fn sign(sk: &PrivateKey, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    let r: [u8; 64] = tkdf(&[&sk.secret[..], &random(64)].concat(), b"U26-SIG-v1 randomizer", 64)
        .try_into()
        .unwrap();
    let mu = message_digest(&r, message);
    sign_digest(sk, &r, &mu, ctx)
}

/// Signs a precomputed `μ` (computed with the given `R`).
pub fn sign_digest(sk: &PrivateKey, r: &[u8; 64], mu: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    if sk.kind() != Kind::Sig {
        return Err(Error::param("not a signing key"));
    }
    components::require_supported(sk.profile())?;
    let pk_fpr = sk.public.fingerprint();
    let mp = m_prime(sk.profile(), &pk_fpr, ctx, r, mu)?;
    let mut parts = Vec::with_capacity(sk.parts.len());
    for (alg, sk_i) in &sk.parts {
        let c = components::sig(*alg).expect("registered");
        let pk_i = sk.public.component(*alg).ok_or_else(|| Error::decode("component mismatch"))?;
        let input = component_input(*alg, &mp);
        let mut done = None;
        let mut last_err = None;
        for _ in 0..4 {
            // first attempt + up to 3 retries (SPEC §5.2)
            match c.sign(sk_i, &input) {
                Ok(s) => {
                    if c.verify(pk_i, &input, &s)? {
                        done = Some(s);
                        break;
                    }
                }
                Err(e @ Error::Unsupported(_)) => return Err(e),
                Err(e) => last_err = Some(e),
            }
        }
        match done {
            Some(s) => parts.push((*alg, s)),
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    Error::comp(*alg, "produced no verifiable signature after 4 attempts")
                }));
            }
        }
    }
    Ok(Signature { profile: sk.profile(), pk_fpr, r: *r, parts }.encode())
}

/// Detailed verification outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    Invalid(String),
}

/// Strict AND verification of an encoded signature.
///
/// Returns `Ok(true)` / `Ok(false)`, or `Err(Unsupported)` when the profile
/// contains a component this build cannot verify (no verdict is possible).
pub fn verify(pk: &PublicKey, message: &[u8], signature: &[u8], ctx: &[u8]) -> Result<bool> {
    Ok(verify_explain(pk, message, signature, ctx)? == Verdict::Valid)
}

/// As [`verify`], with the reason for rejection.
pub fn verify_explain(pk: &PublicKey, message: &[u8], signature: &[u8], ctx: &[u8]) -> Result<Verdict> {
    let sig = match Signature::decode(signature) {
        Ok(s) => s,
        Err(e) => return Ok(Verdict::Invalid(format!("{e}"))),
    };
    let mu = message_digest(&sig.r, message);
    verify_parsed(pk, &sig, &mu, ctx)
}

/// Verifies a parsed signature against a precomputed `μ`.
pub fn verify_parsed(pk: &PublicKey, sig: &Signature, mu: &[u8], ctx: &[u8]) -> Result<Verdict> {
    if pk.kind() != Kind::Sig {
        return Err(Error::param("not a signature public key"));
    }
    if sig.profile != pk.profile || sig.pk_fpr != pk.fingerprint() {
        return Ok(Verdict::Invalid("signature is not bound to this public key".into()));
    }
    if ctx.len() > 255 {
        return Ok(Verdict::Invalid("ctx longer than 255 bytes".into()));
    }
    components::require_supported(pk.profile)?;
    let mp = m_prime(pk.profile, &sig.pk_fpr, ctx, &sig.r, mu)?;
    for ((alg, s), (alg_pk, pk_i)) in sig.parts.iter().zip(&pk.parts) {
        if alg != alg_pk {
            return Ok(Verdict::Invalid("component list mismatch".into()));
        }
        let c = components::sig(*alg).expect("registered");
        if !c.verify(pk_i, &component_input(*alg, &mp), s)? {
            return Ok(Verdict::Invalid(format!("component {} failed", c.info().name)));
        }
    }
    Ok(Verdict::Valid)
}
