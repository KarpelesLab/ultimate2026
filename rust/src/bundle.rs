//! SPEC §8.1: key bundles (a signing key certifying a KEM key and a NIKE key).
//!
//! The library has no clock (it must run in WebAssembly): callers pass `now`.

use std::collections::HashSet;

use crate::components::{Kind, PROFILE_KEM_MAX, PROFILE_NIKE_MAX, PROFILE_SIG_MAX};
use crate::encoding::{Put, Reader, header, lbytes, obj};
use crate::error::{Error, Result};
use crate::keys::{PrivateKey, PublicKey, fpr};
use crate::sig;
use crate::sym::THASH_LEN;

pub const BUNDLE_CTX: &[u8] = b"U26-bundle-v1";
pub const CLOCK_SKEW: u64 = 300;

/// A decoded key bundle.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub sig_pk: PublicKey,
    pub kem_pk: PublicKey,
    pub nike_pk: PublicKey,
    pub created: u64,
    pub expires: u64,
    pub user_id: String,
    pub signature: Vec<u8>,
    /// The bundle's exact bytes.
    pub raw: Vec<u8>,
    body_len: usize,
}

fn body(sig_pk: &PublicKey, kem_pk: &PublicKey, nike_pk: &PublicKey, created: u64, expires: u64, uid: &str) -> Vec<u8> {
    let mut b = header(obj::BUNDLE);
    b.put_lbytes(&sig_pk.encode());
    b.put_lbytes(&kem_pk.encode());
    b.put_lbytes(&nike_pk.encode());
    b.put_u64(created);
    b.put_u64(expires);
    b.put_lbytes(uid.as_bytes());
    b
}

impl Bundle {
    pub fn fingerprint(&self) -> [u8; THASH_LEN] {
        fpr(&self.raw)
    }

    /// Creates and self-signs a bundle.
    pub fn create(
        sig_sk: &PrivateKey,
        kem_pk: &PublicKey,
        nike_pk: &PublicKey,
        user_id: &str,
        created: u64,
        expires: u64,
    ) -> Result<Bundle> {
        if sig_sk.profile() != PROFILE_SIG_MAX || kem_pk.profile != PROFILE_KEM_MAX || nike_pk.profile != PROFILE_NIKE_MAX
        {
            return Err(Error::param("bundle keys must use the SIG-MAX, KEM-MAX and NIKE-MAX profiles"));
        }
        let b = body(&sig_sk.public, kem_pk, nike_pk, created, expires, user_id);
        let s = sig::sign(sig_sk, &b, BUNDLE_CTX)?;
        let mut raw = b.clone();
        raw.extend_from_slice(&lbytes(&s));
        Ok(Bundle {
            sig_pk: sig_sk.public.clone(),
            kem_pk: kem_pk.clone(),
            nike_pk: nike_pk.clone(),
            created,
            expires,
            user_id: user_id.to_string(),
            signature: s,
            body_len: b.len(),
            raw,
        })
    }

    /// Structural decoding only (no signature, time or key validation).
    pub fn decode_unvalidated(data: &[u8]) -> Result<Bundle> {
        let mut r = Reader::new(data);
        r.header(obj::BUNDLE)?;
        let sig_pk = PublicKey::decode_unvalidated(r.lbytes()?, Some(Kind::Sig))?;
        let kem_pk = PublicKey::decode_unvalidated(r.lbytes()?, Some(Kind::Kem))?;
        let nike_pk = PublicKey::decode_unvalidated(r.lbytes()?, Some(Kind::Nike))?;
        let created = r.u64()?;
        let expires = r.u64()?;
        let user_id = String::from_utf8(r.lbytes()?.to_vec()).map_err(|_| Error::decode("user id is not UTF-8"))?;
        let body_len = r.pos();
        let signature = r.lbytes()?.to_vec();
        r.end()?;
        Ok(Bundle { sig_pk, kem_pk, nike_pk, created, expires, user_id, signature, raw: data.to_vec(), body_len })
    }

    /// Decodes and fully validates a bundle at time `now` (SPEC §8.1).
    pub fn decode(data: &[u8], now: u64) -> Result<Bundle> {
        let b = Self::decode_unvalidated(data)?;
        b.validate(now)?;
        Ok(b)
    }

    /// Every SPEC §8.1 rule. Errors other than `Decode`/`Unsupported` are `Crypto`.
    pub fn validate(&self, now: u64) -> Result<()> {
        if (self.sig_pk.profile, self.kem_pk.profile, self.nike_pk.profile)
            != (PROFILE_SIG_MAX, PROFILE_KEM_MAX, PROFILE_NIKE_MAX)
        {
            return Err(Error::crypto("bundle keys must use the MAX profiles"));
        }
        // Cheap checks first.
        if self.created > now.saturating_add(CLOCK_SKEW) {
            return Err(Error::crypto("bundle created in the future"));
        }
        if self.expires != 0 && self.expires < now {
            return Err(Error::crypto("bundle expired"));
        }
        let mut seen = HashSet::new();
        for pk in [&self.sig_pk, &self.kem_pk, &self.nike_pk] {
            for (_, v) in &pk.parts {
                if !seen.insert(v.as_slice()) {
                    return Err(Error::crypto("component key material reused across keys"));
                }
            }
        }
        crate::components::require_supported(PROFILE_SIG_MAX)?;
        match sig::verify(&self.sig_pk, &self.raw[..self.body_len], &self.signature, BUNDLE_CTX) {
            Ok(true) => {}
            Ok(false) => return Err(Error::crypto("bundle self-signature is invalid")),
            Err(e) => return Err(e),
        }
        for pk in [&self.sig_pk, &self.kem_pk, &self.nike_pk] {
            pk.validate().map_err(|e| match e {
                Error::Unsupported(a) => Error::Unsupported(a),
                e => Error::crypto(format!("bundle key rejected: {e}")),
            })?;
        }
        Ok(())
    }
}
