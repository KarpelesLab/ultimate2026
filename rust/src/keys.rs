//! SPEC §4.1 / §4.2: composite public and private keys, fingerprints.

use crate::components::{self, Comp, Kind};
use crate::encoding::{Put, Reader, header, obj};
use crate::error::{Error, Result};
use crate::rng::random_array;
use crate::sym::{THASH_LEN, thash_parts};

/// `fpr(X) = THash("U26-fpr-v1" || X)`.
pub fn fpr(object: &[u8]) -> [u8; THASH_LEN] {
    thash_parts(&[b"U26-fpr-v1", object])
}

/// Display key id: `hex(SHA3-256(fpr)[0:16])` (humans only).
pub fn display_id(object: &[u8]) -> String {
    let d = purecrypto::hash::sha3_256(&fpr(object));
    crate::encoding::hex(&d[..16])
}

fn pub_type(k: Kind) -> u8 {
    match k {
        Kind::Sig => obj::SIG_PUB,
        Kind::Kem => obj::KEM_PUB,
        Kind::Nike => obj::NIKE_PUB,
    }
}

fn priv_type(k: Kind) -> u8 {
    match k {
        Kind::Sig => obj::SIG_PRIV,
        Kind::Kem => obj::KEM_PRIV,
        Kind::Nike => obj::NIKE_PRIV,
    }
}

fn kind_of_pub(t: u8) -> Option<Kind> {
    match t {
        obj::SIG_PUB => Some(Kind::Sig),
        obj::KEM_PUB => Some(Kind::Kem),
        obj::NIKE_PUB => Some(Kind::Nike),
        _ => None,
    }
}

fn kind_of_priv(t: u8) -> Option<Kind> {
    match t {
        obj::SIG_PRIV => Some(Kind::Sig),
        obj::KEM_PRIV => Some(Kind::Kem),
        obj::NIKE_PRIV => Some(Kind::Nike),
        _ => None,
    }
}

/// Parses `u16(n) || n × (u16(alg) || bytes(v))` against the profile's exact
/// component list.
pub(crate) fn parse_components(r: &mut Reader<'_>, profile: u16) -> Result<Vec<(u16, Vec<u8>)>> {
    let (_, ids) = components::profile(profile).ok_or_else(|| Error::decode("unknown profile"))?;
    let n = r.u16()? as usize;
    if n != ids.len() {
        return Err(Error::decode("wrong number of components for profile"));
    }
    let mut out = Vec::with_capacity(n);
    for &want in ids {
        let alg = r.u16()?;
        if alg != want {
            return Err(Error::decode(format!("component 0x{alg:04x} where 0x{want:04x} was expected")));
        }
        out.push((alg, r.lbytes()?.to_vec()));
    }
    Ok(out)
}

pub(crate) fn encode_components(out: &mut Vec<u8>, parts: &[(u16, Vec<u8>)]) {
    out.put_u16(parts.len() as u16);
    for (a, v) in parts {
        out.put_u16(*a);
        out.put_lbytes(v);
    }
}

/// A composite public key (types 0x01, 0x03, 0x09).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub profile: u16,
    pub parts: Vec<(u16, Vec<u8>)>,
}

impl PublicKey {
    pub fn kind(&self) -> Kind {
        components::profile(self.profile).expect("validated profile").0
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = header(pub_type(self.kind()));
        out.put_u16(self.profile);
        encode_components(&mut out, &self.parts);
        out
    }

    pub fn fingerprint(&self) -> [u8; THASH_LEN] {
        fpr(&self.encode())
    }

    pub fn component(&self, alg: u16) -> Option<&[u8]> {
        self.parts.iter().find(|(a, _)| *a == alg).map(|(_, v)| v.as_slice())
    }

    /// Decodes and validates every component (SPEC §4.1, §10.6).
    pub fn decode(data: &[u8]) -> Result<Self> {
        let pk = Self::decode_unvalidated(data, None)?;
        pk.validate()?;
        Ok(pk)
    }

    /// Decodes a public key of the given kind, validating it.
    pub fn decode_kind(data: &[u8], kind: Kind) -> Result<Self> {
        let pk = Self::decode_unvalidated(data, Some(kind))?;
        pk.validate()?;
        Ok(pk)
    }

    /// Structural decoding only (no per-component validation).
    pub fn decode_unvalidated(data: &[u8], kind: Option<Kind>) -> Result<Self> {
        let mut r = Reader::new(data);
        let t = r.any_header()?;
        let k = kind_of_pub(t).ok_or_else(|| Error::decode("not a public key"))?;
        if kind.is_some_and(|want| want != k) {
            return Err(Error::decode("public key of the wrong kind"));
        }
        let profile = r.u16()?;
        let (pk_kind, _) = components::profile(profile).ok_or_else(|| Error::decode("unknown profile"))?;
        if pk_kind != k {
            return Err(Error::decode("profile does not match object type"));
        }
        let parts = parse_components(&mut r, profile)?;
        r.end()?;
        Ok(PublicKey { profile, parts })
    }

    /// SPEC §10.6: every component passes its public-key validation.
    pub fn validate(&self) -> Result<()> {
        let kind = self.kind();
        for (a, v) in &self.parts {
            Comp::get(kind, *a).check_pk(v)?;
        }
        Ok(())
    }
}

/// A composite private key (types 0x02, 0x04, 0x0A).
#[derive(Clone, Debug)]
pub struct PrivateKey {
    pub public: PublicKey,
    pub secret: [u8; 64],
    pub parts: Vec<(u16, Vec<u8>)>,
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        use purecrypto::zeroize::Zeroize;
        self.secret.zeroize();
        for (_, v) in self.parts.iter_mut() {
            v.zeroize();
        }
    }
}

impl PrivateKey {
    pub fn profile(&self) -> u16 {
        self.public.profile
    }
    pub fn kind(&self) -> Kind {
        self.public.kind()
    }
    pub fn component(&self, alg: u16) -> Option<&[u8]> {
        self.parts.iter().find(|(a, _)| *a == alg).map(|(_, v)| v.as_slice())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = header(priv_type(self.kind()));
        out.put_u16(self.profile());
        out.put_lbytes(&self.public.encode());
        out.put(&self.secret);
        encode_components(&mut out, &self.parts);
        out
    }

    /// Decodes a private key: structure, profile agreement and per-component
    /// private-key length and range checks (SPEC §4.2, §10.6). The embedded
    /// public key is not re-validated (it is our own), and the SHOULD-level
    /// sk/pk consistency round trip is not run (`u26 vectors <dir> keys` does it).
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::decode_kind(data, None)
    }

    pub fn decode_kind(data: &[u8], kind: Option<Kind>) -> Result<Self> {
        let mut r = Reader::new(data);
        let t = r.any_header()?;
        let k = kind_of_priv(t).ok_or_else(|| Error::decode("not a private key"))?;
        if kind.is_some_and(|want| want != k) {
            return Err(Error::decode("private key of the wrong kind"));
        }
        let profile = r.u16()?;
        let public = PublicKey::decode_unvalidated(r.lbytes()?, Some(k))?;
        if public.profile != profile {
            return Err(Error::decode("private key profile does not match its public key"));
        }
        let secret = r.take_array::<64>()?;
        let parts = parse_components(&mut r, profile)?;
        r.end()?;
        for (a, v) in &parts {
            let c = Comp::get(k, *a);
            if v.len() != c.info().sk_len {
                return Err(Error::decode(format!("component 0x{a:04x}: private key has the wrong length")));
            }
        }
        let key = PrivateKey { public, secret, parts };
        // SPEC §10.6: private-key ranges are checked on load.
        key.check()?;
        Ok(key)
    }

    /// Full per-component private-key checks (ranges, primality of RSA factors).
    pub fn check(&self) -> Result<()> {
        let kind = self.kind();
        for (a, v) in &self.parts {
            Comp::get(kind, *a).check_sk(v)?;
        }
        Ok(())
    }
}

/// Generates a composite key pair for `profile`, every component independently.
///
/// Fails with [`Error::Unsupported`] if the profile has a component this build
/// cannot run.
pub fn generate(profile: u16) -> Result<PrivateKey> {
    let (kind, ids) = components::profile(profile).ok_or_else(|| Error::param("unknown profile"))?;
    components::require_supported(profile)?;
    let mut pub_parts = Vec::with_capacity(ids.len());
    let mut priv_parts = Vec::with_capacity(ids.len());
    for &a in ids {
        let (pk, sk) = Comp::get(kind, a).keygen()?;
        pub_parts.push((a, pk));
        priv_parts.push((a, sk));
    }
    Ok(PrivateKey { public: PublicKey { profile, parts: pub_parts }, secret: random_array(), parts: priv_parts })
}
