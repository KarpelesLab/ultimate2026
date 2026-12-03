//! SPEC §3: every component primitive behind a uniform interface, and the
//! profile registry.
//!
//! Components that purecrypto (at the pinned revision) does not implement are
//! present in the registry as `Unsupported*` placeholders: every operation on
//! them returns [`Error::Unsupported`] with the component's `alg_id`.

use crate::error::{Error, Result};

mod classical;
pub mod csidh;
mod csidh_field;
mod ffdh;
mod pq;

pub use ffdh::ffdhe8192_p_bytes;

/// Static description of a component: its id, name and exact sizes (SPEC §3).
#[derive(Debug, Clone, Copy)]
pub struct Info {
    pub id: u16,
    pub name: &'static str,
    pub pk_len: usize,
    pub sk_len: usize,
    /// Signature length (SIG), ciphertext length (KEM) or Z length (NIKE).
    pub out_len: usize,
    /// Shared-secret length (KEM only; 0 otherwise).
    pub ss_len: usize,
}

/// A signature component (SPEC §3.1, §5.2).
pub trait SigComponent: Sync {
    fn info(&self) -> &'static Info;
    fn supported(&self) -> bool {
        true
    }
    /// Returns `(pk, sk)`.
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)>;
    /// SPEC §10.6 public-key validation.
    fn check_pk(&self, pk: &[u8]) -> Result<()>;
    /// Private-key length and range checks (SPEC §10.6).
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        len_check(self.info(), "private key", sk, self.info().sk_len)
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>>;
    /// `Ok(false)` for an invalid signature; `Err` only for an unsupported
    /// component.
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool>;
}

/// A KEM component (SPEC §3.2, §6.1).
pub trait KemComponent: Sync {
    fn info(&self) -> &'static Info;
    fn supported(&self) -> bool {
        true
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)>;
    fn check_pk(&self, pk: &[u8]) -> Result<()>;
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        len_check(self.info(), "private key", sk, self.info().sk_len)
    }
    /// Returns `(ct, ss)`.
    fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)>;
    /// `Ok(None)` when the component signals an explicit error (turned into
    /// implicit rejection by the composite KEM).
    fn decaps(&self, sk: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>>;
}

/// A NIKE component (SPEC §3.3, §7.1).
pub trait NikeComponent: Sync {
    fn info(&self) -> &'static Info;
    fn supported(&self) -> bool {
        true
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)>;
    fn check_pk(&self, pk: &[u8]) -> Result<()>;
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        len_check(self.info(), "private key", sk, self.info().sk_len)
    }
    /// `Z = DH(sk, pk)`, validating `pk` first.
    fn dh(&self, sk: &[u8], pk: &[u8]) -> Result<Vec<u8>>;
    /// `Z = DH(sk, pk)` for a `pk` that the caller has already validated
    /// (skips the expensive CSIDH supersingularity test).
    fn dh_prevalidated(&self, sk: &[u8], pk: &[u8]) -> Result<Vec<u8>> {
        self.dh(sk, pk)
    }
}

pub(crate) fn len_check(info: &Info, what: &str, v: &[u8], want: usize) -> Result<()> {
    if v.len() != want {
        return Err(Error::comp(info.id, format!("{what} must be {want} bytes, got {}", v.len())));
    }
    Ok(())
}

// ------------------------------------------------------------------ unsupported placeholders

#[allow(dead_code)] // kept for components a future purecrypto pin might lack
pub(crate) struct UnsupportedSig(pub &'static Info);

impl SigComponent for UnsupportedSig {
    fn info(&self) -> &'static Info {
        self.0
    }
    fn supported(&self) -> bool {
        false
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        Err(Error::Unsupported(self.0.id))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        // Length is all SPEC §10.6 asks of these components besides the
        // pinned library's decoding checks, which we cannot run.
        len_check(self.0, "public key", pk, self.0.pk_len)
    }
    fn sign(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Unsupported(self.0.id))
    }
    fn verify(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<bool> {
        Err(Error::Unsupported(self.0.id))
    }
}

// ------------------------------------------------------------------ DH-KEM

/// SPEC §6.1 DH-KEM over a NIKE group: `ct` = ephemeral public key, `ss` = Z.
pub(crate) struct DhKem {
    pub info: &'static Info,
    pub nike: &'static dyn NikeComponent,
}

impl KemComponent for DhKem {
    fn info(&self) -> &'static Info {
        self.info
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        self.nike.keygen()
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        self.nike.check_pk(pk).map_err(|e| rebrand(e, self.info.id))
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        self.nike.check_sk(sk).map_err(|e| rebrand(e, self.info.id))
    }
    fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        self.check_pk(pk)?;
        let (epk, esk) = self.nike.keygen()?;
        let z = self.nike.dh_prevalidated(&esk, pk).map_err(|e| rebrand(e, self.info.id))?;
        Ok((epk, z))
    }
    fn decaps(&self, sk: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>> {
        match self.nike.dh(sk, ct) {
            Ok(z) => Ok(Some(z)),
            Err(Error::Unsupported(a)) => Err(Error::Unsupported(a)),
            Err(_) => Ok(None),
        }
    }
}

fn rebrand(e: Error, alg: u16) -> Error {
    match e {
        Error::Component { msg, .. } => Error::Component { alg, msg },
        other => other,
    }
}

// ------------------------------------------------------------------ registry

/// Profile IDs (SPEC §3).
pub const PROFILE_SIG_MAX: u16 = 0x0001;
pub const PROFILE_KEM_MAX: u16 = 0x0002;
pub const PROFILE_NIKE_MAX: u16 = 0x0003;
pub const PROFILE_KEM_EPH: u16 = 0x0004;

/// The role of a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sig,
    Kem,
    Nike,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Sig => "sig",
            Kind::Kem => "kem",
            Kind::Nike => "nike",
        }
    }
}

const SIG_IDS: &[u16] = &[
    0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0107, 0x0108, 0x0109, 0x0201, 0x0202, 0x0203,
    0x0204, 0x0205, 0x0206, 0x0207, 0x0208, 0x0209, 0x020A, 0x020B, 0x020C, 0x020D, 0x020E,
];
const KEM_IDS: &[u16] = &[
    0x1101, 0x1102, 0x1103, 0x1104, 0x1105, 0x1106, 0x1107, 0x1108, 0x1201, 0x1202, 0x1203, 0x1204,
    0x1205, 0x1206, 0x1207,
];
const KEM_EPH_IDS: &[u16] = &[
    0x1102, 0x1103, 0x1104, 0x1105, 0x1106, 0x1107, 0x1108, 0x1201, 0x1202, 0x1203, 0x1204, 0x1205,
    0x1206,
];
const NIKE_IDS: &[u16] = &[0x2101, 0x2102, 0x2103, 0x2104, 0x2105, 0x2106, 0x2107, 0x2201];

/// `(kind, component ids in ascending order)` of a profile.
pub fn profile(id: u16) -> Option<(Kind, &'static [u16])> {
    match id {
        PROFILE_SIG_MAX => Some((Kind::Sig, SIG_IDS)),
        PROFILE_KEM_MAX => Some((Kind::Kem, KEM_IDS)),
        PROFILE_NIKE_MAX => Some((Kind::Nike, NIKE_IDS)),
        PROFILE_KEM_EPH => Some((Kind::Kem, KEM_EPH_IDS)),
        _ => None,
    }
}

/// Human name of a profile.
pub fn profile_name(id: u16) -> &'static str {
    match id {
        PROFILE_SIG_MAX => "U26-SIG-MAX",
        PROFILE_KEM_MAX => "U26-KEM-MAX",
        PROFILE_NIKE_MAX => "U26-NIKE-MAX",
        PROFILE_KEM_EPH => "U26-KEM-EPH",
        _ => "unknown",
    }
}

/// The signature component with this id.
pub fn sig(id: u16) -> Option<&'static dyn SigComponent> {
    classical::sig(id).or_else(|| pq::sig(id))
}

/// The KEM component with this id.
pub fn kem(id: u16) -> Option<&'static dyn KemComponent> {
    classical::kem(id).or_else(|| pq::kem(id))
}

/// The NIKE component with this id.
pub fn nike(id: u16) -> Option<&'static dyn NikeComponent> {
    classical::nike(id)
}

/// Component info for any id.
pub fn info(id: u16) -> Option<&'static Info> {
    sig(id)
        .map(|c| c.info())
        .or_else(|| kem(id).map(|c| c.info()))
        .or_else(|| nike(id).map(|c| c.info()))
}

/// Component name for any id (or `"unknown"`).
pub fn name(id: u16) -> &'static str {
    info(id).map(|i| i.name).unwrap_or("unknown")
}

/// Whether this build can run the component.
pub fn is_supported(id: u16) -> bool {
    sig(id)
        .map(|c| c.supported())
        .or_else(|| kem(id).map(|c| c.supported()))
        .or_else(|| nike(id).map(|c| c.supported()))
        .unwrap_or(false)
}

/// Every component id of every role, ascending within each role.
pub fn all_ids() -> impl Iterator<Item = u16> {
    SIG_IDS.iter().chain(KEM_IDS).chain(NIKE_IDS).copied()
}

/// Ids of the unsupported components of a profile.
pub fn unsupported_in_profile(profile_id: u16) -> Vec<u16> {
    profile(profile_id)
        .map(|(_, ids)| ids.iter().copied().filter(|&a| !is_supported(a)).collect())
        .unwrap_or_default()
}

/// `Err(Unsupported(first))` if the profile contains an unsupported component.
pub fn require_supported(profile_id: u16) -> Result<()> {
    match unsupported_in_profile(profile_id).first() {
        Some(&a) => Err(Error::Unsupported(a)),
        None => Ok(()),
    }
}

/// Uniform per-profile dispatch used by the composite key code.
pub(crate) enum Comp {
    Sig(&'static dyn SigComponent),
    Kem(&'static dyn KemComponent),
    Nike(&'static dyn NikeComponent),
}

impl Comp {
    pub(crate) fn get(kind: Kind, id: u16) -> Comp {
        match kind {
            Kind::Sig => Comp::Sig(sig(id).expect("registered")),
            Kind::Kem => Comp::Kem(kem(id).expect("registered")),
            Kind::Nike => Comp::Nike(nike(id).expect("registered")),
        }
    }
    pub(crate) fn info(&self) -> &'static Info {
        match self {
            Comp::Sig(c) => c.info(),
            Comp::Kem(c) => c.info(),
            Comp::Nike(c) => c.info(),
        }
    }
    pub(crate) fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        match self {
            Comp::Sig(c) => c.keygen(),
            Comp::Kem(c) => c.keygen(),
            Comp::Nike(c) => c.keygen(),
        }
    }
    pub(crate) fn check_pk(&self, pk: &[u8]) -> Result<()> {
        match self {
            Comp::Sig(c) => c.check_pk(pk),
            Comp::Kem(c) => c.check_pk(pk),
            Comp::Nike(c) => c.check_pk(pk),
        }
    }
    pub(crate) fn check_sk(&self, sk: &[u8]) -> Result<()> {
        match self {
            Comp::Sig(c) => c.check_sk(sk),
            Comp::Kem(c) => c.check_sk(sk),
            Comp::Nike(c) => c.check_sk(sk),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_complete_and_sizes_match_spec() {
        for id in all_ids() {
            let i = info(id).unwrap_or_else(|| panic!("missing 0x{id:04x}"));
            assert_eq!(i.id, id);
        }
        assert_eq!(SIG_IDS.len(), 23);
        assert_eq!(KEM_IDS.len(), 15);
        assert_eq!(NIKE_IDS.len(), 8);
        // SPEC §9: signing public key / signature sizes.
        let pk: usize = SIG_IDS.iter().map(|&a| 6 + info(a).unwrap().pk_len).sum::<usize>() + 10;
        assert_eq!(pk, 518_698);
        let sig: usize = SIG_IDS.iter().map(|&a| 6 + info(a).unwrap().out_len).sum::<usize>() + 6 + 2 + 192 + 64 + 2;
        assert_eq!(sig, 164_162);
        let kpk: usize = KEM_IDS.iter().map(|&a| 6 + info(a).unwrap().pk_len).sum::<usize>() + 10;
        assert_eq!(kpk, 1_398_747);
        let ct: usize = KEM_IDS.iter().map(|&a| 6 + info(a).unwrap().out_len).sum::<usize>() + 2;
        assert_eq!(ct, 48_295);
        let npk: usize = NIKE_IDS.iter().map(|&a| 6 + info(a).unwrap().pk_len).sum::<usize>() + 10;
        assert_eq!(npk, 2_137);
    }
}
