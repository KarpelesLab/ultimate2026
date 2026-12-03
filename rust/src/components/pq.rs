//! Post-quantum components (SPEC §3.1, §3.2, §3.5) on purecrypto.
//!
//! Byte formats are those of the pinned implementations (liboqs 0.17.0-rc1,
//! libntruprime-20260717, FIPS 203/204). Where purecrypto's private-key encoding
//! differs from the pinned one (BIKE), the conversion is done here.

use purecrypto::bike::{BikeL5Ciphertext, BikeL5DecapsKey, BikeL5EncapsKey};
use purecrypto::cross;
use purecrypto::faest;
use purecrypto::falcon::{self, Degree, FalconPrivateKey};
use purecrypto::frodokem::{FrodoKem1344ShakeCiphertext, FrodoKem1344ShakeDecapsKey, FrodoKem1344ShakeEncapsKey};
use purecrypto::hqc::{Hqc5Ciphertext, Hqc5DecapsKey, Hqc5EncapsKey};
use purecrypto::mayo::{Mayo5PrivateKey, Mayo5PublicKey};
use purecrypto::mceliece::{McEliece8192128Ciphertext, McEliece8192128PublicKey, McEliece8192128SecretKey};
use purecrypto::mldsa::{MlDsa87PrivateKey, MlDsa87PublicKey};
use purecrypto::mlkem::{MlKem1024Ciphertext, MlKem1024DecapsKey, MlKem1024EncapsKey};
use purecrypto::ntru::{NtruHps4096821Ciphertext, NtruHps4096821DecapsKey, NtruHps4096821EncapsKey};
use purecrypto::ntruprime::{Sntrup1277Ciphertext, Sntrup1277DecapsKey, Sntrup1277EncapsKey};
use purecrypto::slhdsa;
use purecrypto::sqisign::{SqisignL5PrivateKey, SqisignL5PublicKey};
use purecrypto::{mqom, qruov, sdith, snova, uov};

use super::{Info, KemComponent, SigComponent, len_check};
use crate::error::{Error, Result};
use crate::rng::{Rng, random_array};

fn cerr<E: core::fmt::Debug>(id: u16) -> impl Fn(E) -> Error {
    move |e| Error::comp(id, format!("{e:?}"))
}

// ------------------------------------------------------------------ signature infos

static MLDSA87: Info = Info { id: 0x0201, name: "ML-DSA-87", pk_len: 2592, sk_len: 32, out_len: 4627, ss_len: 0 };
static FALCON: Info =
    Info { id: 0x0202, name: "Falcon-padded-1024", pk_len: 1793, sk_len: 2305, out_len: 1280, ss_len: 0 };
static SLH_SHAKE: Info =
    Info { id: 0x0203, name: "SLH_DSA_PURE_SHAKE_256S", pk_len: 64, sk_len: 128, out_len: 29792, ss_len: 0 };
static SLH_SHA2: Info =
    Info { id: 0x0204, name: "SLH_DSA_PURE_SHA2_256S", pk_len: 64, sk_len: 128, out_len: 29792, ss_len: 0 };
static FAEST: Info = Info { id: 0x0205, name: "FAEST-256S", pk_len: 48, sk_len: 48, out_len: 16626, ss_len: 0 };
static FAEST_EM: Info = Info { id: 0x0206, name: "FAEST-EM-256S", pk_len: 64, sk_len: 64, out_len: 14554, ss_len: 0 };
static MAYO5: Info = Info { id: 0x0207, name: "MAYO-5", pk_len: 5554, sk_len: 40, out_len: 964, ss_len: 0 };
static UOV: Info = Info { id: 0x0208, name: "OV-V-pkc-skc", pk_len: 446992, sk_len: 32, out_len: 275, ss_len: 0 };
static SNOVA: Info = Info { id: 0x0209, name: "SNOVA_V_K", pk_len: 1216, sk_len: 96, out_len: 896, ss_len: 0 };
static QRUOV: Info =
    Info { id: 0x020A, name: "QRUOV-5q31L10-shake", pk_len: 58516, sk_len: 32, out_len: 807, ss_len: 0 };
static MQOM: Info =
    Info { id: 0x020B, name: "mqom3_cat5_gf2_shorter_ct", pk_len: 104, sk_len: 144, out_len: 10836, ss_len: 0 };
static SDITH: Info =
    Info { id: 0x020C, name: "SDitH3-L5-gf2-short", pk_len: 132, sk_len: 275, out_len: 15147, ss_len: 0 };
static CROSS: Info =
    Info { id: 0x020D, name: "cross-rsdpg-256-small", pk_len: 106, sk_len: 64, out_len: 36454, ss_len: 0 };
static SQISIGN: Info = Info { id: 0x020E, name: "SQIsign-p664-17", pk_len: 169, sk_len: 549, out_len: 406, ss_len: 0 };

/// Exact-length gate shared by every verifier (SPEC §10.6).
fn lens_ok(info: &Info, pk: &[u8], sig: &[u8]) -> bool {
    pk.len() == info.pk_len && sig.len() == info.out_len
}

// ------------------------------------------------------------------ ML-DSA-87

struct MlDsa87;
impl SigComponent for MlDsa87 {
    fn info(&self) -> &'static Info {
        &MLDSA87
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let seed: [u8; 32] = random_array();
        let (_, pk) = MlDsa87PrivateKey::from_seed(&seed);
        Ok((pk.to_bytes().to_vec(), seed.to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&MLDSA87, "public key", pk, 2592)?;
        MlDsa87PublicKey::from_bytes(pk).map(|_| ()).map_err(cerr(MLDSA87.id))
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let (k, _) = MlDsa87PrivateKey::from_seed(sk.try_into().unwrap());
        Ok(k.sign(&mut Rng, msg, b"").map_err(cerr(MLDSA87.id))?.to_vec())
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if !lens_ok(&MLDSA87, pk, sig) {
            return Ok(false);
        }
        let Ok(p) = MlDsa87PublicKey::from_bytes(pk) else { return Ok(false) };
        Ok(p.verify(sig, msg, b""))
    }
}

// ------------------------------------------------------------------ Falcon-padded-1024

struct Falcon;
impl SigComponent for Falcon {
    fn info(&self) -> &'static Info {
        &FALCON
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let k = FalconPrivateKey::generate(Degree::Falcon1024, &mut Rng);
        Ok((k.public_key_bytes(), k.to_bytes()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&FALCON, "public key", pk, 1793)?;
        falcon::FalconPublicKey::from_bytes(pk).map(|_| ()).map_err(cerr(FALCON.id))
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let k = FalconPrivateKey::from_bytes(sk).map_err(cerr(FALCON.id))?;
        let s = k.try_sign(msg, &mut Rng).map_err(cerr(FALCON.id))?;
        if s.len() != FALCON.out_len {
            return Err(Error::comp(FALCON.id, format!("signature has {} bytes", s.len())));
        }
        Ok(s)
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        Ok(lens_ok(&FALCON, pk, sig) && falcon::verify(pk, msg, sig))
    }
}

// ------------------------------------------------------------------ SLH-DSA (pure, empty context)

struct SlhDsa {
    info: &'static Info,
    set: slhdsa::ParamSet,
}
impl SigComponent for SlhDsa {
    fn info(&self) -> &'static Info {
        self.info
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (sk, pk) = slhdsa::PrivateKey::generate(self.set, &mut Rng);
        Ok((pk.to_bytes().to_vec(), sk.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(self.info, "public key", pk, self.info.pk_len)?;
        slhdsa::PublicKey::from_bytes(self.set, pk).map(|_| ()).map_err(cerr(self.info.id))
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let k = slhdsa::PrivateKey::from_bytes(self.set, sk).map_err(cerr(self.info.id))?;
        k.sign(&mut Rng, msg, b"").map_err(cerr(self.info.id))
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if !lens_ok(self.info, pk, sig) {
            return Ok(false);
        }
        let Ok(p) = slhdsa::PublicKey::from_bytes(self.set, pk) else { return Ok(false) };
        Ok(p.verify(sig, msg, b""))
    }
}

// ------------------------------------------------------------------ FAEST v3

struct Faest {
    info: &'static Info,
    set: faest::ParamSet,
}
impl SigComponent for Faest {
    fn info(&self) -> &'static Info {
        self.info
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (sk, pk) = faest::PrivateKey::generate(self.set, &mut Rng);
        Ok((pk.to_bytes().to_vec(), sk.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(self.info, "public key", pk, self.info.pk_len)?;
        faest::PublicKey::from_bytes(self.set, pk).map(|_| ()).map_err(cerr(self.info.id))
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let k = faest::PrivateKey::from_bytes(self.set, sk).map_err(cerr(self.info.id))?;
        Ok(k.sign(&mut Rng, msg))
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if !lens_ok(self.info, pk, sig) {
            return Ok(false);
        }
        let Ok(p) = faest::PublicKey::from_bytes(self.set, pk) else { return Ok(false) };
        Ok(p.verify(msg, sig))
    }
}

// ------------------------------------------------------------------ MAYO-5

struct Mayo5;
impl SigComponent for Mayo5 {
    fn info(&self) -> &'static Info {
        &MAYO5
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (sk, pk) = Mayo5PrivateKey::generate(&mut Rng);
        Ok((pk.to_bytes().to_vec(), sk.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&MAYO5, "public key", pk, MAYO5.pk_len)?;
        Mayo5PublicKey::from_bytes(pk).map(|_| ()).map_err(cerr(MAYO5.id))
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let k = Mayo5PrivateKey::from_bytes(sk).map_err(cerr(MAYO5.id))?;
        Ok(k.sign(&mut Rng, msg).map_err(cerr(MAYO5.id))?.to_vec())
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if !lens_ok(&MAYO5, pk, sig) {
            return Ok(false);
        }
        let Ok(p) = Mayo5PublicKey::from_bytes(pk) else { return Ok(false) };
        Ok(p.verify(sig, msg))
    }
}

// ------------------------------------------------------------------ CROSS

struct Cross;
const CROSS_SET: cross::ParamSet = cross::ParamSet::RsdpG256Small;
impl SigComponent for Cross {
    fn info(&self) -> &'static Info {
        &CROSS
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (sk, pk) = cross::PrivateKey::generate(CROSS_SET, &mut Rng);
        Ok((pk.to_bytes().to_vec(), sk.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&CROSS, "public key", pk, CROSS.pk_len)?;
        cross::PublicKey::from_bytes(CROSS_SET, pk).map(|_| ()).map_err(cerr(CROSS.id))
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let k = cross::PrivateKey::from_bytes(CROSS_SET, sk).map_err(cerr(CROSS.id))?;
        Ok(k.sign(&mut Rng, msg))
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if !lens_ok(&CROSS, pk, sig) {
            return Ok(false);
        }
        let Ok(p) = cross::PublicKey::from_bytes(CROSS_SET, pk) else { return Ok(false) };
        Ok(p.verify(sig, msg))
    }
}

// ------------------------------------------------------------------ SQIsign level 5

struct Sqisign5;
impl SigComponent for Sqisign5 {
    fn info(&self) -> &'static Info {
        &SQISIGN
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (sk, pk) = SqisignL5PrivateKey::generate(&mut Rng);
        Ok((pk.to_bytes().to_vec(), sk.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&SQISIGN, "public key", pk, SQISIGN.pk_len)?;
        SqisignL5PublicKey::from_bytes(pk).map(|_| ()).map_err(cerr(SQISIGN.id))
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let k = SqisignL5PrivateKey::from_bytes(sk).map_err(cerr(SQISIGN.id))?;
        Ok(k.sign(&mut Rng, msg).map_err(cerr(SQISIGN.id))?.to_vec())
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if !lens_ok(&SQISIGN, pk, sig) {
            return Ok(false);
        }
        let Ok(p) = SqisignL5PublicKey::from_bytes(pk) else { return Ok(false) };
        Ok(p.verify(msg, sig))
    }
}

// ------------------------------------------------------------------ UOV, SNOVA, QR-UOV, MQOM, SDitH
//
// All five share purecrypto's shape: `PrivateKey::{generate, from_bytes, sign}`
// and `PublicKey::{from_bytes, verify}` over a runtime `ParamSet`.

macro_rules! param_sig {
    ($ty:ident, $info:ident, $m:ident, $set:expr,
     sign = |$k:ident, $msg:ident| $sign:expr,
     verify = |$p:ident, $sg:ident, $vm:ident| $verify:expr) => {
        struct $ty;
        impl SigComponent for $ty {
            fn info(&self) -> &'static Info {
                &$info
            }
            fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
                let (sk, pk) = $m::PrivateKey::generate($set, &mut Rng);
                Ok((pk.to_bytes().to_vec(), sk.to_bytes().to_vec()))
            }
            fn check_pk(&self, pk: &[u8]) -> Result<()> {
                len_check(&$info, "public key", pk, $info.pk_len)?;
                $m::PublicKey::from_bytes($set, pk).map(|_| ()).map_err(cerr($info.id))
            }
            fn check_sk(&self, sk: &[u8]) -> Result<()> {
                len_check(&$info, "private key", sk, $info.sk_len)?;
                $m::PrivateKey::from_bytes($set, sk).map(|_| ()).map_err(cerr($info.id))
            }
            fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
                self.check_sk(sk)?;
                let $k = $m::PrivateKey::from_bytes($set, sk).map_err(cerr($info.id))?;
                let $msg = msg;
                $sign
            }
            fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
                if !lens_ok(&$info, pk, sig) {
                    return Ok(false);
                }
                let Ok($p) = $m::PublicKey::from_bytes($set, pk) else { return Ok(false) };
                let ($sg, $vm) = (sig, msg);
                Ok($verify)
            }
        }
    };
}

param_sig!(Uov, UOV, uov, uov::ParamSet::VPkcSkc,
    sign = |k, m| k.sign(&mut Rng, m).map_err(cerr(UOV.id)),
    verify = |p, s, m| p.verify(s, m));
param_sig!(Snova, SNOVA, snova, snova::ParamSet::VK,
    sign = |k, m| Ok(k.sign(&mut Rng, m).map_err(cerr(SNOVA.id))?.as_bytes().to_vec()),
    verify = |p, s, m| p.verify(s, m));
param_sig!(Qruov, QRUOV, qruov, qruov::ParamSet::Cat5Q31L10Shake,
    sign = |k, m| k.sign(&mut Rng, m).map_err(cerr(QRUOV.id)),
    verify = |p, s, m| p.verify(s, m));
param_sig!(Mqom, MQOM, mqom, mqom::ParamSet::L5Gf2ShorterCt,
    sign = |k, m| Ok(k.sign(&mut Rng, m)),
    verify = |p, s, m| p.verify(m, s));
param_sig!(Sdith, SDITH, sdith, sdith::ParamSet::L5Short,
    sign = |k, m| Ok(k.sign(&mut Rng, m)),
    verify = |p, s, m| p.verify(s, m));

// ------------------------------------------------------------------ KEM infos

static MLKEM: Info = Info { id: 0x1201, name: "ML-KEM-1024", pk_len: 1568, sk_len: 64, out_len: 1568, ss_len: 32 };
static FRODO: Info =
    Info { id: 0x1202, name: "FrodoKEM-1344-SHAKE", pk_len: 21520, sk_len: 43088, out_len: 21696, ss_len: 32 };
static NTRU: Info = Info { id: 0x1203, name: "NTRU-HPS-4096-821", pk_len: 1230, sk_len: 1590, out_len: 1230, ss_len: 32 };
static SNTRUP: Info = Info { id: 0x1204, name: "sntrup1277", pk_len: 2067, sk_len: 3059, out_len: 1847, ss_len: 32 };
static HQC: Info = Info { id: 0x1205, name: "HQC-5", pk_len: 7237, sk_len: 32, out_len: 14421, ss_len: 32 };
static BIKE: Info = Info { id: 0x1206, name: "BIKE-L5", pk_len: 5122, sk_len: 16494, out_len: 5154, ss_len: 32 };
static MCELIECE: Info =
    Info { id: 0x1207, name: "Classic-McEliece-8192128", pk_len: 1357824, sk_len: 14120, out_len: 208, ss_len: 32 };

/// Implements the length-gated boilerplate of a KEM whose purecrypto types
/// all convert from slices.
macro_rules! kem_ok {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(_) => return Ok(None),
        }
    };
}

// ------------------------------------------------------------------ ML-KEM-1024

struct MlKem1024;
impl KemComponent for MlKem1024 {
    fn info(&self) -> &'static Info {
        &MLKEM
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let seed: [u8; 64] = random_array();
        let (_, ek) = MlKem1024DecapsKey::from_seeds(seed[..32].try_into().unwrap(), seed[32..].try_into().unwrap());
        Ok((ek.to_bytes().to_vec(), seed.to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&MLKEM, "public key", pk, 1568)?;
        MlKem1024EncapsKey::from_bytes_validated(pk.try_into().unwrap()).map(|_| ()).map_err(cerr(MLKEM.id))
    }
    fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        len_check(&MLKEM, "public key", pk, 1568)?;
        let ek = MlKem1024EncapsKey::from_bytes_validated(pk.try_into().unwrap()).map_err(cerr(MLKEM.id))?;
        let (ct, ss) = ek.encapsulate(&mut Rng);
        Ok((ct.to_bytes().to_vec(), ss.to_vec()))
    }
    fn decaps(&self, sk: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>> {
        if sk.len() != 64 {
            return Ok(None);
        }
        let ct: [u8; 1568] = kem_ok!(ct.try_into());
        let (dk, _) = MlKem1024DecapsKey::from_seeds(sk[..32].try_into().unwrap(), sk[32..].try_into().unwrap());
        Ok(Some(dk.decapsulate(&MlKem1024Ciphertext::from_bytes(ct)).to_vec()))
    }
}

// ------------------------------------------------------------------ FrodoKEM-1344-SHAKE (salted)

struct Frodo;
impl KemComponent for Frodo {
    fn info(&self) -> &'static Info {
        &FRODO
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (dk, ek) = FrodoKem1344ShakeDecapsKey::generate(&mut Rng);
        Ok((ek.as_bytes().to_vec(), dk.as_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&FRODO, "public key", pk, FRODO.pk_len)?;
        FrodoKem1344ShakeEncapsKey::try_from_slice(pk).map(|_| ()).map_err(cerr(FRODO.id))
    }
    fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let ek = FrodoKem1344ShakeEncapsKey::try_from_slice(pk).map_err(cerr(FRODO.id))?;
        let (ct, ss) = ek.encapsulate(&mut Rng);
        Ok((ct.as_bytes().to_vec(), ss.to_vec()))
    }
    fn decaps(&self, sk: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>> {
        let dk = kem_ok!(FrodoKem1344ShakeDecapsKey::try_from_slice(sk));
        let ct = kem_ok!(FrodoKem1344ShakeCiphertext::try_from_slice(ct));
        Ok(Some(dk.decapsulate(&ct).to_vec()))
    }
}

// ------------------------------------------------------------------ NTRU-HPS-4096-821

struct Ntru;
impl KemComponent for Ntru {
    fn info(&self) -> &'static Info {
        &NTRU
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (dk, ek) = NtruHps4096821DecapsKey::generate(&mut Rng);
        Ok((ek.to_bytes().to_vec(), dk.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&NTRU, "public key", pk, NTRU.pk_len)?;
        NtruHps4096821EncapsKey::from_slice(pk).map(|_| ()).map_err(cerr(NTRU.id))
    }
    fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let ek = NtruHps4096821EncapsKey::from_slice(pk).map_err(cerr(NTRU.id))?;
        let (ct, ss) = ek.encapsulate(&mut Rng);
        Ok((ct.to_bytes().to_vec(), ss.to_vec()))
    }
    fn decaps(&self, sk: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>> {
        let dk = kem_ok!(NtruHps4096821DecapsKey::from_slice(sk));
        let ct = kem_ok!(NtruHps4096821Ciphertext::from_slice(ct));
        Ok(Some(dk.decapsulate(&ct).to_vec()))
    }
}

// ------------------------------------------------------------------ sntrup1277

struct Sntrup;
impl KemComponent for Sntrup {
    fn info(&self) -> &'static Info {
        &SNTRUP
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (dk, ek) = Sntrup1277DecapsKey::generate(&mut Rng);
        Ok((ek.to_bytes().to_vec(), dk.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&SNTRUP, "public key", pk, SNTRUP.pk_len)?;
        Sntrup1277EncapsKey::from_bytes(pk).map(|_| ()).map_err(cerr(SNTRUP.id))
    }
    fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let ek = Sntrup1277EncapsKey::from_bytes(pk).map_err(cerr(SNTRUP.id))?;
        let (ct, ss) = ek.encapsulate(&mut Rng);
        Ok((ct.to_bytes().to_vec(), ss.to_vec()))
    }
    fn decaps(&self, sk: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>> {
        let dk = kem_ok!(Sntrup1277DecapsKey::from_bytes(sk));
        let ct = kem_ok!(Sntrup1277Ciphertext::from_bytes(ct));
        Ok(Some(dk.decapsulate(&ct).to_vec()))
    }
}

// ------------------------------------------------------------------ HQC-5

struct Hqc5;
impl KemComponent for Hqc5 {
    fn info(&self) -> &'static Info {
        &HQC
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (dk, ek) = Hqc5DecapsKey::generate(&mut Rng);
        Ok((ek.as_bytes().to_vec(), dk.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&HQC, "public key", pk, HQC.pk_len)?;
        Hqc5EncapsKey::from_bytes_validated(pk.try_into().unwrap()).map(|_| ()).map_err(cerr(HQC.id))
    }
    fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let ek = Hqc5EncapsKey::from_slice(pk).map_err(cerr(HQC.id))?;
        let (ct, ss) = ek.encapsulate(&mut Rng);
        Ok((ct.as_bytes().to_vec(), ss.to_vec()))
    }
    fn decaps(&self, sk: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>> {
        let dk = kem_ok!(Hqc5DecapsKey::from_slice(sk));
        let ct = kem_ok!(Hqc5Ciphertext::from_slice(ct));
        Ok(Some(dk.decapsulate(&ct).to_vec()))
    }
}

// ------------------------------------------------------------------ BIKE-L5

/// BIKE-L5 parameters: r = 40973 bits (5122 bytes), d = w/2 = 137.
const BIKE_RB: usize = 5122;
const BIKE_D: usize = 137;
/// liboqs (awslabs bike-kem) secret key: `wlist[2][D] (u32 LE) || h0 || h1 || pk || sigma`.
const BIKE_WLIST: usize = 2 * BIKE_D * 4;

/// liboqs 16494-byte sk → purecrypto `h0 ‖ h1 ‖ μ ‖ σ` (μ = pk[0:32]).
fn bike_sk_to_purecrypto(sk: &[u8]) -> Option<[u8; 2 * BIKE_RB + 64]> {
    if sk.len() != BIKE.sk_len {
        return None;
    }
    let h = &sk[BIKE_WLIST..BIKE_WLIST + 2 * BIKE_RB];
    let pk = &sk[BIKE_WLIST + 2 * BIKE_RB..BIKE_WLIST + 3 * BIKE_RB];
    let sigma = &sk[BIKE_WLIST + 3 * BIKE_RB..];
    let mut out = [0u8; 2 * BIKE_RB + 64];
    out[..2 * BIKE_RB].copy_from_slice(h);
    out[2 * BIKE_RB..2 * BIKE_RB + 32].copy_from_slice(&pk[..32]);
    out[2 * BIKE_RB + 32..].copy_from_slice(sigma);
    Some(out)
}

/// purecrypto key + pk → liboqs 16494-byte sk (wlist = sorted support of h0, h1).
fn bike_sk_to_liboqs(pc: &[u8], pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BIKE.sk_len);
    for i in 0..2 {
        let h = &pc[i * BIKE_RB..(i + 1) * BIKE_RB];
        let mut n = 0;
        for (byte_i, &b) in h.iter().enumerate() {
            for bit in 0..8 {
                if (b >> bit) & 1 == 1 {
                    out.extend_from_slice(&((byte_i * 8 + bit) as u32).to_le_bytes());
                    n += 1;
                }
            }
        }
        debug_assert_eq!(n, BIKE_D);
    }
    out.extend_from_slice(&pc[..2 * BIKE_RB]);
    out.extend_from_slice(pk);
    out.extend_from_slice(&pc[2 * BIKE_RB + 32..]);
    out
}

struct BikeL5;
impl KemComponent for BikeL5 {
    fn info(&self) -> &'static Info {
        &BIKE
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (dk, ek) = BikeL5DecapsKey::generate(&mut Rng);
        let pk = ek.to_bytes().to_vec();
        Ok((pk.clone(), bike_sk_to_liboqs(&dk.to_bytes(), &pk)))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&BIKE, "public key", pk, BIKE.pk_len)?;
        BikeL5EncapsKey::from_bytes(pk.try_into().unwrap()).map(|_| ()).map_err(cerr(BIKE.id))
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        let pc = bike_sk_to_purecrypto(sk).ok_or_else(|| Error::comp(BIKE.id, "bad private key length"))?;
        BikeL5DecapsKey::from_bytes(pc).map(|_| ()).map_err(cerr(BIKE.id))
    }
    fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        len_check(&BIKE, "public key", pk, BIKE.pk_len)?;
        let ek = BikeL5EncapsKey::from_bytes(pk.try_into().unwrap()).map_err(cerr(BIKE.id))?;
        let (ct, ss) = ek.encapsulate(&mut Rng);
        Ok((ct.to_bytes().to_vec(), ss.to_vec()))
    }
    fn decaps(&self, sk: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(pc) = bike_sk_to_purecrypto(sk) else { return Ok(None) };
        let dk = kem_ok!(BikeL5DecapsKey::from_bytes(pc));
        let ct: [u8; 5154] = kem_ok!(ct.try_into());
        let ct = kem_ok!(BikeL5Ciphertext::from_bytes(ct));
        Ok(Some(dk.decapsulate(&ct).to_vec()))
    }
}

// ------------------------------------------------------------------ Classic McEliece 8192128

struct McEliece;
impl KemComponent for McEliece {
    fn info(&self) -> &'static Info {
        &MCELIECE
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (sk, pk) = McEliece8192128SecretKey::generate(&mut Rng);
        Ok((pk.as_bytes().to_vec(), sk.as_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&MCELIECE, "public key", pk, MCELIECE.pk_len)?;
        McEliece8192128PublicKey::from_bytes(pk).map(|_| ()).map_err(cerr(MCELIECE.id))
    }
    fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let ek = McEliece8192128PublicKey::from_bytes(pk).map_err(cerr(MCELIECE.id))?;
        let (ct, ss) = ek.encapsulate(&mut Rng);
        Ok((ct.as_bytes().to_vec(), ss.to_vec()))
    }
    fn decaps(&self, sk: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>> {
        let dk = kem_ok!(McEliece8192128SecretKey::from_bytes(sk));
        let ct = kem_ok!(McEliece8192128Ciphertext::from_bytes(ct));
        Ok(Some(dk.decapsulate(&ct).to_vec()))
    }
}

// ------------------------------------------------------------------ registry

static SIG_SLH_SHAKE: SlhDsa = SlhDsa { info: &SLH_SHAKE, set: slhdsa::ParamSet::Shake_256s };
static SIG_SLH_SHA2: SlhDsa = SlhDsa { info: &SLH_SHA2, set: slhdsa::ParamSet::Sha2_256s };
static SIG_FAEST: Faest = Faest { info: &FAEST, set: faest::ParamSet::Faest256s };
static SIG_FAEST_EM: Faest = Faest { info: &FAEST_EM, set: faest::ParamSet::FaestEm256s };

pub(super) fn sig(id: u16) -> Option<&'static dyn SigComponent> {
    Some(match id {
        0x0201 => &MlDsa87,
        0x0202 => &Falcon,
        0x0203 => &SIG_SLH_SHAKE,
        0x0204 => &SIG_SLH_SHA2,
        0x0205 => &SIG_FAEST,
        0x0206 => &SIG_FAEST_EM,
        0x0207 => &Mayo5,
        0x0208 => &Uov,
        0x0209 => &Snova,
        0x020A => &Qruov,
        0x020B => &Mqom,
        0x020C => &Sdith,
        0x020D => &Cross,
        0x020E => &Sqisign5,
        _ => return None,
    })
}

pub(super) fn kem(id: u16) -> Option<&'static dyn KemComponent> {
    Some(match id {
        0x1201 => &MlKem1024,
        0x1202 => &Frodo,
        0x1203 => &Ntru,
        0x1204 => &Sntrup,
        0x1205 => &Hqc5,
        0x1206 => &BikeL5,
        0x1207 => &McEliece,
        _ => return None,
    })
}
