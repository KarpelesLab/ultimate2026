//! Classical components (SPEC §3.1–§3.3, §4.3, §5.2, §6.1) on purecrypto.

use std::sync::OnceLock;

use purecrypto::bignum::{BoxedMontModulus, BoxedUint, Uint, inv_mod_ct_boxed};
use purecrypto::bls;
use purecrypto::ec::gost::{Gost512PrivateKey, Gost512PublicKey, Gost512Signature, ParamSet512};
use purecrypto::ec::secp256k1::schnorr;
use purecrypto::ec::{
    BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, BoxedEcdsaPublicKey, BoxedEcdsaSignature, CurveId,
    Ed448PrivateKey, Ed448PublicKey, Ed448Signature, Ed25519PrivateKey, Ed25519PublicKey,
    Ed25519Signature, Sm2PrivateKey, Sm2PublicKey, Sm2Signature, X448PrivateKey, X25519PrivateKey,
};
use purecrypto::hash::{Sha512, sha256, streebog512};
use purecrypto::rsa::{BoxedRsaPrivateKey, BoxedRsaPublicKey};

use super::{DhKem, Info, KemComponent, NikeComponent, SigComponent, ffdh, len_check};
use crate::encoding::unhex;
use crate::error::{Error, Result};
use crate::rng::{Rng, random, random_array};

// ------------------------------------------------------------------ helpers

/// `a < b` for equal-length big-endian strings.
fn be_lt(a: &[u8], b: &[u8]) -> bool {
    debug_assert_eq!(a.len(), b.len());
    a < b
}

fn is_zero(a: &[u8]) -> bool {
    a.iter().all(|&b| b == 0)
}

/// `1 ≤ x ≤ max` for big-endian `x` and `max` of equal length.
fn in_range_1(x: &[u8], max: &[u8]) -> bool {
    !is_zero(x) && !be_lt(max, x)
}

fn hexc(s: &str) -> Vec<u8> {
    unhex(s).expect("constant")
}

fn sub1(x: &[u8]) -> Vec<u8> {
    let mut v = x.to_vec();
    for b in v.iter_mut().rev() {
        let (r, borrow) = b.overflowing_sub(1);
        *b = r;
        if !borrow {
            break;
        }
    }
    v
}

struct Orders {
    p521: Vec<u8>,
    bp512: Vec<u8>,
    sm2: Vec<u8>,
    gost: Vec<u8>,
    secp256k1: Vec<u8>,
    secp256k1_p: Vec<u8>,
}

fn orders() -> &'static Orders {
    static O: OnceLock<Orders> = OnceLock::new();
    O.get_or_init(|| Orders {
        p521: hexc("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409"),
        bp512: hexc("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069"),
        sm2: hexc("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123"),
        gost: hexc("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF27E69532F48D89116FF22B8D4E0560609B4B38ABFAD2B85DCACDB1411F10B275"),
        secp256k1: hexc("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"),
        secp256k1_p: hexc("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"),
    })
}

/// Signature halves `r, s ∈ [1, q−1]`.
fn rs_in_range(sig: &[u8], q: &[u8]) -> bool {
    let n = q.len();
    if sig.len() != 2 * n {
        return false;
    }
    let qm1 = sub1(q);
    in_range_1(&sig[..n], &qm1) && in_range_1(&sig[n..], &qm1)
}

// ------------------------------------------------------------------ RSA-4096

static RSA_PSS: Info = Info { id: 0x0101, name: "RSA-4096-PSS", pk_len: 512, sk_len: 512, out_len: 512, ss_len: 0 };
static RSA_KEM: Info = Info { id: 0x1101, name: "RSA-4096-KEM", pk_len: 512, sk_len: 512, out_len: 512, ss_len: 512 };
const RSA_E: u64 = 65537;

fn small_primes() -> &'static [u32] {
    static P: OnceLock<Vec<u32>> = OnceLock::new();
    P.get_or_init(|| {
        let n = 1usize << 16;
        let mut sieve = vec![true; n];
        sieve[0] = false;
        sieve[1] = false;
        let mut i = 2;
        while i * i < n {
            if sieve[i] {
                let mut j = i * i;
                while j < n {
                    sieve[j] = false;
                    j += i;
                }
            }
            i += 1;
        }
        (2..n).filter(|&k| sieve[k]).map(|k| k as u32).collect()
    })
}

fn rsa_check_pk(info: &Info, pk: &[u8]) -> Result<BoxedRsaPublicKey> {
    len_check(info, "modulus", pk, 512)?;
    if pk[0] & 0x80 == 0 || pk[511] & 1 == 0 {
        return Err(Error::comp(info.id, "modulus must be odd and exactly 4096 bits"));
    }
    for &p in small_primes() {
        let p = p as u64;
        let r = pk.iter().fold(0u64, |acc, &b| ((acc << 8) | b as u64) % p);
        if r == 0 {
            return Err(Error::comp(info.id, "modulus has a small prime factor"));
        }
    }
    BoxedRsaPublicKey::try_new(BoxedUint::from_be_bytes(pk), BoxedUint::from_u64(RSA_E))
        .map_err(|e| Error::comp(info.id, format!("modulus rejected: {e:?}")))
}

fn rsa_keygen() -> Result<(Vec<u8>, Vec<u8>)> {
    let k = BoxedRsaPrivateKey::generate(4096, BoxedUint::from_u64(RSA_E), &mut Rng, 0);
    let (a, b) = k.primes().ok_or_else(|| Error::comp(0x0101, "generated key has no primes"))?;
    let (p, q) = if b.lt(a) { (a, b) } else { (b, a) };
    let mut sk = p.to_be_bytes(256);
    sk.extend_from_slice(&q.to_be_bytes(256));
    Ok((k.modulus().to_be_bytes(512), sk))
}

/// Rebuilds the private key from `I2OSP(p,256) || I2OSP(q,256)` (SPEC §4.3).
fn rsa_private(info: &Info, sk: &[u8], check_primes: bool) -> Result<BoxedRsaPrivateKey> {
    len_check(info, "private key", sk, 512)?;
    let p = BoxedUint::from_be_bytes(&sk[..256]);
    let q = BoxedUint::from_be_bytes(&sk[256..]);
    let one = BoxedUint::from_u64(1);
    if !q.lt(&p) || !one.lt(&q) || !p.is_odd() || !q.is_odd() {
        return Err(Error::comp(info.id, "private key requires odd p > q > 1"));
    }
    let n = p.mul(&q);
    if n.bit_len() != 4096 {
        return Err(Error::comp(info.id, "modulus is not 4096 bits"));
    }
    if check_primes {
        let pu = Uint::<32>::from_be_bytes(&sk[..256]);
        let qu = Uint::<32>::from_be_bytes(&sk[256..]);
        if !purecrypto::rsa::is_prime(&pu, &mut Rng, 8) || !purecrypto::rsa::is_prime(&qu, &mut Rng, 8) {
            return Err(Error::comp(info.id, "p or q is not prime"));
        }
    }
    let phi = p.sub(&one).mul(&q.sub(&one));
    let e = BoxedUint::from_u64(RSA_E);
    let d = inv_mod_ct_boxed(&e, &phi).into_option().ok_or_else(|| Error::comp(info.id, "e is not invertible"))?;
    let n = BoxedUint::from_be_bytes(&n.to_be_bytes(512));
    Ok(BoxedRsaPrivateKey::from_components_with_primes(n, e, d, p, q))
}

struct RsaPss;
impl SigComponent for RsaPss {
    fn info(&self) -> &'static Info {
        &RSA_PSS
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        rsa_keygen()
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        rsa_check_pk(&RSA_PSS, pk).map(|_| ())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        rsa_private(&RSA_PSS, sk, true).map(|_| ())
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        let k = rsa_private(&RSA_PSS, sk, false)?;
        k.sign_pss::<Sha512, _>(msg, &mut Rng).map_err(|e| Error::comp(RSA_PSS.id, format!("{e:?}")))
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if sig.len() != 512 {
            return Ok(false);
        }
        let Ok(k) = rsa_check_pk(&RSA_PSS, pk) else { return Ok(false) };
        Ok(k.verify_pss_with_salt_len::<Sha512>(msg, sig, 64).is_ok())
    }
}

struct RsaKem;
impl KemComponent for RsaKem {
    fn info(&self) -> &'static Info {
        &RSA_KEM
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        rsa_keygen()
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        rsa_check_pk(&RSA_KEM, pk).map(|_| ())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        rsa_private(&RSA_KEM, sk, true).map(|_| ())
    }
    fn encaps(&self, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let k = rsa_check_pk(&RSA_KEM, pk)?;
        let nm2 = BoxedUint::from_be_bytes(pk).sub(&BoxedUint::from_u64(2)).to_be_bytes(512);
        let mut two = [0u8; 512];
        two[511] = 2;
        // z uniform in [2, n−2] by rejection sampling over 4096-bit strings.
        let z = loop {
            let z = random(512);
            if !be_lt(&z, &two) && !be_lt(&nm2, &z) {
                break z;
            }
        };
        let ct = k.raw_public(&z).map_err(|e| Error::comp(RSA_KEM.id, format!("{e:?}")))?;
        Ok((ct, z))
    }
    fn decaps(&self, sk: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>> {
        if ct.len() != 512 {
            return Ok(None);
        }
        let Ok(k) = rsa_private(&RSA_KEM, sk, false) else { return Ok(None) };
        let nm2 = k.modulus().sub(&BoxedUint::from_u64(2)).to_be_bytes(512);
        let mut two = [0u8; 512];
        two[511] = 2;
        if be_lt(ct, &two) || be_lt(&nm2, ct) {
            return Ok(None);
        }
        Ok(k.raw_private(ct).ok())
    }
}

// ------------------------------------------------------------------ ECDSA / ECDH on boxed curves

#[derive(Clone, Copy)]
enum Wc {
    P521,
    Bp512,
    Sm2,
}

impl Wc {
    fn id(self) -> CurveId {
        match self {
            Wc::P521 => CurveId::P521,
            Wc::Bp512 => CurveId::BrainpoolP512r1,
            Wc::Sm2 => CurveId::Sm2p256v1,
        }
    }
    fn size(self) -> usize {
        match self {
            Wc::P521 => 66,
            Wc::Bp512 => 64,
            Wc::Sm2 => 32,
        }
    }
    fn order(self) -> &'static [u8] {
        let o = orders();
        match self {
            Wc::P521 => &o.p521,
            Wc::Bp512 => &o.bp512,
            Wc::Sm2 => &o.sm2,
        }
    }
    /// Largest allowed private scalar: n−1, or n−2 for SM2 (SPEC §10.6).
    fn max_d(self) -> Vec<u8> {
        let m = sub1(self.order());
        if matches!(self, Wc::Sm2) { sub1(&m) } else { m }
    }
    fn pub_key(self, id: u16, pk: &[u8]) -> Result<BoxedEcdsaPublicKey> {
        if pk.len() != 1 + 2 * self.size() || pk[0] != 4 {
            return Err(Error::comp(id, "bad point encoding"));
        }
        BoxedEcdsaPublicKey::from_sec1(self.id(), pk).map_err(|_| Error::comp(id, "invalid point"))
    }
    fn check_sk(self, info: &Info, sk: &[u8]) -> Result<()> {
        len_check(info, "private key", sk, self.size())?;
        if !in_range_1(sk, &self.max_d()) {
            return Err(Error::comp(info.id, "private scalar out of range"));
        }
        Ok(())
    }
    fn keygen(self) -> Result<(Vec<u8>, Vec<u8>)> {
        if let Wc::Sm2 = self {
            let k = Sm2PrivateKey::generate(&mut Rng);
            return Ok((k.public_key().to_sec1(), k.to_bytes()));
        }
        let k = BoxedEcdhPrivateKey::generate(self.id(), &mut Rng);
        Ok((k.public_key().to_sec1(), k.to_bytes().to_vec()))
    }
}

struct Ecdsa {
    info: &'static Info,
    c: Wc,
}

impl SigComponent for Ecdsa {
    fn info(&self) -> &'static Info {
        self.info
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        self.c.keygen()
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        self.c.pub_key(self.info.id, pk).map(|_| ())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        self.c.check_sk(self.info, sk)
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let k = BoxedEcdsaPrivateKey::from_bytes(self.c.id(), sk)
            .map_err(|_| Error::comp(self.info.id, "bad private key"))?;
        let s = k.sign::<Sha512>(msg).map_err(|e| Error::comp(self.info.id, format!("{e:?}")))?;
        Ok(s.to_bytes(self.c.id()))
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if !rs_in_range(sig, self.c.order()) {
            return Ok(false);
        }
        let Ok(p) = self.c.pub_key(self.info.id, pk) else { return Ok(false) };
        let n = self.c.size();
        let s = BoxedEcdsaSignature::from_components(
            BoxedUint::from_be_bytes(&sig[..n]),
            BoxedUint::from_be_bytes(&sig[n..]),
        );
        Ok(p.verify::<Sha512>(msg, &s).is_ok())
    }
}

struct Ecdh {
    info: &'static Info,
    c: Wc,
}

impl NikeComponent for Ecdh {
    fn info(&self) -> &'static Info {
        self.info
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        self.c.keygen()
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        self.c.pub_key(self.info.id, pk).map(|_| ())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        self.c.check_sk(self.info, sk)
    }
    fn dh(&self, sk: &[u8], pk: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let p = self.c.pub_key(self.info.id, pk)?;
        let k = BoxedEcdhPrivateKey::from_bytes(self.c.id(), sk)
            .map_err(|_| Error::comp(self.info.id, "bad private key"))?;
        let z = k.diffie_hellman(&p).map_err(|_| Error::comp(self.info.id, "shared point is the identity"))?;
        if z.len() != self.c.size() {
            return Err(Error::comp(self.info.id, "unexpected shared-secret length"));
        }
        Ok(z)
    }
}

// ------------------------------------------------------------------ EdDSA

static ED448: Info = Info { id: 0x0104, name: "Ed448", pk_len: 57, sk_len: 57, out_len: 114, ss_len: 0 };
static ED25519: Info = Info { id: 0x0105, name: "Ed25519", pk_len: 32, sk_len: 32, out_len: 64, ss_len: 0 };

struct Ed448;
impl SigComponent for Ed448 {
    fn info(&self) -> &'static Info {
        &ED448
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let k = Ed448PrivateKey::generate(&mut Rng);
        Ok((k.public_key().to_bytes().to_vec(), k.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&ED448, "public key", pk, 57)
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let k = Ed448PrivateKey::from_bytes(sk.try_into().unwrap());
        Ok(k.sign(msg).to_bytes().to_vec())
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        let (Ok(pk), Ok(sig)) = (<[u8; 57]>::try_from(pk), <[u8; 114]>::try_from(sig)) else { return Ok(false) };
        Ok(Ed448PublicKey::from_bytes(pk).verify(msg, &Ed448Signature::from_bytes(sig)).is_ok())
    }
}

struct Ed25519;
impl SigComponent for Ed25519 {
    fn info(&self) -> &'static Info {
        &ED25519
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let k = Ed25519PrivateKey::generate(&mut Rng);
        Ok((k.public_key().to_bytes().to_vec(), k.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&ED25519, "public key", pk, 32)
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let k = Ed25519PrivateKey::from_bytes(sk.try_into().unwrap());
        Ok(k.sign(msg).to_bytes().to_vec())
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk), <[u8; 64]>::try_from(sig)) else { return Ok(false) };
        Ok(Ed25519PublicKey::from_bytes(pk).verify(msg, &Ed25519Signature::from_bytes(sig)).is_ok())
    }
}

// ------------------------------------------------------------------ BIP-340

static BIP340: Info = Info { id: 0x0106, name: "BIP340-secp256k1", pk_len: 32, sk_len: 32, out_len: 64, ss_len: 0 };

/// `msg32 = SHA-256(t || t || input)` with `t = SHA-256("U26-SIG-v1/BIP340")`.
fn bip340_msg32(msg: &[u8]) -> [u8; 32] {
    let t = sha256(b"U26-SIG-v1/BIP340");
    let mut v = Vec::with_capacity(64 + msg.len());
    v.extend_from_slice(&t);
    v.extend_from_slice(&t);
    v.extend_from_slice(msg);
    sha256(&v)
}

/// lift_x: x < p and x³ + 7 is a square mod p.
fn secp256k1_lift_ok(x: &[u8]) -> bool {
    let o = orders();
    if !be_lt(x, &o.secp256k1_p) {
        return false;
    }
    let p = BoxedUint::from_be_bytes(&o.secp256k1_p);
    let m = BoxedMontModulus::new(&p);
    let xx = BoxedUint::from_be_bytes(x);
    let x3 = m.mul_mod(&m.mul_mod(&xx, &xx), &xx);
    let rhs = m.add_mod(&x3, &BoxedUint::from_u64(7));
    // (p+1)/4
    let e = p.add(&BoxedUint::from_u64(1)).shr_bits(2);
    let y = m.pow_public(&rhs, &e);
    m.mul_mod(&y, &y).to_be_bytes(32) == rhs.to_be_bytes(32)
}

struct Bip340;
impl SigComponent for Bip340 {
    fn info(&self) -> &'static Info {
        &BIP340
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        loop {
            let sk: [u8; 32] = random_array();
            if let Ok(pk) = schnorr::public_key(&sk) {
                return Ok((pk.to_vec(), sk.to_vec()));
            }
        }
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&BIP340, "public key", pk, 32)?;
        if !secp256k1_lift_ok(pk) {
            return Err(Error::comp(BIP340.id, "x is not on the curve"));
        }
        Ok(())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        len_check(&BIP340, "private key", sk, 32)?;
        if !in_range_1(sk, &sub1(&orders().secp256k1)) {
            return Err(Error::comp(BIP340.id, "private scalar out of range"));
        }
        Ok(())
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let aux: [u8; 32] = random_array();
        let s = schnorr::sign(sk.try_into().unwrap(), &bip340_msg32(msg), &aux)
            .map_err(|e| Error::comp(BIP340.id, format!("{e:?}")))?;
        Ok(s.to_vec())
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk), <[u8; 64]>::try_from(sig)) else { return Ok(false) };
        Ok(schnorr::verify(&pk, &bip340_msg32(msg), &sig).is_ok())
    }
}

// ------------------------------------------------------------------ SM2 signatures

static SM2_SIG: Info = Info { id: 0x0107, name: "SM2-SM3", pk_len: 65, sk_len: 32, out_len: 64, ss_len: 0 };
const SM2_ID: &[u8] = b"ultimate2026";

struct Sm2Sig;
impl SigComponent for Sm2Sig {
    fn info(&self) -> &'static Info {
        &SM2_SIG
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        Wc::Sm2.keygen()
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        Wc::Sm2.pub_key(SM2_SIG.id, pk)?;
        Sm2PublicKey::from_sec1(pk).map_err(|_| Error::comp(SM2_SIG.id, "invalid point"))?;
        Ok(())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        Wc::Sm2.check_sk(&SM2_SIG, sk)
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let k = Sm2PrivateKey::from_bytes(sk).map_err(|_| Error::comp(SM2_SIG.id, "bad private key"))?;
        let s = k.sign(msg, SM2_ID, &mut Rng).map_err(|e| Error::comp(SM2_SIG.id, format!("{e:?}")))?;
        Ok(s.to_bytes())
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if !rs_in_range(sig, &orders().sm2) || pk.len() != 65 || pk[0] != 4 {
            return Ok(false);
        }
        let Ok(p) = Sm2PublicKey::from_sec1(pk) else { return Ok(false) };
        let Ok(s) = Sm2Signature::from_bytes(sig) else { return Ok(false) };
        Ok(p.verify(msg, &s, SM2_ID).is_ok())
    }
}

// ------------------------------------------------------------------ GOST R 34.10-2012 512 paramSetA

static GOST_SIG: Info =
    Info { id: 0x0108, name: "GOST2012-512A-Streebog512", pk_len: 128, sk_len: 64, out_len: 128, ss_len: 0 };
static GOST_DH: Info = Info { id: 0x2107, name: "ECDH-GOST2012-512A", pk_len: 128, sk_len: 64, out_len: 64, ss_len: 0 };

fn rev64(x: &[u8]) -> [u8; 64] {
    let mut o = [0u8; 64];
    for (i, b) in x.iter().enumerate() {
        o[63 - i] = *b;
    }
    o
}

/// U26 encodes GOST points big-endian `X || Y`; purecrypto little-endian halves.
fn gost_pub(id: u16, pk: &[u8]) -> Result<Gost512PublicKey> {
    if pk.len() != 128 {
        return Err(Error::comp(id, "bad public key length"));
    }
    let mut le = [0u8; 128];
    le[..64].copy_from_slice(&rev64(&pk[..64]));
    le[64..].copy_from_slice(&rev64(&pk[64..]));
    Gost512PublicKey::from_bytes(ParamSet512::A, &le).map_err(|_| Error::comp(id, "point not on curve"))
}

fn gost_priv(info: &Info, sk: &[u8]) -> Result<Gost512PrivateKey> {
    len_check(info, "private key", sk, 64)?;
    Gost512PrivateKey::from_be_bytes(ParamSet512::A, sk.try_into().unwrap())
        .map_err(|_| Error::comp(info.id, "private scalar out of range"))
}

fn gost_keygen() -> (Vec<u8>, Vec<u8>) {
    let k = Gost512PrivateKey::generate(ParamSet512::A, &mut Rng);
    let le = k.public_key().to_bytes();
    let mut pk = rev64(&le[..64]).to_vec();
    pk.extend_from_slice(&rev64(&le[64..]));
    let sk = rev64(&k.to_bytes()[..]).to_vec();
    (pk, sk)
}

struct GostSig;
impl SigComponent for GostSig {
    fn info(&self) -> &'static Info {
        &GOST_SIG
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok(gost_keygen())
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        gost_pub(GOST_SIG.id, pk).map(|_| ())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        gost_priv(&GOST_SIG, sk).map(|_| ())
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        // h = Streebog-512(input) (conventional byte order); purecrypto reads
        // the digest little-endian: e = OS2IP(reverse(h)) mod q (SPEC §5.2).
        let k = gost_priv(&GOST_SIG, sk)?;
        let s = k
            .sign_digest(&streebog512(msg), &mut Rng)
            .map_err(|e| Error::comp(GOST_SIG.id, format!("{e:?}")))?;
        let mut out = s.r().to_vec();
        out.extend_from_slice(s.s());
        Ok(out)
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if !rs_in_range(sig, &orders().gost) {
            return Ok(false);
        }
        let Ok(p) = gost_pub(GOST_SIG.id, pk) else { return Ok(false) };
        let s = Gost512Signature::from_components(sig[..64].try_into().unwrap(), sig[64..].try_into().unwrap());
        Ok(p.verify_digest(&streebog512(msg), &s).is_ok())
    }
}

struct GostDh;
impl NikeComponent for GostDh {
    fn info(&self) -> &'static Info {
        &GOST_DH
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok(gost_keygen())
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        gost_pub(GOST_DH.id, pk).map(|_| ())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        gost_priv(&GOST_DH, sk).map(|_| ())
    }
    fn dh(&self, sk: &[u8], pk: &[u8]) -> Result<Vec<u8>> {
        let k = gost_priv(&GOST_DH, sk)?;
        let p = gost_pub(GOST_DH.id, pk)?;
        let x = k.ecdhe(&p).map_err(|_| Error::comp(GOST_DH.id, "shared point is the identity"))?;
        Ok(rev64(&x[..]).to_vec())
    }
}

// ------------------------------------------------------------------ BLS12-381

static BLS: Info = Info { id: 0x0109, name: "BLS12381-G2-minpk-NUL", pk_len: 48, sk_len: 32, out_len: 96, ss_len: 0 };

struct Bls;
impl SigComponent for Bls {
    fn info(&self) -> &'static Info {
        &BLS
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let k = bls::SecretKey::random(&mut Rng);
        Ok((k.public_key().to_bytes().to_vec(), k.to_bytes().to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&BLS, "public key", pk, 48)?;
        bls::PublicKey::from_bytes(pk).map_err(|_| Error::comp(BLS.id, "invalid public key")).map(|_| ())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        len_check(&BLS, "private key", sk, 32)?;
        bls::SecretKey::from_bytes(sk.try_into().unwrap())
            .map_err(|_| Error::comp(BLS.id, "private scalar out of range"))
            .map(|_| ())
    }
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        len_check(&BLS, "private key", sk, 32)?;
        let k = bls::SecretKey::from_bytes(sk.try_into().unwrap())
            .map_err(|_| Error::comp(BLS.id, "private scalar out of range"))?;
        Ok(k.sign(bls::Scheme::Basic, msg).to_bytes().to_vec())
    }
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
        if pk.len() != 48 || sig.len() != 96 {
            return Ok(false);
        }
        let (Ok(p), Ok(s)) = (bls::PublicKey::from_bytes(pk), bls::Signature::from_bytes(sig)) else {
            return Ok(false);
        };
        Ok(p.verify(bls::Scheme::Basic, msg, &s).is_ok())
    }
}

// ------------------------------------------------------------------ X25519 / X448

struct Xdh {
    info: &'static Info,
}

impl NikeComponent for Xdh {
    fn info(&self) -> &'static Info {
        self.info
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        if self.info.pk_len == 56 {
            let k = X448PrivateKey::generate(&mut Rng);
            Ok((k.public_key().to_vec(), k.to_bytes().to_vec()))
        } else {
            let k = X25519PrivateKey::generate(&mut Rng);
            Ok((k.public_key().to_vec(), k.to_bytes().to_vec()))
        }
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(self.info, "public key", pk, self.info.pk_len)
    }
    fn dh(&self, sk: &[u8], pk: &[u8]) -> Result<Vec<u8>> {
        self.check_pk(pk)?;
        self.check_sk(sk)?;
        let z = if self.info.pk_len == 56 {
            purecrypto::ec::x448::x448(sk.try_into().unwrap(), pk.try_into().unwrap()).to_vec()
        } else {
            purecrypto::ec::x25519::x25519(sk.try_into().unwrap(), pk.try_into().unwrap()).to_vec()
        };
        if is_zero(&z) {
            return Err(Error::comp(self.info.id, "all-zero shared secret"));
        }
        Ok(z)
    }
}

// ------------------------------------------------------------------ registry

static ECDSA_P521: Ecdsa = Ecdsa {
    info: &Info { id: 0x0102, name: "ECDSA-P521-SHA512", pk_len: 133, sk_len: 66, out_len: 132, ss_len: 0 },
    c: Wc::P521,
};
static ECDSA_BP512: Ecdsa = Ecdsa {
    info: &Info { id: 0x0103, name: "ECDSA-brainpoolP512r1-SHA512", pk_len: 129, sk_len: 64, out_len: 128, ss_len: 0 },
    c: Wc::Bp512,
};

static NIKE_FFDH: ffdh::Ffdh = ffdh::Ffdh;
static NIKE_P521: Ecdh = Ecdh {
    info: &Info { id: 0x2102, name: "ECDH-P521", pk_len: 133, sk_len: 66, out_len: 66, ss_len: 0 },
    c: Wc::P521,
};
static NIKE_BP512: Ecdh = Ecdh {
    info: &Info { id: 0x2103, name: "ECDH-brainpoolP512r1", pk_len: 129, sk_len: 64, out_len: 64, ss_len: 0 },
    c: Wc::Bp512,
};
static NIKE_X448: Xdh = Xdh { info: &Info { id: 0x2104, name: "X448", pk_len: 56, sk_len: 56, out_len: 56, ss_len: 0 } };
static NIKE_X25519: Xdh =
    Xdh { info: &Info { id: 0x2105, name: "X25519", pk_len: 32, sk_len: 32, out_len: 32, ss_len: 0 } };
static NIKE_SM2: Ecdh = Ecdh {
    info: &Info { id: 0x2106, name: "ECDH-SM2", pk_len: 65, sk_len: 32, out_len: 32, ss_len: 0 },
    c: Wc::Sm2,
};
static NIKE_GOST: GostDh = GostDh;
static NIKE_CSIDH: super::csidh::CsidhNike = super::csidh::CsidhNike;

static KEM_FFDH: DhKem = DhKem {
    info: &Info { id: 0x1102, name: "DHKEM-ffdhe8192", pk_len: 1024, sk_len: 128, out_len: 1024, ss_len: 1024 },
    nike: &NIKE_FFDH,
};
static KEM_P521: DhKem = DhKem {
    info: &Info { id: 0x1103, name: "DHKEM-P521", pk_len: 133, sk_len: 66, out_len: 133, ss_len: 66 },
    nike: &NIKE_P521,
};
static KEM_BP512: DhKem = DhKem {
    info: &Info { id: 0x1104, name: "DHKEM-brainpoolP512r1", pk_len: 129, sk_len: 64, out_len: 129, ss_len: 64 },
    nike: &NIKE_BP512,
};
static KEM_X448: DhKem = DhKem {
    info: &Info { id: 0x1105, name: "DHKEM-X448", pk_len: 56, sk_len: 56, out_len: 56, ss_len: 56 },
    nike: &NIKE_X448,
};
static KEM_X25519: DhKem = DhKem {
    info: &Info { id: 0x1106, name: "DHKEM-X25519", pk_len: 32, sk_len: 32, out_len: 32, ss_len: 32 },
    nike: &NIKE_X25519,
};
static KEM_SM2: DhKem = DhKem {
    info: &Info { id: 0x1107, name: "DHKEM-SM2", pk_len: 65, sk_len: 32, out_len: 65, ss_len: 32 },
    nike: &NIKE_SM2,
};
static KEM_GOST: DhKem = DhKem {
    info: &Info { id: 0x1108, name: "DHKEM-GOST2012-512A", pk_len: 128, sk_len: 64, out_len: 128, ss_len: 64 },
    nike: &NIKE_GOST,
};

pub(super) fn sig(id: u16) -> Option<&'static dyn SigComponent> {
    Some(match id {
        0x0101 => &RsaPss,
        0x0102 => &ECDSA_P521,
        0x0103 => &ECDSA_BP512,
        0x0104 => &Ed448,
        0x0105 => &Ed25519,
        0x0106 => &Bip340,
        0x0107 => &Sm2Sig,
        0x0108 => &GostSig,
        0x0109 => &Bls,
        _ => return None,
    })
}

pub(super) fn kem(id: u16) -> Option<&'static dyn KemComponent> {
    Some(match id {
        0x1101 => &RsaKem,
        0x1102 => &KEM_FFDH,
        0x1103 => &KEM_P521,
        0x1104 => &KEM_BP512,
        0x1105 => &KEM_X448,
        0x1106 => &KEM_X25519,
        0x1107 => &KEM_SM2,
        0x1108 => &KEM_GOST,
        _ => return None,
    })
}

pub(super) fn nike(id: u16) -> Option<&'static dyn NikeComponent> {
    Some(match id {
        0x2101 => &NIKE_FFDH,
        0x2102 => &NIKE_P521,
        0x2103 => &NIKE_BP512,
        0x2104 => &NIKE_X448,
        0x2105 => &NIKE_X25519,
        0x2106 => &NIKE_SM2,
        0x2107 => &NIKE_GOST,
        0x2201 => &NIKE_CSIDH,
        _ => return None,
    })
}
