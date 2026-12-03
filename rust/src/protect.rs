//! SPEC §8.2: passphrase-protected private keys (Argon2id + scrypt, combined by TKDF).

use purecrypto::kdf::argon2::{Argon2Params, Argon2Type, argon2};
use purecrypto::kdf::scrypt::scrypt;

use crate::encoding::{Put, Reader, header, obj};
use crate::error::{Error, Result};
use crate::rng::random;
use crate::sym::{DemKeys, dem_open_single, dem_seal, thash, tkdf};

/// Cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub argon2_m_kib: u32,
    pub argon2_t: u32,
    pub argon2_p: u32,
    pub scrypt_log2_n: u8,
    pub scrypt_r: u32,
    pub scrypt_p: u32,
}

/// The SPEC minimum (and default).
pub const MIN_PARAMS: Params =
    Params { argon2_m_kib: 1 << 20, argon2_t: 4, argon2_p: 4, scrypt_log2_n: 20, scrypt_r: 8, scrypt_p: 1 };
/// The SPEC maximum.
pub const MAX_PARAMS: Params =
    Params { argon2_m_kib: 1 << 22, argon2_t: 64, argon2_p: 255, scrypt_log2_n: 24, scrypt_r: 32, scrypt_p: 16 };
/// Test-mode parameters of docs/cli.md (`--test-params`).
pub const TEST_PARAMS: Params =
    Params { argon2_m_kib: 1024, argon2_t: 1, argon2_p: 1, scrypt_log2_n: 10, scrypt_r: 8, scrypt_p: 1 };

impl Default for Params {
    fn default() -> Self {
        MIN_PARAMS
    }
}

impl Params {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(21);
        v.put_u32(self.argon2_m_kib);
        v.put_u32(self.argon2_t);
        v.put_u32(self.argon2_p);
        v.put_u8(self.scrypt_log2_n);
        v.put_u32(self.scrypt_r);
        v.put_u32(self.scrypt_p);
        v
    }
    fn le(&self, o: &Params) -> bool {
        self.argon2_m_kib <= o.argon2_m_kib
            && self.argon2_t <= o.argon2_t
            && self.argon2_p <= o.argon2_p
            && self.scrypt_log2_n <= o.scrypt_log2_n
            && self.scrypt_r <= o.scrypt_r
            && self.scrypt_p <= o.scrypt_p
    }
    pub fn within_maximum(&self) -> bool {
        self.le(&MAX_PARAMS)
    }
    pub fn meets_minimum(&self) -> bool {
        MIN_PARAMS.le(self)
    }
}

fn pw_key(pass: &[u8], salt: &[u8], p: &Params) -> Result<Vec<u8>> {
    let ap = Argon2Params {
        t_cost: p.argon2_t,
        m_cost_kib: p.argon2_m_kib,
        parallelism: p.argon2_p,
        variant: Argon2Type::Argon2id,
        version: 0x13,
    };
    let mut p1 = [0u8; 64];
    argon2(&ap, pass, salt, &[], &[], &mut p1).map_err(|e| Error::param(format!("Argon2id: {e:?}")))?;
    let mut p2 = [0u8; 64];
    scrypt(pass, salt, p.scrypt_log2_n, p.scrypt_r, p.scrypt_p, &mut p2)
        .map_err(|e| Error::param(format!("scrypt: {e:?}")))?;
    Ok(tkdf(&[p1, p2].concat(), b"U26-protect-v1", 64))
}

/// Protects an encoded private key.
pub fn protect(private_key: &[u8], pass: &[u8], params: &Params, test_mode: bool) -> Result<Vec<u8>> {
    if !params.within_maximum() {
        return Err(Error::param("parameters above the SPEC §8.2 maximum"));
    }
    if !params.meets_minimum() && !test_mode {
        return Err(Error::param("parameters below the SPEC §8.2 minimum (test mode only)"));
    }
    let salt = random(32);
    let pe = params.encode();
    let binding = thash(&[&salt[..], &pe].concat());
    let keys = DemKeys::derive(&pw_key(pass, &salt, params)?, b"U26-protect-v1 dem", &binding);
    let mut out = header(obj::PROTECTED);
    out.put(&salt);
    out.put(&pe);
    out.put(&dem_seal(&keys, &binding, b"", 0, true, private_key)?);
    Ok(out)
}

/// Recovers the encoded private key. Wrong passphrase → `Error::Crypto`;
/// refused parameters → `Error::Crypto` as well (a check failure).
pub fn unprotect(blob: &[u8], pass: &[u8], test_mode: bool) -> Result<Vec<u8>> {
    let mut r = Reader::new(blob);
    r.header(obj::PROTECTED)?;
    let salt = r.take(32)?.to_vec();
    let params = Params {
        argon2_m_kib: r.u32()?,
        argon2_t: r.u32()?,
        argon2_p: r.u32()?,
        scrypt_log2_n: r.u8()?,
        scrypt_r: r.u32()?,
        scrypt_p: r.u32()?,
    };
    if !params.within_maximum() {
        return Err(Error::crypto("parameters above the SPEC §8.2 maximum"));
    }
    if !params.meets_minimum() && !test_mode {
        return Err(Error::crypto("parameters below the SPEC §8.2 minimum"));
    }
    let pe = params.encode();
    let binding = thash(&[&salt[..], &pe].concat());
    let keys = DemKeys::derive(&pw_key(pass, &salt, &params)?, b"U26-protect-v1 dem", &binding);
    dem_open_single(&keys, &binding, b"", &blob[r.pos()..])
        .map_err(|_| Error::crypto("wrong passphrase or corrupted key"))
}
