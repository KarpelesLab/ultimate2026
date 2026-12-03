//! ffdhe8192 (RFC 7919) finite-field DH: NIKE 0x2101 and DH-KEM 0x1102.

use std::sync::OnceLock;

use purecrypto::bignum::{BoxedMontModulus, BoxedUint};

use super::{Info, NikeComponent, len_check};
use crate::error::{Error, Result};
use crate::rng::random_array;

pub(crate) static INFO: Info =
    Info { id: 0x2101, name: "ffdhe8192", pk_len: 1024, sk_len: 128, out_len: 1024, ss_len: 0 };

struct Group {
    p: BoxedUint,
    p_minus_1: BoxedUint,
    p_minus_2: BoxedUint,
    q: BoxedUint,
    mont: BoxedMontModulus,
}

fn group() -> &'static Group {
    static G: OnceLock<Group> = OnceLock::new();
    G.get_or_init(|| {
        let p = purecrypto::dh::ffdhe8192().p().clone();
        let one = BoxedUint::from_u64(1);
        let p_minus_1 = p.sub(&one);
        let p_minus_2 = p_minus_1.sub(&one);
        let q = p.shr_bits(1);
        let mont = BoxedMontModulus::new(&p);
        Group { p, p_minus_1, p_minus_2, q, mont }
    })
}

/// `I2OSP(p, 1024)` of ffdhe8192 (for the constants vector).
pub fn ffdhe8192_p_bytes() -> Vec<u8> {
    group().p.to_be_bytes(1024)
}

fn be(x: &BoxedUint) -> Vec<u8> {
    x.to_be_bytes(1024)
}

pub(crate) struct Ffdh;

impl Ffdh {
    fn parse_pk(&self, pk: &[u8]) -> Result<BoxedUint> {
        len_check(&INFO, "public key", pk, 1024)?;
        let g = group();
        let y = BoxedUint::from_be_bytes(pk);
        let two = BoxedUint::from_u64(2);
        if y.lt(&two) || g.p_minus_2.lt(&y) {
            return Err(Error::comp(INFO.id, "public value outside [2, p-2]"));
        }
        let t = g.mont.pow_public(&y, &g.q);
        if !is_small(&be(&t), 1) {
            return Err(Error::comp(INFO.id, "public value outside the prime-order subgroup"));
        }
        Ok(y)
    }

    fn raw_dh(&self, sk: &[u8], y: &BoxedUint) -> Result<Vec<u8>> {
        self.check_sk(sk)?;
        let g = group();
        let x = BoxedUint::from_be_bytes(sk);
        let z = g.mont.pow_bits(y, &x, 1024);
        let zb = be(&z);
        if is_small(&zb, 0) || is_small(&zb, 1) || zb == be(&g.p_minus_1) {
            return Err(Error::comp(INFO.id, "degenerate shared value"));
        }
        Ok(zb)
    }
}

fn is_small(b: &[u8], v: u8) -> bool {
    b[..b.len() - 1].iter().all(|&x| x == 0) && b[b.len() - 1] == v
}

impl NikeComponent for Ffdh {
    fn info(&self) -> &'static Info {
        &INFO
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        loop {
            let sk: [u8; 128] = random_array();
            if sk.iter().all(|&b| b == 0) {
                continue;
            }
            let g = group();
            let x = BoxedUint::from_be_bytes(&sk);
            let y = g.mont.pow_bits(&BoxedUint::from_u64(2), &x, 1024);
            return Ok((be(&y), sk.to_vec()));
        }
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        self.parse_pk(pk).map(|_| ())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        len_check(&INFO, "private key", sk, 128)?;
        if sk.iter().all(|&b| b == 0) {
            return Err(Error::comp(INFO.id, "private exponent is zero"));
        }
        Ok(())
    }
    fn dh(&self, sk: &[u8], pk: &[u8]) -> Result<Vec<u8>> {
        let y = self.parse_pk(pk)?;
        self.raw_dh(sk, &y)
    }
}
