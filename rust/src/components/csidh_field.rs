//! `F_p` arithmetic for CSIDH-4096 (Montgomery form).
//!
//! Two interchangeable backends with the same interface:
//! * [`native`]: purecrypto's `bignum::MontModulus<64>` (64-bit limbs), used on
//!   64-bit targets;
//! * [`portable32`]: a plain CIOS Montgomery multiplication on 32-bit limbs,
//!   used on `wasm32`, where 64×64→128-bit products are emulated and about six
//!   times slower than the native 32×32→64-bit multiply.
//!
//! Both keep every element fully reduced (`< p`), so `==` is field equality.
//! Neither is constant time with respect to the CSIDH strategy (the callers
//! are not), but the arithmetic itself has no data-dependent branches except
//! the final conditional subtraction.

#[cfg(not(target_arch = "wasm32"))]
pub use native::{Field, Fp};
#[cfg(target_arch = "wasm32")]
pub use portable32::{Field, Fp};

/// Byte length of an element.
pub const BYTES: usize = 512;

#[cfg(not(target_arch = "wasm32"))]
pub mod native {
    use purecrypto::bignum::{MontModulus, Uint};

    pub type Fp = Uint<64>;

    pub struct Field {
        p: Fp,
        m: MontModulus<64>,
    }

    impl Field {
        pub fn new(p_be: &[u8]) -> Field {
            let p = Fp::from_be_bytes(p_be);
            Field { p, m: MontModulus::new(p) }
        }
        #[inline]
        pub fn mul(&self, a: &Fp, b: &Fp) -> Fp {
            self.m.mont_mul(a, b)
        }
        #[inline]
        pub fn sqr(&self, a: &Fp) -> Fp {
            self.m.mont_sqr(a)
        }
        #[inline]
        pub fn add(&self, a: &Fp, b: &Fp) -> Fp {
            self.m.add_mod(a, b)
        }
        #[inline]
        pub fn sub(&self, a: &Fp, b: &Fp) -> Fp {
            self.m.sub_mod(a, b)
        }
        pub fn zero(&self) -> Fp {
            Fp::ZERO
        }
        pub fn one(&self) -> Fp {
            self.m.to_mont(&Fp::ONE)
        }
        #[inline]
        pub fn is_zero(&self, a: &Fp) -> bool {
            a.as_limbs().iter().all(|&l| l == 0)
        }
        /// Big-endian integer → Montgomery form; `None` if `≥ p`.
        pub fn from_be(&self, b: &[u8]) -> Option<Fp> {
            let x = Fp::from_be_bytes(b);
            if x.sbb(&self.p, 0).1 == 0 {
                return None;
            }
            Some(self.m.to_mont(&x))
        }
        pub fn to_be(&self, a: &Fp) -> Vec<u8> {
            let mut out = vec![0u8; super::BYTES];
            self.m.from_mont(a).write_be_bytes(&mut out);
            out
        }
    }
}

/// Portable 32-bit-limb Montgomery arithmetic (also compiled natively, for tests).
#[allow(dead_code)]
pub mod portable32 {
    const N: usize = 128;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Fp([u32; N]);

    pub struct Field {
        p: [u32; N],
        n_prime: u32,
        r2: Fp,
        one: Fp,
    }

    fn from_be_raw(b: &[u8]) -> [u32; N] {
        assert_eq!(b.len(), 4 * N);
        let mut l = [0u32; N];
        for (i, c) in b.rchunks(4).enumerate() {
            l[i] = u32::from_be_bytes(c.try_into().unwrap());
        }
        l
    }

    /// `a ≥ b` for equal-width little-endian limbs.
    fn geq(a: &[u32; N], b: &[u32; N]) -> bool {
        for i in (0..N).rev() {
            if a[i] != b[i] {
                return a[i] > b[i];
            }
        }
        true
    }

    fn sub_in_place(a: &mut [u32; N], b: &[u32; N]) -> u32 {
        let mut borrow = 0u64;
        for i in 0..N {
            let d = (a[i] as u64).wrapping_sub(b[i] as u64).wrapping_sub(borrow);
            a[i] = d as u32;
            borrow = (d >> 63) & 1;
        }
        borrow as u32
    }

    fn add_in_place(a: &mut [u32; N], b: &[u32; N]) -> u32 {
        let mut c = 0u64;
        for i in 0..N {
            let s = a[i] as u64 + b[i] as u64 + c;
            a[i] = s as u32;
            c = s >> 32;
        }
        c as u32
    }

    impl Field {
        pub fn new(p_be: &[u8]) -> Field {
            let p = from_be_raw(p_be);
            // -p^{-1} mod 2^32 (Newton iteration).
            let mut inv: u32 = 1;
            for _ in 0..5 {
                inv = inv.wrapping_mul(2u32.wrapping_sub(p[0].wrapping_mul(inv)));
            }
            let mut f = Field { p, n_prime: inv.wrapping_neg(), r2: Fp([0; N]), one: Fp([0; N]) };
            // R mod p, then R^2 mod p by doubling.
            let mut x = [0u32; N];
            x[0] = 1;
            let mut x = Fp(x);
            for _ in 0..(32 * N) {
                x = f.add(&x, &x);
            }
            f.one = x; // R mod p = Montgomery 1
            for _ in 0..(32 * N) {
                x = f.add(&x, &x);
            }
            f.r2 = x;
            f
        }

        /// CIOS Montgomery multiplication.
        pub fn mul(&self, a: &Fp, b: &Fp) -> Fp {
            let (a, b, p) = (&a.0, &b.0, &self.p);
            let mut t = [0u32; N + 2];
            for &ai in a.iter() {
                let ai = ai as u64;
                let mut c = 0u64;
                for j in 0..N {
                    let s = t[j] as u64 + ai * b[j] as u64 + c;
                    t[j] = s as u32;
                    c = s >> 32;
                }
                let s = t[N] as u64 + c;
                t[N] = s as u32;
                t[N + 1] = (s >> 32) as u32;
                let m = t[0].wrapping_mul(self.n_prime) as u64;
                let mut c = (t[0] as u64 + m * p[0] as u64) >> 32;
                for j in 1..N {
                    let s = t[j] as u64 + m * p[j] as u64 + c;
                    t[j - 1] = s as u32;
                    c = s >> 32;
                }
                let s = t[N] as u64 + c;
                t[N - 1] = s as u32;
                t[N] = t[N + 1] + (s >> 32) as u32;
                t[N + 1] = 0;
            }
            let mut r = [0u32; N];
            r.copy_from_slice(&t[..N]);
            if t[N] != 0 || geq(&r, p) {
                sub_in_place(&mut r, p);
            }
            Fp(r)
        }
        pub fn sqr(&self, a: &Fp) -> Fp {
            self.mul(a, a)
        }
        pub fn add(&self, a: &Fp, b: &Fp) -> Fp {
            let mut r = a.0;
            let c = add_in_place(&mut r, &b.0);
            if c != 0 || geq(&r, &self.p) {
                sub_in_place(&mut r, &self.p);
            }
            Fp(r)
        }
        pub fn sub(&self, a: &Fp, b: &Fp) -> Fp {
            let mut r = a.0;
            if sub_in_place(&mut r, &b.0) != 0 {
                add_in_place(&mut r, &self.p);
            }
            Fp(r)
        }
        pub fn zero(&self) -> Fp {
            Fp([0; N])
        }
        pub fn one(&self) -> Fp {
            self.one
        }
        pub fn is_zero(&self, a: &Fp) -> bool {
            a.0.iter().all(|&l| l == 0)
        }
        pub fn from_be(&self, b: &[u8]) -> Option<Fp> {
            let x = from_be_raw(b);
            if geq(&x, &self.p) {
                return None;
            }
            Some(self.mul(&Fp(x), &self.r2))
        }
        pub fn to_be(&self, a: &Fp) -> Vec<u8> {
            let mut one = [0u32; N];
            one[0] = 1;
            let x = self.mul(a, &Fp(one));
            let mut out = Vec::with_capacity(super::BYTES);
            for l in x.0.iter().rev() {
                out.extend_from_slice(&l.to_be_bytes());
            }
            out
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::{native, portable32};

    #[test]
    fn portable32_matches_native() {
        let p = crate::components::csidh::p_bytes();
        let fa = native::Field::new(&p);
        let fb = portable32::Field::new(&p);
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut rnd = || {
            let mut v = vec![0u8; 512];
            for b in v.iter_mut() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *b = seed as u8;
            }
            v[0] &= 0x07;
            v
        };
        for _ in 0..50 {
            let (x, y) = (rnd(), rnd());
            let (xa, ya) = (fa.from_be(&x).unwrap(), fa.from_be(&y).unwrap());
            let (xb, yb) = (fb.from_be(&x).unwrap(), fb.from_be(&y).unwrap());
            assert_eq!(fa.to_be(&fa.mul(&xa, &ya)), fb.to_be(&fb.mul(&xb, &yb)));
            assert_eq!(fa.to_be(&fa.add(&xa, &ya)), fb.to_be(&fb.add(&xb, &yb)));
            assert_eq!(fa.to_be(&fa.sub(&xa, &ya)), fb.to_be(&fb.sub(&xb, &yb)));
            assert_eq!(fa.to_be(&fa.sqr(&xa)), fb.to_be(&fb.sqr(&xb)));
            assert_eq!(fb.to_be(&xb), x);
        }
        assert_eq!(fa.to_be(&fa.one()), fb.to_be(&fb.one()));
        assert!(fb.from_be(&p).is_none());
    }
}
