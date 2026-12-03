//! CSIDH-4096 (SPEC §3.6), NIKE component 0x2201.
//!
//! Montgomery curves `E_A : y² = x³ + A·x² + x` over `F_p` with
//! `p = 4·∏ℓ_i − 1`, `ℓ_i` = the first 418 odd primes except 1151 (the SQALE
//! CSIDH-4096 prime). Field arithmetic is purecrypto's fixed-width Montgomery
//! arithmetic (`MontModulus<64>`). Points are x-only projective `(X : Z)`;
//! within a round the curve is kept projectively in twisted-Edwards form
//! `(a : d) = (A + 2C : A − 2C)`. Isogenies use Vélu's formulas in the
//! Costello–Hisil / Meyer–Reith form.
//!
//! **Constant time** with respect to the private key. Private keys are ±1
//! exponents, so every prime gets exactly one isogeny and only its direction
//! is secret. Each round samples one point on the curve and one on its twist,
//! and a constant-time swap picks the kernel generator at each prime
//! (dummy-free two-point method, Cervantes-Vázquez–Chenu–Chi-Domínguez–De Feo–
//! Rodríguez-Henríquez–Smith, LATINCRYPT 2019). The evaluation strategy
//! depends only on the set of primes, and the code never branches on whether
//! a point is at infinity except for the kernel generator itself. That
//! event (the sampled point has no `ℓ` part, probability `1/ℓ`) has the same
//! distribution for either sign, so the retry rounds reveal only randomness.

use std::sync::OnceLock;

use super::csidh_field::{Field, Fp};
use super::{Info, NikeComponent, len_check};
use crate::error::{Error, Result};
use crate::rng::random_array;

pub(crate) static INFO: Info = Info { id: 0x2201, name: "CSIDH-4096", pk_len: 512, sk_len: 53, out_len: 512, ss_len: 0 };

/// Number of small primes.
pub const N: usize = 417;
/// Private-key length.
pub const SK_LEN: usize = 53;
/// Public-key / shared-value length.
pub const PK_LEN: usize = 512;

struct Params {
    ells: Vec<u64>,
    p_be: Vec<u8>,
    f: Field,
    one: Fp,
    two: Fp,
    /// (p − 1)/2 as little-endian limbs (Legendre exponent).
    legendre_exp: Vec<u64>,
    /// p − 2 (inversion exponent).
    inv_exp: Vec<u64>,
    /// Bit length of the bound 4·√p for the supersingularity test (d² > 16p).
    bound_sq: Vec<u64>,
}

fn params() -> &'static Params {
    static P: OnceLock<Params> = OnceLock::new();
    P.get_or_init(|| {
        let mut odd = Vec::new();
        let mut n = 3u64;
        while odd.len() < 418 {
            if (3..).step_by(2).take_while(|q| q * q <= n).all(|q| n % q != 0) {
                odd.push(n);
            }
            n += 2;
        }
        assert_eq!(*odd.last().unwrap(), 2897);
        let ells: Vec<u64> = odd.into_iter().filter(|&l| l != 1151).collect();
        assert_eq!(ells.len(), N);
        // p + 1 = 4·∏ℓ
        let mut pp1 = vec![4u64];
        for &l in &ells {
            mul_small(&mut pp1, l);
        }
        let mut p_limbs = pp1.clone();
        sub_small(&mut p_limbs, 1);
        let p_be = limbs_to_be(&p_limbs);
        let f = Field::new(&p_be);
        let mut pm1 = p_limbs.clone();
        sub_small(&mut pm1, 1);
        let legendre_exp = shr1(&pm1);
        let mut inv_exp = p_limbs.clone();
        sub_small(&mut inv_exp, 2);
        let mut bound_sq = p_limbs.clone();
        mul_small(&mut bound_sq, 16);
        let one = f.one();
        let two = f.add(&one, &one);
        Params { ells, p_be, f, one, two, legendre_exp, inv_exp, bound_sq }
    })
}

/// `p` as 512 big-endian bytes (for the constants vector).
pub fn p_bytes() -> Vec<u8> {
    params().p_be.clone()
}

// ------------------------------------------------------------------ small multi-precision helpers

fn mul_small(a: &mut Vec<u64>, k: u64) {
    let mut carry = 0u128;
    for x in a.iter_mut() {
        let t = (*x as u128) * (k as u128) + carry;
        *x = t as u64;
        carry = t >> 64;
    }
    if carry != 0 {
        a.push(carry as u64);
    }
}

fn sub_small(a: &mut [u64], k: u64) {
    let mut borrow = k;
    for x in a.iter_mut() {
        let (r, b) = x.overflowing_sub(borrow);
        *x = r;
        borrow = b as u64;
        if borrow == 0 {
            break;
        }
    }
}

fn shr1(a: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; a.len()];
    for i in 0..a.len() {
        out[i] = a[i] >> 1;
        if i + 1 < a.len() {
            out[i] |= a[i + 1] << 63;
        }
    }
    out
}

fn bits(a: &[u64]) -> usize {
    for i in (0..a.len()).rev() {
        if a[i] != 0 {
            return 64 * i + 64 - a[i].leading_zeros() as usize;
        }
    }
    0
}

fn bit(a: &[u64], i: usize) -> bool {
    (a[i / 64] >> (i % 64)) & 1 == 1
}

/// `a > b` for little-endian limb vectors.
fn gt(a: &[u64], b: &[u64]) -> bool {
    let n = a.len().max(b.len());
    for i in (0..n).rev() {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

fn mul_big(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u128;
        for (j, &y) in b.iter().enumerate() {
            let t = (x as u128) * (y as u128) + out[i + j] as u128 + carry;
            out[i + j] = t as u64;
            carry = t >> 64;
        }
        out[i + b.len()] = carry as u64;
    }
    out
}

fn limbs_to_be(limbs: &[u64]) -> Vec<u8> {
    let mut out = vec![0u8; PK_LEN];
    for (i, l) in limbs.iter().enumerate().take(PK_LEN / 8) {
        out[PK_LEN - 8 * (i + 1)..PK_LEN - 8 * i].copy_from_slice(&l.to_be_bytes());
    }
    out
}

fn prod(idx: &[usize]) -> Vec<u64> {
    let ells = &params().ells;
    let mut r = vec![1u64];
    for &i in idx {
        mul_small(&mut r, ells[i]);
    }
    r
}

// ------------------------------------------------------------------ field

#[inline]
fn mul(a: &Fp, b: &Fp) -> Fp {
    params().f.mul(a, b)
}
#[inline]
fn sqr(a: &Fp) -> Fp {
    params().f.sqr(a)
}
#[inline]
fn add(a: &Fp, b: &Fp) -> Fp {
    params().f.add(a, b)
}
#[inline]
fn sub(a: &Fp, b: &Fp) -> Fp {
    params().f.sub(a, b)
}
#[inline]
fn is_zero(a: &Fp) -> bool {
    params().f.is_zero(a)
}

fn pow(a: &Fp, e: &[u64]) -> Fp {
    let mut r = params().one;
    for i in (0..bits(e)).rev() {
        r = sqr(&r);
        if bit(e, i) {
            r = mul(&r, a);
        }
    }
    r
}

fn inv(a: &Fp) -> Fp {
    pow(a, &params().inv_exp)
}

/// Legendre symbol of a Montgomery-form element: 1, −1 or 0.
fn legendre(a: &Fp) -> i8 {
    if is_zero(a) {
        return 0;
    }
    let r = pow(a, &params().legendre_exp);
    if r == params().one { 1 } else { -1 }
}

/// Big-endian bytes → field element; `None` if `≥ p`.
fn from_bytes(b: &[u8]) -> Option<Fp> {
    params().f.from_be(b)
}

fn to_bytes(a: &Fp) -> Vec<u8> {
    params().f.to_be(a)
}

fn random_fp() -> Fp {
    loop {
        let mut b: [u8; PK_LEN] = random_array();
        b[0] &= 0x0F; // p < 2^4095
        if let Some(x) = from_bytes(&b) {
            return x;
        }
    }
}

// ------------------------------------------------------------------ x-only Montgomery arithmetic

#[derive(Clone, Copy)]
struct Pt {
    x: Fp,
    z: Fp,
}

impl Pt {
    fn is_inf(&self) -> bool {
        is_zero(&self.z)
    }
}

/// Swaps `p` and `q` when `swap` is 1, in constant time.
fn cswap_pt(p: &mut Pt, q: &mut Pt, swap: u64) {
    let f = &params().f;
    f.cswap(&mut p.x, &mut q.x, swap);
    f.cswap(&mut p.z, &mut q.z, swap);
}

/// `(A24p : C24) = (A + 2C : 4C)`; any common scaling is allowed.
#[derive(Clone, Copy)]
struct Curve24 {
    a24: Fp,
    c24: Fp,
}

fn xdbl(p: &Pt, c: &Curve24) -> Pt {
    let t0 = sqr(&sub(&p.x, &p.z));
    let t1 = sqr(&add(&p.x, &p.z));
    let z2 = mul(&c.c24, &t0);
    let x2 = mul(&z2, &t1);
    let t1 = sub(&t1, &t0);
    let t0 = mul(&c.a24, &t1);
    let z2 = mul(&add(&z2, &t0), &t1);
    Pt { x: x2, z: z2 }
}

fn xadd(p: &Pt, q: &Pt, d: &Pt) -> Pt {
    let u = mul(&sub(&p.x, &p.z), &add(&q.x, &q.z));
    let v = mul(&add(&p.x, &p.z), &sub(&q.x, &q.z));
    Pt { x: mul(&d.z, &sqr(&add(&u, &v))), z: mul(&d.x, &sqr(&sub(&u, &v))) }
}

/// Montgomery ladder `[k]P` for a public `k`. No branch on `P`: a point at
/// infinity (`Z = 0`) stays at infinity.
fn xmul(p: &Pt, k: &[u64], c: &Curve24) -> Pt {
    let nb = bits(k);
    if nb == 0 {
        return Pt { x: params().one, z: params().f.zero() };
    }
    let mut r0 = *p;
    let mut r1 = xdbl(p, c);
    for i in (0..nb - 1).rev() {
        if bit(k, i) {
            r0 = xadd(&r0, &r1, p);
            r1 = xdbl(&r1, c);
        } else {
            r1 = xadd(&r0, &r1, p);
            r0 = xdbl(&r0, c);
        }
    }
    r0
}

/// Projective twisted-Edwards curve `(a : d)`.
#[derive(Clone, Copy)]
struct Ed {
    a: Fp,
    d: Fp,
}

impl Ed {
    fn from_affine_a(a_mont: &Fp) -> Ed {
        let pr = params();
        Ed { a: add(a_mont, &pr.two), d: sub(a_mont, &pr.two) }
    }
    /// `A24p : C24 = a : (a − d)`.
    fn c24(&self) -> Curve24 {
        Curve24 { a24: self.a, c24: sub(&self.a, &self.d) }
    }
    /// Affine `A = 2(a + d)/(a − d)`.
    fn affine(&self) -> Fp {
        let num = add(&add(&self.a, &self.d), &add(&self.a, &self.d));
        mul(&num, &inv(&sub(&self.a, &self.d)))
    }
}

fn pow_small(a: &Fp, e: u64) -> Fp {
    let mut r = params().one;
    for i in (0..64 - e.leading_zeros()).rev() {
        r = sqr(&r);
        if (e >> i) & 1 == 1 {
            r = mul(&r, a);
        }
    }
    r
}

/// Odd-degree `ℓ` isogeny with kernel `<K>`; returns the codomain and pushes `pts`.
fn isogeny(e: &Ed, k: &Pt, ell: u64, pts: &mut [Pt]) -> Ed {
    let c = e.c24();
    let half = ((ell - 1) / 2) as usize;
    // (X+Z) and (X−Z) of each push point.
    let sd: Vec<(Fp, Fp)> = pts.iter().map(|p| (add(&p.x, &p.z), sub(&p.x, &p.z))).collect();
    let mut accx: Vec<Fp> = vec![params().one; pts.len()];
    let mut accz: Vec<Fp> = vec![params().one; pts.len()];
    let mut prod_plus = params().one;
    let mut prod_minus = params().one;

    let mut prev = *k;
    let mut cur = *k;
    for i in 1..=half {
        if i == 2 {
            prev = *k;
            cur = xdbl(k, &c);
        } else if i >= 3 {
            let next = xadd(&cur, k, &prev);
            prev = cur;
            cur = next;
        }
        let pi = add(&cur.x, &cur.z);
        let mi = sub(&cur.x, &cur.z);
        prod_plus = mul(&prod_plus, &pi);
        prod_minus = mul(&prod_minus, &mi);
        for (j, (s, d)) in sd.iter().enumerate() {
            let t0 = mul(d, &pi);
            let t1 = mul(s, &mi);
            accx[j] = mul(&accx[j], &add(&t0, &t1));
            accz[j] = mul(&accz[j], &sub(&t0, &t1));
        }
    }
    // Points at infinity (Z = 0) stay there, so no branch is needed.
    for (j, p) in pts.iter_mut().enumerate() {
        p.x = mul(&p.x, &sqr(&accx[j]));
        p.z = mul(&p.z, &sqr(&accz[j]));
    }
    let p8 = sqr(&sqr(&sqr(&prod_plus)));
    let m8 = sqr(&sqr(&sqr(&prod_minus)));
    Ed { a: mul(&pow_small(&e.a, ell), &p8), d: mul(&pow_small(&e.d, ell), &m8) }
}

/// `[e] ⋆ E_A` for an exponent vector with entries in {−1, 0, 1}.
///
/// The signs are handled in constant time. Which entries are 0 is treated as
/// public: private keys never have one (`sk_to_exps` gives ±1 only), and the
/// zero entries exist for the test vectors.
pub fn group_action(a_in: &[u8], exps: &[i8]) -> Result<Vec<u8>> {
    if exps.len() != N || a_in.len() != PK_LEN {
        return Err(Error::param("CSIDH: bad input length"));
    }
    if exps.iter().any(|&x| !(-1..=1).contains(&x)) {
        return Err(Error::param("CSIDH: exponents must be −1, 0 or 1"));
    }
    let pr = params();
    let mut a = from_bytes(a_in).ok_or_else(|| Error::param("CSIDH: A ≥ p"))?;
    // swap[i] = 1 for e_i = −1 (the kernel comes from the twist): the sign bit.
    let swap: Vec<u64> = exps.iter().map(|&x| ((x as u8) >> 7) as u64).collect();
    // Primes still to process. Its contents depend on the exponents' zero
    // pattern and on the random points only.
    let mut todo: Vec<usize> = (0..N).filter(|&i| exps[i] != 0).collect();
    let mut rounds = 0u32;
    while !todo.is_empty() {
        rounds += 1;
        if rounds > 64 {
            return Err(Error::comp(INFO.id, "group action did not terminate"));
        }
        let mut curve = Ed::from_affine_a(&a);
        let c24 = curve.c24();
        let (plus, minus) = sample_pair(&a);
        // [(p+1)/k]: clear 4 and every prime that is not processed this round.
        let mut cof = vec![4u64];
        for i in 0..N {
            if todo.binary_search(&i).is_err() {
                mul_small(&mut cof, pr.ells[i]);
            }
        }
        let pair = [xmul(&plus, &cof, &c24), xmul(&minus, &cof, &c24)];
        let ells: Vec<u64> = todo.iter().map(|&i| pr.ells[i]).collect();
        let mut walk = Walk { set: &todo, st: strategy(&ells), swap: &swap, stack: Vec::new(), failed: Vec::new() };
        walk.rec(&mut curve, pair, 0, todo.len());
        todo = walk.failed;
        a = curve.affine();
    }
    Ok(to_bytes(&a))
}

/// A random point on `E_A` (`x³ + Ax² + x` a square) and one on its twist (a
/// non-square). The loop depends on the random abscissas only.
fn sample_pair(a: &Fp) -> (Pt, Pt) {
    let pr = params();
    let (mut plus, mut minus) = (None, None);
    while plus.is_none() || minus.is_none() {
        let x = random_fp();
        let rhs = mul(&x, &add(&mul(&x, &add(&x, a)), &pr.one)); // x³ + A x² + x
        match legendre(&rhs) {
            1 if plus.is_none() => plus = Some(Pt { x, z: pr.one }),
            -1 if minus.is_none() => minus = Some(Pt { x, z: pr.one }),
            _ => {}
        }
    }
    (plus.expect("set"), minus.expect("set"))
}

/// An evaluation strategy for one round: for every sub-range `[lo, hi)` of the
/// round's (ascending) prime set, the split point and which half goes first.
///
/// Every node carries a pair of points (curve and twist). Cost model (field
/// multiplications): a Montgomery-ladder bit costs 12, an ℓ-isogeny costs
/// about 4ℓ for the kernel and 2ℓ per point pushed through it. At a node
/// splitting into a first half `F` and a second half `G`, both points are
/// multiplied by `∏G` before `F`, then by `∏F` before `G` (the point of the
/// opposite sign keeps the `F` primes, which the second multiplication
/// clears), so the ladders cost `2·L(range)` whatever the split, and the pair
/// kept for `G` is pushed through every isogeny of `F`:
/// `C(range) = 2·L(range) + min over splits of C(F) + C(G) + 2·W(F)`.
struct Strategy {
    n: usize,
    /// `choice[lo * n + hi - 1] = (m, first_is_left)`.
    choice: Vec<(u32, bool)>,
}

fn strategy(ells: &[u64]) -> Strategy {
    let n = ells.len();
    let ladder: Vec<f64> = ells.iter().map(|&l| 12.0 * (l as f64).log2()).collect();
    let push: Vec<f64> = ells.iter().map(|&l| 2.0 * l as f64 + 4.0).collect();
    let kern: Vec<f64> = ells.iter().map(|&l| 4.0 * l as f64 + 40.0).collect();
    let pre = |v: &[f64]| {
        let mut p = vec![0.0; v.len() + 1];
        for i in 0..v.len() {
            p[i + 1] = p[i] + v[i];
        }
        p
    };
    let (lp, wp) = (pre(&ladder), pre(&push));
    let mut cost = vec![0f64; n * n];
    let mut choice = vec![(0u32, true); n * n];
    let at = |lo: usize, hi: usize| lo * n + hi - 1;
    for len in 1..=n {
        for lo in 0..=n - len {
            let hi = lo + len;
            if len == 1 {
                cost[at(lo, hi)] = kern[lo];
                continue;
            }
            let mut best = f64::INFINITY;
            let mut bc = (0u32, true);
            for m in lo + 1..hi {
                let both = cost[at(lo, m)] + cost[at(m, hi)];
                let (wl, wr) = (wp[m] - wp[lo], wp[hi] - wp[m]);
                // The cheaper half to push through goes first.
                let (c, left_first) = if wl <= wr { (both + 2.0 * wl, true) } else { (both + 2.0 * wr, false) };
                if c < best {
                    best = c;
                    bc = (m as u32, left_first);
                }
            }
            cost[at(lo, hi)] = best + 2.0 * (lp[hi] - lp[lo]);
            choice[at(lo, hi)] = bc;
        }
    }
    Strategy { n, choice }
}

/// One round of the group action over the primes `set` (indices into `ells`).
struct Walk<'a> {
    set: &'a [usize],
    st: Strategy,
    /// Per prime: 1 when the kernel generator comes from the twist point.
    swap: &'a [u64],
    /// Point pairs to push through every isogeny of the current subtree.
    stack: Vec<Pt>,
    /// Primes whose kernel generator was at infinity (retried next round).
    failed: Vec<usize>,
}

impl Walk<'_> {
    /// Processes `set[lo..hi]` given a curve point and a twist point whose
    /// orders divide the product of those primes.
    fn rec(&mut self, curve: &mut Ed, pair: [Pt; 2], lo: usize, hi: usize) {
        let pr = params();
        if hi - lo == 1 {
            let i = self.set[lo];
            let [mut k, mut other] = pair;
            cswap_pt(&mut k, &mut other, self.swap[i]);
            // The only branch on a point: it reveals whether the chosen point
            // has an ℓ part, which has probability 1/ℓ for either sign.
            if k.is_inf() {
                self.failed.push(i);
                return;
            }
            *curve = isogeny(curve, &k, pr.ells[i], &mut self.stack);
            return;
        }
        let (m, left_first) = self.st.choice[lo * self.st.n + hi - 1];
        let m = m as usize;
        let ((a0, a1), (b0, b1)) = if left_first { ((lo, m), (m, hi)) } else { ((m, hi), (lo, m)) };
        // First half: clear the second half's primes from both points.
        let kb = prod(&self.set[b0..b1]);
        let c = curve.c24();
        let q = [xmul(&pair[0], &kb, &c), xmul(&pair[1], &kb, &c)];
        self.stack.extend_from_slice(&pair);
        self.rec(curve, q, a0, a1);
        let p1 = self.stack.pop().expect("pushed");
        let p0 = self.stack.pop().expect("pushed");
        // Second half: clear the first half's primes, which the point of the
        // other sign still carries.
        let ka = prod(&self.set[a0..a1]);
        let c = curve.c24();
        let r = [xmul(&p0, &ka, &c), xmul(&p1, &ka, &c)];
        self.rec(curve, r, b0, b1);
    }
}

// ------------------------------------------------------------------ validation (SPEC §3.6)

/// Supersingularity test (CSIDH paper, Algorithm 3 style; up to 32 points).
pub fn validate(a_bytes: &[u8]) -> bool {
    if a_bytes.len() != PK_LEN {
        return false;
    }
    let pr = params();
    let Some(a) = from_bytes(a_bytes) else {
        return false; // A ≥ p
    };
    let minus_two = sub(&pr.f.zero(), &pr.two);
    if a == pr.two || a == minus_two {
        return false;
    }
    let curve = Ed::from_affine_a(&a).c24();
    let all: Vec<usize> = (0..N).collect();
    for _ in 0..32 {
        let x = random_fp();
        let q = xmul(&Pt { x, z: pr.one }, &[4], &curve);
        if q.is_inf() {
            continue;
        }
        let mut d = vec![1u64];
        let mut bad = false;
        vrec(&curve, q, &all, &mut d, &mut bad);
        if bad {
            return false;
        }
        if gt(&mul_big(&d, &d), &pr.bound_sq) {
            return true;
        }
    }
    false
}

fn vrec(c: &Curve24, q: Pt, idx: &[usize], d: &mut Vec<u64>, bad: &mut bool) {
    let pr = params();
    if *bad || gt(&mul_big(d, d), &pr.bound_sq) || q.is_inf() {
        return;
    }
    if idx.len() == 1 {
        let ell = pr.ells[idx[0]];
        if !xmul(&q, &[ell], c).is_inf() {
            *bad = true;
            return;
        }
        mul_small(d, ell);
        return;
    }
    let mid = idx.len() / 2;
    let (left, right) = idx.split_at(mid);
    let ql = xmul(&q, &prod(right), c);
    vrec(c, ql, left, d, bad);
    let qr = xmul(&q, &prod(left), c);
    vrec(c, qr, right, d, bad);
}

// ------------------------------------------------------------------ keys

/// Decodes a 53-byte private key into ±1 exponents.
pub fn sk_to_exps(sk: &[u8]) -> Result<Vec<i8>> {
    if sk.len() != SK_LEN {
        return Err(Error::comp(INFO.id, "bad private key length"));
    }
    if sk[SK_LEN - 1] & 0xFE != 0 {
        return Err(Error::comp(INFO.id, "non-canonical private key (padding bits set)"));
    }
    // bit 1 → +1, bit 0 → −1, without a branch.
    Ok((0..N).map(|k| ((((sk[k >> 3] >> (k & 7)) & 1) << 1) as i8) - 1).collect())
}

pub(crate) struct CsidhNike;

impl NikeComponent for CsidhNike {
    fn info(&self) -> &'static Info {
        &INFO
    }
    fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut sk: [u8; SK_LEN] = random_array();
        sk[SK_LEN - 1] &= 1;
        let pk = group_action(&[0u8; PK_LEN], &sk_to_exps(&sk)?)?;
        Ok((pk, sk.to_vec()))
    }
    fn check_pk(&self, pk: &[u8]) -> Result<()> {
        len_check(&INFO, "public key", pk, PK_LEN)?;
        if !validate(pk) {
            return Err(Error::comp(INFO.id, "public key is not a valid supersingular curve"));
        }
        Ok(())
    }
    fn check_sk(&self, sk: &[u8]) -> Result<()> {
        sk_to_exps(sk).map(|_| ())
    }
    fn dh(&self, sk: &[u8], pk: &[u8]) -> Result<Vec<u8>> {
        self.check_pk(pk)?;
        self.dh_prevalidated(sk, pk)
    }
    fn dh_prevalidated(&self, sk: &[u8], pk: &[u8]) -> Result<Vec<u8>> {
        len_check(&INFO, "public key", pk, PK_LEN)?;
        group_action(pk, &sk_to_exps(sk)?)
    }
}

