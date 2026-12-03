package u26

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sync"
)

// §3.6 CSIDH-4096 (SQALE parameters), implemented from the CSIDH paper
// (Castryck, Lange, Martindale, Panny, Renes 2018) with math/big.
//
// Curves are Montgomery curves y² = x³ + Ax² + x over F_p. Internally a curve is
// kept projectively in "twisted Edwards" form (a : d) = (A + 2C : A − 2C), and points
// are x-only projective (X : Z). Isogenies use the Costello–Hisil point evaluation
// and the Moody–Shumow / Meyer–Reith codomain formula a' = a^ℓ·∏(X_i+Z_i)^8,
// d' = d^ℓ·∏(X_i−Z_i)^8. Nothing here is constant time.

const (
	csidhN       = 417 // number of small primes ℓ_i
	csidhSKBytes = 53
	csidhPKBytes = 512
)

var (
	csidhL     []int64    // ℓ_1 … ℓ_417
	csidhLBig  []*big.Int // the same as big.Ints
	csidhP     *big.Int   // p = 4·∏ℓ_i − 1
	csidhPp1   *big.Int   // p + 1
	csidhBound *big.Int   // 16·p: supersingularity is proven once d² > 16p (d > 4√p)
)

func init() {
	// The first 418 odd primes (3 … 2897), excluding 1151.
	var odd []int64
	for n := int64(3); len(odd) < 418; n += 2 {
		if big.NewInt(n).ProbablyPrime(0) {
			odd = append(odd, n)
		}
	}
	if odd[len(odd)-1] != 2897 {
		panic("u26: CSIDH prime list does not end at 2897")
	}
	for _, l := range odd {
		if l != 1151 {
			csidhL = append(csidhL, l)
		}
	}
	if len(csidhL) != csidhN {
		panic("u26: CSIDH prime count")
	}
	prod := big.NewInt(4)
	for _, l := range csidhL {
		lb := big.NewInt(l)
		csidhLBig = append(csidhLBig, lb)
		prod.Mul(prod, lb)
	}
	csidhPp1 = prod
	csidhP = new(big.Int).Sub(prod, big.NewInt(1))
	csidhBound = new(big.Int).Mul(csidhP, big.NewInt(16))
}

// ---- field arithmetic mod p ----

func fpMul(a, b *big.Int) *big.Int {
	r := new(big.Int).Mul(a, b)
	return r.Mod(r, csidhP)
}

func fpSqr(a *big.Int) *big.Int { return fpMul(a, a) }

func fpAdd(a, b *big.Int) *big.Int {
	r := new(big.Int).Add(a, b)
	if r.Cmp(csidhP) >= 0 {
		r.Sub(r, csidhP)
	}
	return r
}

func fpSub(a, b *big.Int) *big.Int {
	r := new(big.Int).Sub(a, b)
	if r.Sign() < 0 {
		r.Add(r, csidhP)
	}
	return r
}

func fpInv(a *big.Int) *big.Int { return new(big.Int).ModInverse(a, csidhP) }

func fpPow(a *big.Int, e int64) *big.Int { return new(big.Int).Exp(a, big.NewInt(e), csidhP) }

// ---- x-only Montgomery arithmetic ----

type xPoint struct{ X, Z *big.Int }

func (P xPoint) isInf() bool { return P.Z.Sign() == 0 }

// csidhCurve is the projective (a : d) = (A + 2C : A − 2C) representation.
type csidhCurve struct{ a, d *big.Int }

func curveFromA(A *big.Int) csidhCurve {
	return csidhCurve{fpAdd(A, big.NewInt(2)), fpSub(A, big.NewInt(2))}
}

// affineA returns A/C = 2(a + d)/(a − d).
func (c csidhCurve) affineA() *big.Int {
	num := fpAdd(c.a, c.d)
	num = fpAdd(num, num)
	return fpMul(num, fpInv(fpSub(c.a, c.d)))
}

// xDBL with A24⁺ = a = A + 2C and C24 = a − d = 4C.
func xDBL(P xPoint, a24, c24 *big.Int) xPoint {
	t0 := fpSqr(fpSub(P.X, P.Z))
	t1 := fpSqr(fpAdd(P.X, P.Z))
	z2 := fpMul(c24, t0)
	x2 := fpMul(z2, t1)
	t1 = fpSub(t1, t0)
	z2 = fpMul(fpAdd(z2, fpMul(a24, t1)), t1)
	return xPoint{x2, z2}
}

// xADD returns P + Q given D = P − Q.
func xADD(P, Q, D xPoint) xPoint {
	t0 := fpMul(fpSub(P.X, P.Z), fpAdd(Q.X, Q.Z))
	t1 := fpMul(fpAdd(P.X, P.Z), fpSub(Q.X, Q.Z))
	return xPoint{fpMul(D.Z, fpSqr(fpAdd(t0, t1))), fpMul(D.X, fpSqr(fpSub(t0, t1)))}
}

// xMUL returns [k]P with the Montgomery ladder.
func xMUL(P xPoint, k *big.Int, c csidhCurve) xPoint {
	if k.Sign() == 0 || P.isInf() {
		return xPoint{big.NewInt(1), big.NewInt(0)}
	}
	c24 := fpSub(c.a, c.d)
	R0 := P
	R1 := xDBL(P, c.a, c24)
	for i := k.BitLen() - 2; i >= 0; i-- {
		if k.Bit(i) == 1 {
			R0 = xADD(R1, R0, P)
			R1 = xDBL(R1, c.a, c24)
		} else {
			R1 = xADD(R0, R1, P)
			R0 = xDBL(R0, c.a, c24)
		}
	}
	return R0
}

// xISOG computes the ℓ-isogeny with kernel ⟨K⟩ (K of exact order ℓ), returns the
// codomain and the images of the points in push. For large ℓ the kernel multiples
// [i]K, i = 1 … (ℓ−1)/2, are split into ranges processed concurrently; every
// product below is invariant under the projective scaling of each [i]K
// (both factors of a pair scale alike), so the split does not change the result.
func xISOG(c csidhCurve, K xPoint, l int64, push []xPoint) (csidhCurve, []xPoint) {
	s := (l - 1) / 2
	c24 := fpSub(c.a, c.d)

	qm := make([]*big.Int, len(push))
	qp := make([]*big.Int, len(push))
	for j, Q := range push {
		qm[j], qp[j] = fpSub(Q.X, Q.Z), fpAdd(Q.X, Q.Z)
	}

	type partial struct {
		plus, minus *big.Int
		ax, az      []*big.Int
	}
	work := func(lo, hi int64) partial {
		pr := partial{big.NewInt(1), big.NewInt(1), make([]*big.Int, len(push)), make([]*big.Int, len(push))}
		for j := range push {
			pr.ax[j], pr.az[j] = big.NewInt(1), big.NewInt(1)
		}
		var prev, cur xPoint
		for i := lo; i <= hi; i++ {
			switch {
			case i == lo && lo == 1:
				cur = K
			case i == lo:
				cur = xMUL(K, big.NewInt(i), c)
				prev = xMUL(K, big.NewInt(i-1), c)
			case i == 2:
				prev, cur = cur, xDBL(K, c.a, c24)
			default:
				prev, cur = cur, xADD(cur, K, prev)
			}
			plus := fpAdd(cur.X, cur.Z)
			minus := fpSub(cur.X, cur.Z)
			pr.plus = fpMul(pr.plus, plus)
			pr.minus = fpMul(pr.minus, minus)
			for j := range push {
				t0 := fpMul(qm[j], plus)
				t1 := fpMul(qp[j], minus)
				pr.ax[j] = fpMul(pr.ax[j], fpAdd(t0, t1))
				pr.az[j] = fpMul(pr.az[j], fpSub(t0, t1))
			}
		}
		return pr
	}

	workers := int64(runtime.GOMAXPROCS(0))
	if m := s / 48; m < workers {
		workers = m
	}
	if workers > 32 {
		workers = 32
	}
	if workers < 1 {
		workers = 1
	}
	parts := make([]partial, workers)
	var wg sync.WaitGroup
	for w := int64(0); w < workers; w++ {
		lo := 1 + w*s/workers
		hi := (w + 1) * s / workers
		wg.Add(1)
		go func(w, lo, hi int64) {
			defer wg.Done()
			parts[w] = work(lo, hi)
		}(w, lo, hi)
	}
	wg.Wait()

	prodPlus, prodMinus := big.NewInt(1), big.NewInt(1)
	ax := make([]*big.Int, len(push))
	az := make([]*big.Int, len(push))
	for j := range push {
		ax[j], az[j] = big.NewInt(1), big.NewInt(1)
	}
	for _, pr := range parts {
		prodPlus = fpMul(prodPlus, pr.plus)
		prodMinus = fpMul(prodMinus, pr.minus)
		for j := range push {
			ax[j] = fpMul(ax[j], pr.ax[j])
			az[j] = fpMul(az[j], pr.az[j])
		}
	}

	p8 := fpSqr(fpSqr(fpSqr(prodPlus)))
	m8 := fpSqr(fpSqr(fpSqr(prodMinus)))
	nc := csidhCurve{fpMul(fpPow(c.a, l), p8), fpMul(fpPow(c.d, l), m8)}

	out := make([]xPoint, len(push))
	for j, Q := range push {
		out[j] = xPoint{fpMul(Q.X, fpSqr(ax[j])), fpMul(Q.Z, fpSqr(az[j]))}
	}
	return nc, out
}

func prodOf(idx []int) *big.Int {
	r := big.NewInt(1)
	for _, i := range idx {
		r.Mul(r, csidhLBig[i])
	}
	return r
}

func randFp() *big.Int {
	for {
		x, err := rand.Int(rand.Reader, csidhP)
		if err != nil {
			panic(err)
		}
		if x.Sign() != 0 {
			return x
		}
	}
}

// rhsMontgomery returns x³ + Ax² + x.
func rhsMontgomery(A, x *big.Int) *big.Int {
	t := fpAdd(fpMul(x, x), fpMul(A, x))
	t = fpAdd(t, big.NewInt(1))
	return fpMul(t, x)
}

// csidhBlock is the number of primes handled per block within one round; the
// round's point is pushed through the block's isogenies so the next block can reuse it.
const csidhBlock = 16

// csidhAction computes [e] ⋆ E_A for e ∈ {−1, 0, +1}^417 (U26 keys use only ±1) and returns the affine
// Montgomery coefficient of the result.
func csidhAction(A *big.Int, e []int8) *big.Int {
	c := curveFromA(A)
	var pos, neg []int
	for i, v := range e {
		switch {
		case v > 0:
			pos = append(pos, i)
		case v < 0:
			neg = append(neg, i)
		}
	}
	for len(pos)+len(neg) > 0 {
		Aaff := c.affineA()
		c = curveFromA(Aaff)
		x := randFp()
		j := big.Jacobi(rhsMontgomery(Aaff, x), csidhP)
		if j == 0 {
			continue
		}
		S := &pos
		if j < 0 {
			S = &neg
		}
		if len(*S) == 0 {
			continue
		}
		inS := make(map[int]bool, len(*S))
		for _, i := range *S {
			inS[i] = true
		}
		// P = [(p+1)/k] (x : 1) where k = ∏_{i∈S} ℓ_i.
		cof := big.NewInt(4)
		for i := range csidhL {
			if !inS[i] {
				cof.Mul(cof, csidhLBig[i])
			}
		}
		P := xMUL(xPoint{x, big.NewInt(1)}, cof, c)

		todo := append([]int{}, *S...)
		var failed []int
		for start := 0; start < len(todo); start += csidhBlock {
			end := start + csidhBlock
			if end > len(todo) {
				end = len(todo)
			}
			block := append([]int{}, todo[start:end]...)
			later := todo[end:]
			Q := xMUL(P, prodOf(later), c)
			for len(block) > 0 {
				// Take the largest remaining prime of the block.
				li := block[len(block)-1]
				block = block[:len(block)-1]
				if Q.isInf() {
					failed = append(failed, li)
					continue
				}
				K := xMUL(Q, prodOf(block), c)
				if K.isInf() {
					failed = append(failed, li)
					continue
				}
				var push []xPoint
				if len(block) > 0 {
					push = append(push, Q)
				}
				if len(later) > 0 {
					push = append(push, P)
				}
				var img []xPoint
				c, img = xISOG(c, K, csidhL[li], push)
				if len(block) > 0 {
					Q, img = img[0], img[1:]
				}
				if len(later) > 0 {
					P = img[0]
				}
			}
		}
		*S = failed
	}
	return c.affineA()
}

// ---- validation (§3.6, CSIDH paper Algorithm 3) ----

var errCSIDHInvalid = errors.New("u26: CSIDH public key is not a supersingular curve")

// csidhSupersingular runs the order test on random points. It returns true once
// some point's order has a divisor > 4√p, false as soon as [p+1]P ≠ O.
func csidhSupersingular(A *big.Int) bool {
	c := curveFromA(A)
	for attempt := 0; attempt < 32; attempt++ {
		P := xMUL(xPoint{randFp(), big.NewInt(1)}, big.NewInt(4), c)
		d := big.NewInt(1)
		decided, result := false, false
		var rec func(P xPoint, lo, hi int)
		rec = func(P xPoint, lo, hi int) {
			if decided || P.isInf() {
				return
			}
			if hi-lo == 1 {
				if !xMUL(P, csidhLBig[lo], c).isInf() {
					decided, result = true, false
					return
				}
				d.Mul(d, csidhLBig[lo])
				if new(big.Int).Mul(d, d).Cmp(csidhBound) > 0 {
					decided, result = true, true
				}
				return
			}
			mid := (lo + hi) / 2
			rec(xMUL(P, prodOfRange(mid, hi), c), lo, mid)
			if decided {
				return
			}
			rec(xMUL(P, prodOfRange(lo, mid), c), mid, hi)
		}
		// If P became O after the cofactor 4, [p+1]P = O trivially; try another point.
		rec(P, 0, csidhN)
		if decided {
			return result
		}
		// Undecided only if [p+1]P = O but the order was too small: retry.
	}
	return false
}

func prodOfRange(lo, hi int) *big.Int {
	r := big.NewInt(1)
	for i := lo; i < hi; i++ {
		r.Mul(r, csidhLBig[i])
	}
	return r
}

// csidhValidatePublic: 0 ≤ A < p, A ≠ ±2, E_A supersingular (§3.6).
func csidhValidatePublic(pk []byte) (*big.Int, error) {
	if len(pk) != csidhPKBytes {
		return nil, fmt.Errorf("%w: CSIDH public key length", ErrFormat)
	}
	A := os2ip(pk)
	if A.Cmp(csidhP) >= 0 {
		return nil, fmt.Errorf("%w: CSIDH coefficient ≥ p", ErrFormat)
	}
	if A.Cmp(big.NewInt(2)) == 0 || A.Cmp(new(big.Int).Sub(csidhP, big.NewInt(2))) == 0 {
		return nil, fmt.Errorf("%w: CSIDH coefficient is ±2", ErrFormat)
	}
	if !csidhSupersingular(A) {
		return nil, errCSIDHInvalid
	}
	return A, nil
}

// csidhParsePrivate decodes the 53-byte exponent vector (bit k = 1 ⇔ e_k = +1).
// All 7 unused bits (417…423) must be zero; see SPEC_ISSUES.md.
func csidhParsePrivate(sk []byte) ([]int8, error) {
	if len(sk) != csidhSKBytes {
		return nil, fmt.Errorf("%w: CSIDH private key length", ErrFormat)
	}
	if sk[csidhSKBytes-1]&0xFE != 0 {
		return nil, fmt.Errorf("%w: CSIDH private key unused bits set", ErrFormat)
	}
	e := make([]int8, csidhN)
	for k := 0; k < csidhN; k++ {
		if (sk[k>>3]>>(k&7))&1 == 1 {
			e[k] = 1
		} else {
			e[k] = -1
		}
	}
	return e, nil
}

func csidhGenerate() ([]byte, []byte, error) {
	sk := rng(csidhSKBytes)
	sk[csidhSKBytes-1] &= 0x01
	e, _ := csidhParsePrivate(sk)
	A := csidhAction(big.NewInt(0), e)
	return i2osp(A, csidhPKBytes), sk, nil
}

func csidhDH(sk, pk []byte) ([]byte, error) {
	e, err := csidhParsePrivate(sk)
	if err != nil {
		return nil, err
	}
	A := os2ip(pk)
	if A.Cmp(csidhP) >= 0 {
		return nil, errCSIDHInvalid
	}
	return i2osp(csidhAction(A, e), csidhPKBytes), nil
}

var groupCSIDH = &dhGroup{
	name: "CSIDH-4096", pk: csidhPKBytes, sk: csidhSKBytes, z: csidhPKBytes,
	generate:     csidhGenerate,
	validatePub:  func(pk []byte) error { _, err := csidhValidatePublic(pk); return err },
	validatePriv: func(sk []byte) error { _, err := csidhParsePrivate(sk); return err },
	dh:           csidhDH,
}

func init() {
	registerNIKE(dhNIKE{0x2201, groupCSIDH})
}
