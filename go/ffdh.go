package u26

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

// ffdhe8192 (RFC 7919 §A.5): p = 2^8192 − 2^8128 + ({[2^8062 · e] + 10965728} · 2^64) − 1,
// g = 2, q = (p − 1)/2. The prime is computed from its definition at start-up and
// checked against the published value in the tests.

var ffdheP, ffdheQ = func() (*big.Int, *big.Int) {
	const b = 8192
	// floor(2^(b-130) · e) with e = Σ 1/k!, computed in fixed point with guard bits.
	const prec = b - 130 + 128
	one := new(big.Int).Lsh(big.NewInt(1), prec)
	sum := new(big.Int).Set(one)
	term := new(big.Int).Set(one)
	for k := int64(1); term.Sign() > 0; k++ {
		term.Quo(term, big.NewInt(k))
		sum.Add(sum, term)
	}
	eFloor := sum.Rsh(sum, 128)
	p := new(big.Int).Lsh(big.NewInt(1), b)
	p.Sub(p, new(big.Int).Lsh(big.NewInt(1), b-64))
	mid := new(big.Int).Add(eFloor, big.NewInt(10965728))
	p.Add(p, mid.Lsh(mid, 64))
	p.Sub(p, big.NewInt(1))
	q := new(big.Int).Rsh(p, 1)
	return p, q
}()

var ffdheG = big.NewInt(2)

// ffdhValidatePublic: 2 ≤ y ≤ p−2 and y^q ≡ 1 (mod p) (§10.6).
func ffdhValidatePublic(pk []byte) (*big.Int, error) {
	if len(pk) != 1024 {
		return nil, fmt.Errorf("%w: ffdhe8192 public key length", ErrFormat)
	}
	y := os2ip(pk)
	pm2 := new(big.Int).Sub(ffdheP, big.NewInt(2))
	if y.Cmp(big.NewInt(2)) < 0 || y.Cmp(pm2) > 0 {
		return nil, fmt.Errorf("%w: ffdhe8192 public value out of range", ErrFormat)
	}
	if new(big.Int).Exp(y, ffdheQ, ffdheP).Cmp(big.NewInt(1)) != 0 {
		return nil, fmt.Errorf("%w: ffdhe8192 public value not in the prime-order subgroup", ErrFormat)
	}
	return y, nil
}

// ffdhParsePrivate: I2OSP(x, 128) with 1 ≤ x < 2^1024 (§4.3).
func ffdhParsePrivate(sk []byte) (*big.Int, error) {
	if len(sk) != 128 {
		return nil, fmt.Errorf("%w: ffdhe8192 private key length", ErrFormat)
	}
	x := os2ip(sk)
	if x.Sign() == 0 {
		return nil, fmt.Errorf("%w: ffdhe8192 private exponent is zero", ErrFormat)
	}
	return x, nil
}

func ffdhGenerate() ([]byte, []byte, error) {
	for {
		x, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 1024))
		if err != nil {
			return nil, nil, err
		}
		if x.Sign() == 0 {
			continue
		}
		y := new(big.Int).Exp(ffdheG, x, ffdheP)
		return i2osp(y, 1024), i2osp(x, 128), nil
	}
}

// ffdhDH returns I2OSP(y^x mod p, 1024); the identity (1) is an error.
func ffdhDH(sk, pk []byte) ([]byte, error) {
	x, err := ffdhParsePrivate(sk)
	if err != nil {
		return nil, err
	}
	y := os2ip(pk)
	z := new(big.Int).Exp(y, x, ffdheP)
	// A result in {0, 1, p−1} is an error (§6.1).
	if z.Cmp(big.NewInt(1)) <= 0 || z.Cmp(new(big.Int).Sub(ffdheP, big.NewInt(1))) == 0 {
		return nil, errIdentity
	}
	return i2osp(z, 1024), nil
}
