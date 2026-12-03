package u26

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
)

// Generic short-Weierstrass arithmetic y² = x³ + ax + b over F_p, using
// math/big and Jacobian coordinates. It backs brainpoolP512r1 (RFC 5639) and
// GOST R 34.10-2012 512 paramSetA (RFC 7836), for which neither the Go
// standard library nor a vetted Go package offers a full API. NOT constant time.

type wCurve struct {
	name      string
	p, a, b   *big.Int
	gx, gy, n *big.Int
	size      int // field element byte length
}

func hexInt(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("u26: bad hex constant")
	}
	return v
}

// brainpoolP512r1 domain parameters (RFC 5639 §3.7).
var brainpoolP512r1 = &wCurve{
	name: "brainpoolP512r1",
	p:    hexInt("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3"),
	a:    hexInt("7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA"),
	b:    hexInt("3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723"),
	gx:   hexInt("81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822"),
	gy:   hexInt("7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892"),
	n:    hexInt("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069"),
	size: 64,
}

// jPoint is a Jacobian point (X:Y:Z); Z == 0 is the point at infinity.
type jPoint struct{ x, y, z *big.Int }

func (c *wCurve) mod(v *big.Int) *big.Int { return v.Mod(v, c.p) }

func (c *wCurve) jInf() jPoint { return jPoint{big.NewInt(1), big.NewInt(1), big.NewInt(0)} }

func (c *wCurve) jDouble(P jPoint) jPoint {
	if P.z.Sign() == 0 || P.y.Sign() == 0 {
		return c.jInf()
	}
	p := c.p
	y2 := c.mod(new(big.Int).Mul(P.y, P.y))
	S := c.mod(new(big.Int).Mul(new(big.Int).Lsh(P.x, 2), y2))
	z2 := c.mod(new(big.Int).Mul(P.z, P.z))
	z4 := c.mod(new(big.Int).Mul(z2, z2))
	M := new(big.Int).Mul(P.x, P.x)
	M.Mul(M, big.NewInt(3))
	M.Add(M, new(big.Int).Mul(c.a, z4))
	c.mod(M)
	X := new(big.Int).Mul(M, M)
	X.Sub(X, new(big.Int).Lsh(S, 1))
	c.mod(X)
	y4 := c.mod(new(big.Int).Mul(y2, y2))
	Y := new(big.Int).Sub(S, X)
	Y.Mul(Y, M)
	Y.Sub(Y, new(big.Int).Lsh(y4, 3))
	c.mod(Y)
	Z := new(big.Int).Mul(P.y, P.z)
	Z.Lsh(Z, 1)
	Z.Mod(Z, p)
	return jPoint{X, Y, Z}
}

func (c *wCurve) jAdd(P, Q jPoint) jPoint {
	if P.z.Sign() == 0 {
		return Q
	}
	if Q.z.Sign() == 0 {
		return P
	}
	z1s := c.mod(new(big.Int).Mul(P.z, P.z))
	z2s := c.mod(new(big.Int).Mul(Q.z, Q.z))
	U1 := c.mod(new(big.Int).Mul(P.x, z2s))
	U2 := c.mod(new(big.Int).Mul(Q.x, z1s))
	S1 := c.mod(new(big.Int).Mul(P.y, c.mod(new(big.Int).Mul(z2s, Q.z))))
	S2 := c.mod(new(big.Int).Mul(Q.y, c.mod(new(big.Int).Mul(z1s, P.z))))
	if U1.Cmp(U2) == 0 {
		if S1.Cmp(S2) != 0 {
			return c.jInf()
		}
		return c.jDouble(P)
	}
	H := c.mod(new(big.Int).Sub(U2, U1))
	R := c.mod(new(big.Int).Sub(S2, S1))
	H2 := c.mod(new(big.Int).Mul(H, H))
	H3 := c.mod(new(big.Int).Mul(H2, H))
	U1H2 := c.mod(new(big.Int).Mul(U1, H2))
	X := new(big.Int).Mul(R, R)
	X.Sub(X, H3)
	X.Sub(X, new(big.Int).Lsh(U1H2, 1))
	c.mod(X)
	Y := new(big.Int).Sub(U1H2, X)
	Y.Mul(Y, R)
	Y.Sub(Y, new(big.Int).Mul(S1, H3))
	c.mod(Y)
	Z := new(big.Int).Mul(H, P.z)
	Z.Mul(Z, Q.z)
	c.mod(Z)
	return jPoint{X, Y, Z}
}

// affine converts to affine coordinates; ok is false for the point at infinity.
func (c *wCurve) affine(P jPoint) (x, y *big.Int, ok bool) {
	if P.z.Sign() == 0 {
		return nil, nil, false
	}
	zi := new(big.Int).ModInverse(P.z, c.p)
	zi2 := c.mod(new(big.Int).Mul(zi, zi))
	x = c.mod(new(big.Int).Mul(P.x, zi2))
	y = c.mod(new(big.Int).Mul(P.y, c.mod(new(big.Int).Mul(zi2, zi))))
	return x, y, true
}

// scalarMult returns k·(x, y); ok is false if the result is the point at infinity.
func (c *wCurve) scalarMult(k, x, y *big.Int) (rx, ry *big.Int, ok bool) {
	P := jPoint{new(big.Int).Set(x), new(big.Int).Set(y), big.NewInt(1)}
	R := c.jInf()
	for i := k.BitLen() - 1; i >= 0; i-- {
		R = c.jDouble(R)
		if k.Bit(i) == 1 {
			R = c.jAdd(R, P)
		}
	}
	return c.affine(R)
}

// twoMult returns u1·G + u2·(x, y).
func (c *wCurve) twoMult(u1, u2, x, y *big.Int) (rx, ry *big.Int, ok bool) {
	G := jPoint{c.gx, c.gy, big.NewInt(1)}
	Q := jPoint{x, y, big.NewInt(1)}
	GQ := c.jAdd(G, Q)
	R := c.jInf()
	n := u1.BitLen()
	if u2.BitLen() > n {
		n = u2.BitLen()
	}
	for i := n - 1; i >= 0; i-- {
		R = c.jDouble(R)
		switch {
		case u1.Bit(i) == 1 && u2.Bit(i) == 1:
			R = c.jAdd(R, GQ)
		case u1.Bit(i) == 1:
			R = c.jAdd(R, G)
		case u2.Bit(i) == 1:
			R = c.jAdd(R, Q)
		}
	}
	return c.affine(R)
}

// onCurve checks 0 ≤ x, y < p and y² = x³ + ax + b.
func (c *wCurve) onCurve(x, y *big.Int) bool {
	if x.Sign() < 0 || y.Sign() < 0 || x.Cmp(c.p) >= 0 || y.Cmp(c.p) >= 0 {
		return false
	}
	l := c.mod(new(big.Int).Mul(y, y))
	r := new(big.Int).Mul(x, x)
	r.Mul(r, x)
	r.Add(r, new(big.Int).Mul(c.a, x))
	r.Add(r, c.b)
	c.mod(r)
	return l.Cmp(r) == 0
}

func i2osp(v *big.Int, n int) []byte {
	if v.Sign() < 0 || v.BitLen() > 8*n {
		panic("u26: integer too large for I2OSP")
	}
	return v.FillBytes(make([]byte, n))
}

func os2ip(b []byte) *big.Int { return new(big.Int).SetBytes(b) }

// randScalar returns a uniform integer in [1, n-1].
func randScalar(n *big.Int) *big.Int {
	for {
		k, err := rand.Int(rand.Reader, n)
		if err != nil {
			panic(err)
		}
		if k.Sign() > 0 {
			return k
		}
	}
}

// ---- encodings (§4.3) ----

// encodeSEC1 returns 0x04 || I2OSP(X) || I2OSP(Y).
func (c *wCurve) encodeSEC1(x, y *big.Int) []byte {
	return cat([]byte{4}, i2osp(x, c.size), i2osp(y, c.size))
}

// decodeXY validates and decodes I2OSP(X) || I2OSP(Y) (no prefix).
func (c *wCurve) decodeXY(b []byte) (x, y *big.Int, err error) {
	if len(b) != 2*c.size {
		return nil, nil, fmt.Errorf("%w: %s point length", ErrFormat, c.name)
	}
	x, y = os2ip(b[:c.size]), os2ip(b[c.size:])
	if !c.onCurve(x, y) {
		return nil, nil, fmt.Errorf("%w: %s point not on curve", ErrFormat, c.name)
	}
	return x, y, nil
}

// decodeSEC1 validates and decodes an uncompressed SEC1 point (§10.6 EC checks).
func (c *wCurve) decodeSEC1(b []byte) (x, y *big.Int, err error) {
	if len(b) != 1+2*c.size || b[0] != 4 {
		return nil, nil, fmt.Errorf("%w: %s point encoding", ErrFormat, c.name)
	}
	return c.decodeXY(b[1:])
}

// decodeScalar decodes I2OSP(d, size) and requires 1 ≤ d ≤ n-1.
func (c *wCurve) decodeScalar(b []byte) (*big.Int, error) {
	if len(b) != c.size {
		return nil, fmt.Errorf("%w: %s private key length", ErrFormat, c.name)
	}
	d := os2ip(b)
	if d.Sign() == 0 || d.Cmp(c.n) >= 0 {
		return nil, fmt.Errorf("%w: %s private scalar out of range", ErrFormat, c.name)
	}
	return d, nil
}

// ---- ECDH (§4.3, §6.1): Z = x-coordinate of d·Q ----

var errIdentity = errors.New("u26: DH result is the identity")

func (c *wCurve) ecdh(d, qx, qy *big.Int) ([]byte, error) {
	x, _, ok := c.scalarMult(d, qx, qy)
	if !ok {
		return nil, errIdentity
	}
	return i2osp(x, c.size), nil
}

// ---- ECDSA (FIPS 186-5) over a precomputed digest ----

func (c *wCurve) hashToInt(h []byte) *big.Int {
	e := os2ip(h)
	if excess := len(h)*8 - c.n.BitLen(); excess > 0 {
		e.Rsh(e, uint(excess))
	}
	return e
}

func (c *wCurve) ecdsaSign(d *big.Int, h []byte) (r, s *big.Int) {
	e := c.hashToInt(h)
	for {
		k := randScalar(c.n)
		x, _, _ := c.scalarMult(k, c.gx, c.gy)
		r = new(big.Int).Mod(x, c.n)
		if r.Sign() == 0 {
			continue
		}
		s = new(big.Int).Mul(r, d)
		s.Add(s, e)
		s.Mul(s, new(big.Int).ModInverse(k, c.n))
		s.Mod(s, c.n)
		if s.Sign() == 0 {
			continue
		}
		return r, s
	}
}

func (c *wCurve) inScalarRange(v *big.Int) bool { return v.Sign() > 0 && v.Cmp(c.n) < 0 }

func (c *wCurve) ecdsaVerify(qx, qy *big.Int, h []byte, r, s *big.Int) bool {
	if !c.inScalarRange(r) || !c.inScalarRange(s) {
		return false
	}
	e := c.hashToInt(h)
	w := new(big.Int).ModInverse(s, c.n)
	u1 := new(big.Int).Mul(e, w)
	u1.Mod(u1, c.n)
	u2 := new(big.Int).Mul(r, w)
	u2.Mod(u2, c.n)
	x, _, ok := c.twoMult(u1, u2, qx, qy)
	if !ok {
		return false
	}
	return new(big.Int).Mod(x, c.n).Cmp(r) == 0
}

// ---- GOST R 34.10-2012 (RFC 7091 §6) with an already reduced e ----

func (c *wCurve) gostSign(d, e *big.Int) (r, s *big.Int) {
	for {
		k := randScalar(c.n)
		x, _, _ := c.scalarMult(k, c.gx, c.gy)
		r = new(big.Int).Mod(x, c.n)
		if r.Sign() == 0 {
			continue
		}
		s = new(big.Int).Mul(r, d)
		s.Add(s, new(big.Int).Mul(k, e))
		s.Mod(s, c.n)
		if s.Sign() == 0 {
			continue
		}
		return r, s
	}
}

func (c *wCurve) gostVerify(qx, qy, e, r, s *big.Int) bool {
	if !c.inScalarRange(r) || !c.inScalarRange(s) {
		return false
	}
	v := new(big.Int).ModInverse(e, c.n)
	z1 := new(big.Int).Mul(s, v)
	z1.Mod(z1, c.n)
	z2 := new(big.Int).Mul(r, v)
	z2.Neg(z2)
	z2.Mod(z2, c.n)
	x, _, ok := c.twoMult(z1, z2, qx, qy)
	if !ok {
		return false
	}
	return new(big.Int).Mod(x, c.n).Cmp(r) == 0
}
