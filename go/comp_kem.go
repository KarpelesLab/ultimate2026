package u26

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/dh/x448"
	smecdh "github.com/emmansun/gmsm/ecdh"
)

// §3.2/§3.3 DH groups used both as DH-KEMs (§6.1) and as NIKE components (§7.1),
// plus RSA-KEM and ML-KEM-1024.

// dhGroup is a Diffie–Hellman group with the §4.3 encodings.
type dhGroup struct {
	name         string
	pk, sk, z    int
	generate     func() (pk, sk []byte, err error)
	validatePub  func(pk []byte) error
	validatePriv func(sk []byte) error
	dh           func(sk, pk []byte) ([]byte, error) // pk already validated
}

func allZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// ---- ffdhe8192 ----

var groupFFDHE = &dhGroup{
	name: "ffdhe8192", pk: 1024, sk: 128, z: 1024,
	generate:     ffdhGenerate,
	validatePub:  func(pk []byte) error { _, err := ffdhValidatePublic(pk); return err },
	validatePriv: func(sk []byte) error { _, err := ffdhParsePrivate(sk); return err },
	dh:           ffdhDH,
}

// ---- crypto/ecdh based: P-521, X25519 ----

func stdECDHGroup(name string, c ecdh.Curve, pk, sk, z int) *dhGroup {
	return &dhGroup{
		name: name, pk: pk, sk: sk, z: z,
		generate: func() ([]byte, []byte, error) {
			k, err := c.GenerateKey(rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			return k.PublicKey().Bytes(), k.Bytes(), nil
		},
		validatePub: func(b []byte) error {
			if len(b) != pk {
				return fmt.Errorf("%w: %s public key length", ErrFormat, name)
			}
			if _, err := c.NewPublicKey(b); err != nil {
				return fmt.Errorf("%w: %s public key: %v", ErrFormat, name, err)
			}
			return nil
		},
		validatePriv: func(b []byte) error {
			if len(b) != sk {
				return fmt.Errorf("%w: %s private key length", ErrFormat, name)
			}
			if _, err := c.NewPrivateKey(b); err != nil {
				return fmt.Errorf("%w: %s private key: %v", ErrFormat, name, err)
			}
			return nil
		},
		dh: func(skb, pkb []byte) ([]byte, error) {
			priv, err := c.NewPrivateKey(skb)
			if err != nil {
				return nil, err
			}
			pub, err := c.NewPublicKey(pkb)
			if err != nil {
				return nil, err
			}
			z, err := priv.ECDH(pub) // X25519: errors on an all-zero result
			if err != nil {
				return nil, errIdentity
			}
			if allZero(z) {
				return nil, errIdentity
			}
			return z, nil
		},
	}
}

// P-521 and X25519 public keys: crypto/ecdh.NewPublicKey checks the point is on
// the curve and not the identity (P-521); for X25519 it only checks the length.
var groupP521 = stdECDHGroup("P-521", ecdh.P521(), 133, 66, 66)
var groupX25519 = stdECDHGroup("X25519", ecdh.X25519(), 32, 32, 32)

// ---- X448 (circl) ----

var groupX448 = &dhGroup{
	name: "X448", pk: 56, sk: 56, z: 56,
	generate: func() ([]byte, []byte, error) {
		var sk, pk x448.Key
		copy(sk[:], rng(56))
		x448.KeyGen(&pk, &sk)
		return pk[:], sk[:], nil
	},
	validatePub:  func(b []byte) error { return checkLen("X448", "public key", b, 56) },
	validatePriv: func(b []byte) error { return checkLen("X448", "private key", b, 56) },
	dh: func(skb, pkb []byte) ([]byte, error) {
		var sk, pk, z x448.Key
		copy(sk[:], skb)
		copy(pk[:], pkb)
		if !x448.Shared(&z, &sk, &pk) || allZero(z[:]) {
			return nil, errIdentity
		}
		return z[:], nil
	},
}

// ---- Weierstrass curves from weierstrass.go: brainpoolP512r1 and GOST ----

func wGroup(name string, c *wCurve, sec1 bool) *dhGroup {
	enc := c.encodeSEC1
	dec := c.decodeSEC1
	pkLen := 1 + 2*c.size
	if !sec1 {
		enc = gostEncodePK
		dec = c.decodeXY
		pkLen = 2 * c.size
	}
	return &dhGroup{
		name: name, pk: pkLen, sk: c.size, z: c.size,
		generate: func() ([]byte, []byte, error) {
			pk, sk := wGenerate(c, enc)
			return pk, sk, nil
		},
		validatePub:  func(b []byte) error { _, _, err := dec(b); return err },
		validatePriv: func(b []byte) error { _, err := c.decodeScalar(b); return err },
		dh: func(skb, pkb []byte) ([]byte, error) {
			d, err := c.decodeScalar(skb)
			if err != nil {
				return nil, err
			}
			x, y, err := dec(pkb)
			if err != nil {
				return nil, err
			}
			return c.ecdh(d, x, y)
		},
	}
}

var groupBrainpool = wGroup("brainpoolP512r1", brainpoolP512r1, true)
var groupGOST = wGroup("GOST-512-paramSetA", gostCurve, false)

// ---- SM2 curve (gmsm/ecdh) ----

var groupSM2 = func() *dhGroup {
	c := smecdh.P256()
	return &dhGroup{
		name: "SM2", pk: 65, sk: 32, z: 32,
		generate: func() ([]byte, []byte, error) {
			k, err := c.GenerateKey(rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			return k.PublicKey().Bytes(), k.Bytes(), nil
		},
		validatePub: func(b []byte) error {
			if len(b) != 65 {
				return fmt.Errorf("%w: SM2 public key length", ErrFormat)
			}
			if _, err := c.NewPublicKey(b); err != nil {
				return fmt.Errorf("%w: SM2 public key: %v", ErrFormat, err)
			}
			return nil
		},
		validatePriv: func(b []byte) error {
			if len(b) != 32 {
				return fmt.Errorf("%w: SM2 private key length", ErrFormat)
			}
			if _, err := c.NewPrivateKey(b); err != nil {
				return fmt.Errorf("%w: SM2 private key: %v", ErrFormat, err)
			}
			return nil
		},
		dh: func(skb, pkb []byte) ([]byte, error) {
			priv, err := c.NewPrivateKey(skb)
			if err != nil {
				return nil, err
			}
			pub, err := c.NewPublicKey(pkb)
			if err != nil {
				return nil, err
			}
			z, err := priv.ECDH(pub)
			if err != nil {
				return nil, errIdentity
			}
			return z, nil
		},
	}
}()

// ---------------------------------------------------------------------------
// DH-KEM (§6.1): Encap(pk) = (E, DH(e, pk)) with a fresh (e, E); Decap validates ct.

type dhKEM struct {
	id uint16
	g  *dhGroup
}

func (k dhKEM) ID() uint16                           { return k.id }
func (k dhKEM) Name() string                         { return "DH-KEM-" + k.g.name }
func (k dhKEM) Sizes() (int, int, int, int)          { return k.g.pk, k.g.sk, k.g.pk, k.g.z }
func (k dhKEM) GenerateKey() ([]byte, []byte, error) { return k.g.generate() }
func (k dhKEM) ValidatePublic(pk []byte) error       { return k.g.validatePub(pk) }
func (k dhKEM) ValidatePrivate(sk []byte) error      { return k.g.validatePriv(sk) }

func (k dhKEM) Encap(pk []byte) ([]byte, []byte, error) {
	E, e, err := k.g.generate()
	if err != nil {
		return nil, nil, err
	}
	Z, err := k.g.dh(e, pk) // identity / all-zero result is an error
	if err != nil {
		return nil, nil, err
	}
	return E, Z, nil
}

func (k dhKEM) Decap(sk, ct []byte) ([]byte, error) {
	if err := k.g.validatePub(ct); err != nil {
		return nil, err
	}
	return k.g.dh(sk, ct)
}

// ---------------------------------------------------------------------------
// 0x1101 RSA-KEM (§6.1)

type rsaKEM struct{}

func (rsaKEM) ID() uint16                           { return 0x1101 }
func (rsaKEM) Name() string                         { return "RSA-4096-KEM" }
func (rsaKEM) Sizes() (int, int, int, int)          { return 512, 512, 512, 512 }
func (rsaKEM) GenerateKey() ([]byte, []byte, error) { return rsaGenerate() }
func (rsaKEM) ValidatePublic(pk []byte) error       { _, err := rsaParsePublic(pk); return err }
func (rsaKEM) ValidatePrivate(sk []byte) error      { _, err := rsaParsePrivate(sk); return err }

func (rsaKEM) Encap(pk []byte) ([]byte, []byte, error) {
	pub, err := rsaParsePublic(pk)
	if err != nil {
		return nil, nil, err
	}
	// z uniform in [2, n−2]: z = 2 + rand[0, n−3).
	span := new(big.Int).Sub(pub.N, big.NewInt(3))
	z, err := rand.Int(rand.Reader, span)
	if err != nil {
		return nil, nil, err
	}
	z.Add(z, big.NewInt(2))
	c := new(big.Int).Exp(z, bigE, pub.N)
	return i2osp(c, 512), i2osp(z, 512), nil
}

func (rsaKEM) Decap(sk, ct []byte) ([]byte, error) {
	priv, err := rsaParsePrivate(sk)
	if err != nil {
		return nil, err
	}
	if len(ct) != 512 {
		return nil, errors.New("u26: RSA-KEM ciphertext length")
	}
	c := os2ip(ct)
	nm2 := new(big.Int).Sub(priv.N, big.NewInt(2))
	if c.Cmp(big.NewInt(2)) < 0 || c.Cmp(nm2) > 0 {
		return nil, errors.New("u26: RSA-KEM ciphertext out of range")
	}
	z := new(big.Int).Exp(c, priv.D, priv.N)
	return i2osp(z, 512), nil
}

// ---------------------------------------------------------------------------
// 0x1201 ML-KEM-1024 (FIPS 203); sk is the 64-byte seed d || z.

type mlkemKEM struct{}

func (mlkemKEM) ID() uint16                  { return 0x1201 }
func (mlkemKEM) Name() string                { return "ML-KEM-1024" }
func (mlkemKEM) Sizes() (int, int, int, int) { return 1568, 64, 1568, 32 }

func (mlkemKEM) GenerateKey() ([]byte, []byte, error) {
	seed := rng(64)
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsulationKey().Bytes(), seed, nil
}

// ValidatePublic applies the FIPS 203 encapsulation-key modulus check.
func (mlkemKEM) ValidatePublic(pk []byte) error {
	if _, err := mlkem.NewEncapsulationKey1024(pk); err != nil {
		return fmt.Errorf("%w: ML-KEM-1024 public key: %v", ErrFormat, err)
	}
	return nil
}

func (mlkemKEM) ValidatePrivate(sk []byte) error {
	return checkLen("ML-KEM-1024", "private key", sk, 64)
}

func (mlkemKEM) Encap(pk []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey1024(pk)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ct, ss, nil
}

func (mlkemKEM) Decap(sk, ct []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey1024(sk)
	if err != nil {
		return nil, err
	}
	return dk.Decapsulate(ct)
}

// ---------------------------------------------------------------------------
// NIKE wrapper (§7.1)

type dhNIKE struct {
	id uint16
	g  *dhGroup
}

func (n dhNIKE) ID() uint16                           { return n.id }
func (n dhNIKE) Name() string                         { return n.g.name }
func (n dhNIKE) Sizes() (int, int, int)               { return n.g.pk, n.g.sk, n.g.z }
func (n dhNIKE) GenerateKey() ([]byte, []byte, error) { return n.g.generate() }
func (n dhNIKE) ValidatePublic(pk []byte) error       { return n.g.validatePub(pk) }
func (n dhNIKE) ValidatePrivate(sk []byte) error      { return n.g.validatePriv(sk) }
func (n dhNIKE) DH(sk, pk []byte) ([]byte, error)     { return n.g.dh(sk, pk) }

func init() {
	registerKEM(rsaKEM{})
	registerKEM(dhKEM{0x1102, groupFFDHE})
	registerKEM(dhKEM{0x1103, groupP521})
	registerKEM(dhKEM{0x1104, groupBrainpool})
	registerKEM(dhKEM{0x1105, groupX448})
	registerKEM(dhKEM{0x1106, groupX25519})
	registerKEM(dhKEM{0x1107, groupSM2})
	registerKEM(dhKEM{0x1108, groupGOST})
	registerKEM(mlkemKEM{})

	registerNIKE(dhNIKE{0x2101, groupFFDHE})
	registerNIKE(dhNIKE{0x2102, groupP521})
	registerNIKE(dhNIKE{0x2103, groupBrainpool})
	registerNIKE(dhNIKE{0x2104, groupX448})
	registerNIKE(dhNIKE{0x2105, groupX25519})
	registerNIKE(dhNIKE{0x2106, groupSM2})
	registerNIKE(dhNIKE{0x2107, groupGOST})
}
