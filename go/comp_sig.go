package u26

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/cloudflare/circl/sign/bls"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
	"go.cypherpunks.ru/gogost/v5/gost3410"
	"go.cypherpunks.ru/gogost/v5/gost34112012512"
)

// §3.1 classical signature components and ML-DSA-87, with the §4.3 encodings
// and the §5.2 signing rules.

var errBadKey = errors.New("u26: invalid key")

// ---------------------------------------------------------------------------
// 0x0101 RSA-4096-PSS (SHA-512, MGF1-SHA-512, salt 64, e = 65537)

type rsaPSS struct{}

func (rsaPSS) ID() uint16                           { return 0x0101 }
func (rsaPSS) Name() string                         { return "RSA-4096-PSS" }
func (rsaPSS) Sizes() (int, int, int)               { return 512, 512, 512 }
func (rsaPSS) GenerateKey() ([]byte, []byte, error) { return rsaGenerate() }
func (rsaPSS) ValidatePublic(pk []byte) error       { _, err := rsaParsePublic(pk); return err }
func (rsaPSS) ValidatePrivate(sk []byte) error      { _, err := rsaParsePrivate(sk); return err }

func (rsaPSS) Sign(sk, msg []byte) ([]byte, error) {
	priv, err := rsaParsePrivate(sk)
	if err != nil {
		return nil, err
	}
	h := sha512.Sum512(msg)
	return rsaSignPSS(priv, h[:])
}

func (rsaPSS) Verify(pk, msg, sig []byte) bool {
	pub, err := rsaParsePublic(pk)
	if err != nil || len(sig) != 512 {
		return false
	}
	h := sha512.Sum512(msg)
	return rsaVerifyPSS(pub, h[:], sig) == nil
}

// ---------------------------------------------------------------------------
// 0x0102 ECDSA P-521 / SHA-512

type ecdsaP521 struct{}

func (ecdsaP521) ID() uint16             { return 0x0102 }
func (ecdsaP521) Name() string           { return "ECDSA-P521-SHA512" }
func (ecdsaP521) Sizes() (int, int, int) { return 133, 66, 132 }

func (ecdsaP521) GenerateKey() ([]byte, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pk, _ := k.PublicKey.Bytes()
	sk, _ := k.Bytes()
	return pk, sk, nil
}

func (ecdsaP521) ValidatePublic(pk []byte) error {
	if len(pk) != 133 {
		return fmt.Errorf("%w: P-521 public key length", ErrFormat)
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P521(), pk); err != nil {
		return fmt.Errorf("%w: P-521 public key: %v", ErrFormat, err)
	}
	return nil
}

func (ecdsaP521) ValidatePrivate(sk []byte) error {
	if len(sk) != 66 {
		return fmt.Errorf("%w: P-521 private key length", ErrFormat)
	}
	if _, err := ecdsa.ParseRawPrivateKey(elliptic.P521(), sk); err != nil {
		return fmt.Errorf("%w: P-521 private key: %v", ErrFormat, err)
	}
	return nil
}

func (ecdsaP521) Sign(sk, msg []byte) ([]byte, error) {
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P521(), sk)
	if err != nil {
		return nil, err
	}
	h := sha512.Sum512(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		return nil, err
	}
	return cat(i2osp(r, 66), i2osp(s, 66)), nil
}

func (ecdsaP521) Verify(pk, msg, sig []byte) bool {
	if len(sig) != 132 || len(pk) != 133 {
		return false
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P521(), pk)
	if err != nil {
		return false
	}
	h := sha512.Sum512(msg)
	// ecdsa.Verify rejects r, s outside [1, n-1].
	return ecdsa.Verify(pub, h[:], os2ip(sig[:66]), os2ip(sig[66:]))
}

// ---------------------------------------------------------------------------
// 0x0103 ECDSA brainpoolP512r1 / SHA-512

type ecdsaBrainpool struct{}

func (ecdsaBrainpool) ID() uint16             { return 0x0103 }
func (ecdsaBrainpool) Name() string           { return "ECDSA-brainpoolP512r1-SHA512" }
func (ecdsaBrainpool) Sizes() (int, int, int) { return 129, 64, 128 }

func wGenerate(c *wCurve, encode func(x, y *big.Int) []byte) ([]byte, []byte) {
	d := randScalar(c.n)
	x, y, _ := c.scalarMult(d, c.gx, c.gy)
	return encode(x, y), i2osp(d, c.size)
}

func (ecdsaBrainpool) GenerateKey() ([]byte, []byte, error) {
	c := brainpoolP512r1
	pk, sk := wGenerate(c, c.encodeSEC1)
	return pk, sk, nil
}

func (ecdsaBrainpool) ValidatePublic(pk []byte) error {
	_, _, err := brainpoolP512r1.decodeSEC1(pk)
	return err
}

func (ecdsaBrainpool) ValidatePrivate(sk []byte) error {
	_, err := brainpoolP512r1.decodeScalar(sk)
	return err
}

func (ecdsaBrainpool) Sign(sk, msg []byte) ([]byte, error) {
	c := brainpoolP512r1
	d, err := c.decodeScalar(sk)
	if err != nil {
		return nil, err
	}
	h := sha512.Sum512(msg)
	r, s := c.ecdsaSign(d, h[:])
	return cat(i2osp(r, 64), i2osp(s, 64)), nil
}

func (ecdsaBrainpool) Verify(pk, msg, sig []byte) bool {
	c := brainpoolP512r1
	x, y, err := c.decodeSEC1(pk)
	if err != nil || len(sig) != 128 {
		return false
	}
	h := sha512.Sum512(msg)
	return c.ecdsaVerify(x, y, h[:], os2ip(sig[:64]), os2ip(sig[64:]))
}

// ---------------------------------------------------------------------------
// 0x0104 Ed448 (pure, empty context)

type ed448Sig struct{}

func (ed448Sig) ID() uint16             { return 0x0104 }
func (ed448Sig) Name() string           { return "Ed448" }
func (ed448Sig) Sizes() (int, int, int) { return 57, 57, 114 }

func (ed448Sig) GenerateKey() ([]byte, []byte, error) {
	seed := rng(ed448.SeedSize)
	priv := ed448.NewKeyFromSeed(seed)
	return append([]byte{}, priv.Public().(ed448.PublicKey)...), seed, nil
}

// Ed448/Ed25519 public keys: §10.6 lists no check beyond the encoding length.
func (ed448Sig) ValidatePublic(pk []byte) error  { return checkLen("Ed448", "public key", pk, 57) }
func (ed448Sig) ValidatePrivate(sk []byte) error { return checkLen("Ed448", "private key", sk, 57) }

func (ed448Sig) Sign(sk, msg []byte) ([]byte, error) {
	if len(sk) != 57 {
		return nil, errBadKey
	}
	return ed448.Sign(ed448.NewKeyFromSeed(sk), msg, ""), nil
}

func (ed448Sig) Verify(pk, msg, sig []byte) bool {
	if len(pk) != 57 || len(sig) != 114 {
		return false
	}
	return ed448.Verify(ed448.PublicKey(pk), msg, sig, "")
}

// ---------------------------------------------------------------------------
// 0x0105 Ed25519 (pure)

type ed25519Sig struct{}

func (ed25519Sig) ID() uint16             { return 0x0105 }
func (ed25519Sig) Name() string           { return "Ed25519" }
func (ed25519Sig) Sizes() (int, int, int) { return 32, 32, 64 }

func (ed25519Sig) GenerateKey() ([]byte, []byte, error) {
	seed := rng(32)
	priv := ed25519.NewKeyFromSeed(seed)
	return append([]byte{}, priv.Public().(ed25519.PublicKey)...), seed, nil
}

func (ed25519Sig) ValidatePublic(pk []byte) error  { return checkLen("Ed25519", "public key", pk, 32) }
func (ed25519Sig) ValidatePrivate(sk []byte) error { return checkLen("Ed25519", "private key", sk, 32) }

func (ed25519Sig) Sign(sk, msg []byte) ([]byte, error) {
	if len(sk) != 32 {
		return nil, errBadKey
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(sk), msg), nil
}

func (ed25519Sig) Verify(pk, msg, sig []byte) bool {
	if len(pk) != 32 || len(sig) != 64 {
		return false
	}
	// crypto/ed25519 rejects non-canonical S (S ≥ L).
	return ed25519.Verify(ed25519.PublicKey(pk), msg, sig)
}

// ---------------------------------------------------------------------------
// 0x0106 BIP-340 Schnorr / secp256k1

type bip340Sig struct{}

func (bip340Sig) ID() uint16             { return 0x0106 }
func (bip340Sig) Name() string           { return "BIP340-secp256k1" }
func (bip340Sig) Sizes() (int, int, int) { return 32, 32, 64 }

func bip340Key(sk []byte) (*btcec.PrivateKey, error) {
	if len(sk) != 32 {
		return nil, fmt.Errorf("%w: BIP-340 private key length", ErrFormat)
	}
	d := os2ip(sk)
	if d.Sign() == 0 || d.Cmp(btcec.S256().N) >= 0 {
		return nil, fmt.Errorf("%w: BIP-340 private key out of range", ErrFormat)
	}
	priv, _ := btcec.PrivKeyFromBytes(sk)
	return priv, nil
}

func (bip340Sig) GenerateKey() ([]byte, []byte, error) {
	for {
		sk := rng(32)
		priv, err := bip340Key(sk)
		if err != nil {
			continue
		}
		return schnorr.SerializePubKey(priv.PubKey()), sk, nil
	}
}

func (bip340Sig) ValidatePublic(pk []byte) error {
	if len(pk) != 32 {
		return fmt.Errorf("%w: BIP-340 public key length", ErrFormat)
	}
	if _, err := schnorr.ParsePubKey(pk); err != nil {
		return fmt.Errorf("%w: BIP-340 public key: %v", ErrFormat, err)
	}
	return nil
}

func (bip340Sig) ValidatePrivate(sk []byte) error { _, err := bip340Key(sk); return err }

// bip340Msg32 implements §5.2: msg32 = SHA-256(t || t || input_i), t = SHA-256("U26-SIG-v1/BIP340").
func bip340Msg32(msg []byte) []byte {
	t := sha256.Sum256([]byte("U26-SIG-v1/BIP340"))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	h.Write(msg)
	return h.Sum(nil)
}

func (bip340Sig) Sign(sk, msg []byte) ([]byte, error) {
	priv, err := bip340Key(sk)
	if err != nil {
		return nil, err
	}
	var aux [32]byte
	copy(aux[:], rng(32))
	sig, err := schnorr.Sign(priv, bip340Msg32(msg), schnorr.CustomNonce(aux))
	if err != nil {
		return nil, err
	}
	return sig.Serialize(), nil
}

func (bip340Sig) Verify(pk, msg, sig []byte) bool {
	if len(pk) != 32 || len(sig) != 64 {
		return false
	}
	pub, err := schnorr.ParsePubKey(pk)
	if err != nil {
		return false
	}
	s, err := schnorr.ParseSignature(sig)
	if err != nil {
		return false
	}
	return s.Verify(bip340Msg32(msg), pub)
}

// ---------------------------------------------------------------------------
// 0x0107 SM2 / SM3 with ID "ultimate2026"

type sm2Sig struct{}

var sm2UID = []byte("ultimate2026")

func (sm2Sig) ID() uint16             { return 0x0107 }
func (sm2Sig) Name() string           { return "SM2-SM3" }
func (sm2Sig) Sizes() (int, int, int) { return 65, 32, 64 }

func (sm2Sig) GenerateKey() ([]byte, []byte, error) {
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sk := i2osp(priv.D, 32)
	pk := cat([]byte{4}, i2osp(priv.X, 32), i2osp(priv.Y, 32))
	return pk, sk, nil
}

func (sm2Sig) ValidatePublic(pk []byte) error {
	if len(pk) != 65 {
		return fmt.Errorf("%w: SM2 public key length", ErrFormat)
	}
	if _, err := sm2.NewPublicKey(pk); err != nil {
		return fmt.Errorf("%w: SM2 public key: %v", ErrFormat, err)
	}
	return nil
}

func (sm2Sig) ValidatePrivate(sk []byte) error {
	if len(sk) != 32 {
		return fmt.Errorf("%w: SM2 private key length", ErrFormat)
	}
	if _, err := sm2.NewPrivateKey(sk); err != nil {
		return fmt.Errorf("%w: SM2 private key: %v", ErrFormat, err)
	}
	return nil
}

// sm2Digest computes e = SM3(Z_A || msg) with Z_A over ID "ultimate2026" (§5.2).
func sm2Digest(pub *ecdsa.PublicKey, msg []byte) ([]byte, error) {
	za, err := sm2.CalculateZA(pub, sm2UID)
	if err != nil {
		return nil, err
	}
	h := sm3.New()
	h.Write(za)
	h.Write(msg)
	return h.Sum(nil), nil
}

func (sm2Sig) Sign(sk, msg []byte) ([]byte, error) {
	priv, err := sm2.NewPrivateKey(sk)
	if err != nil {
		return nil, err
	}
	e, err := sm2Digest(&priv.PublicKey, msg)
	if err != nil {
		return nil, err
	}
	r, s, err := sm2.Sign(rand.Reader, &priv.PrivateKey, e)
	if err != nil {
		return nil, err
	}
	return cat(i2osp(r, 32), i2osp(s, 32)), nil
}

func (sm2Sig) Verify(pk, msg, sig []byte) bool {
	if len(pk) != 65 || len(sig) != 64 {
		return false
	}
	pub, err := sm2.NewPublicKey(pk)
	if err != nil {
		return false
	}
	r, s := os2ip(sig[:32]), os2ip(sig[32:])
	n := sm2.P256().Params().N
	if r.Sign() <= 0 || r.Cmp(n) >= 0 || s.Sign() <= 0 || s.Cmp(n) >= 0 {
		return false
	}
	e, err := sm2Digest(pub, msg)
	if err != nil {
		return false
	}
	return sm2.Verify(pub, e, r, s)
}

// ---------------------------------------------------------------------------
// 0x0108 GOST R 34.10-2012 512 paramSetA / Streebog-512

// gostCurve is id-tc26-gost-3410-12-512-paramSetA with constants taken from gogost.
var gostCurve = func() *wCurve {
	g := gost3410.CurveIdtc26gost341012512paramSetA()
	if g.Co.Cmp(big.NewInt(1)) != 0 {
		panic("u26: GOST paramSetA cofactor is not 1")
	}
	return &wCurve{name: "GOST-512-paramSetA", p: g.P, a: g.A, b: g.B, gx: g.X, gy: g.Y, n: g.Q, size: 64}
}()

// Streebog512 returns the RFC 6986 512-bit digest as the conventional byte string
// returned by hash APIs (gogost, gost-engine): Streebog512(M1) = 1b54d01a… (§5.4).
func Streebog512(msg []byte) []byte {
	h := gost34112012512.New()
	h.Write(msg)
	return h.Sum(nil)
}

// gostE computes e = OS2IP(reverse(h)) mod q, and e = 1 if that gives 0 (§5.2).
func gostE(msg []byte) *big.Int {
	h := Streebog512(msg)
	rev := make([]byte, len(h))
	for i := range h {
		rev[i] = h[len(h)-1-i]
	}
	e := os2ip(rev)
	e.Mod(e, gostCurve.n)
	if e.Sign() == 0 {
		e.SetInt64(1)
	}
	return e
}

func gostEncodePK(x, y *big.Int) []byte { return cat(i2osp(x, 64), i2osp(y, 64)) }

type gostSig struct{}

func (gostSig) ID() uint16             { return 0x0108 }
func (gostSig) Name() string           { return "GOST-34.10-2012-512A" }
func (gostSig) Sizes() (int, int, int) { return 128, 64, 128 }

func (gostSig) GenerateKey() ([]byte, []byte, error) {
	pk, sk := wGenerate(gostCurve, gostEncodePK)
	return pk, sk, nil
}

func (gostSig) ValidatePublic(pk []byte) error { _, _, err := gostCurve.decodeXY(pk); return err }
func (gostSig) ValidatePrivate(sk []byte) error {
	_, err := gostCurve.decodeScalar(sk)
	return err
}

func (gostSig) Sign(sk, msg []byte) ([]byte, error) {
	d, err := gostCurve.decodeScalar(sk)
	if err != nil {
		return nil, err
	}
	r, s := gostCurve.gostSign(d, gostE(msg))
	return cat(i2osp(r, 64), i2osp(s, 64)), nil
}

func (gostSig) Verify(pk, msg, sig []byte) bool {
	x, y, err := gostCurve.decodeXY(pk)
	if err != nil || len(sig) != 128 {
		return false
	}
	return gostCurve.gostVerify(x, y, gostE(msg), os2ip(sig[:64]), os2ip(sig[64:]))
}

// ---------------------------------------------------------------------------
// 0x0109 BLS12-381 min-pk, basic scheme (BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_)

type blsSig struct{}

func (blsSig) ID() uint16             { return 0x0109 }
func (blsSig) Name() string           { return "BLS12-381-minpk" }
func (blsSig) Sizes() (int, int, int) { return 48, 32, 96 }

func blsPrivate(sk []byte) (*bls.PrivateKey[bls.KeyG1SigG2], error) {
	if len(sk) != 32 {
		return nil, fmt.Errorf("%w: BLS private key length", ErrFormat)
	}
	k := new(bls.PrivateKey[bls.KeyG1SigG2])
	// UnmarshalBinary rejects sk ≥ r and sk = 0.
	if err := k.UnmarshalBinary(sk); err != nil {
		return nil, fmt.Errorf("%w: BLS private key: %v", ErrFormat, err)
	}
	return k, nil
}

func blsPublic(pk []byte) (*bls.PublicKey[bls.KeyG1SigG2], error) {
	if len(pk) != 48 {
		return nil, fmt.Errorf("%w: BLS public key length", ErrFormat)
	}
	k := new(bls.PublicKey[bls.KeyG1SigG2])
	if err := k.UnmarshalBinary(pk); err != nil || !k.Validate() {
		return nil, fmt.Errorf("%w: BLS public key invalid", ErrFormat)
	}
	return k, nil
}

func (blsSig) GenerateKey() ([]byte, []byte, error) {
	k, err := bls.KeyGen[bls.KeyG1SigG2](rng(32), nil, nil)
	if err != nil {
		return nil, nil, err
	}
	sk, _ := k.MarshalBinary()
	pk, _ := k.PublicKey().MarshalBinary()
	return pk, sk, nil
}

func (blsSig) ValidatePublic(pk []byte) error  { _, err := blsPublic(pk); return err }
func (blsSig) ValidatePrivate(sk []byte) error { _, err := blsPrivate(sk); return err }

func (blsSig) Sign(sk, msg []byte) ([]byte, error) {
	k, err := blsPrivate(sk)
	if err != nil {
		return nil, err
	}
	return bls.Sign(k, msg), nil
}

func (blsSig) Verify(pk, msg, sig []byte) bool {
	k, err := blsPublic(pk)
	if err != nil || len(sig) != 96 {
		return false
	}
	return bls.Verify(k, msg, sig)
}

// ---------------------------------------------------------------------------
// 0x0201 ML-DSA-87 (FIPS 204, pure, empty context, hedged); sk is the seed ξ.

type mldsa87Sig struct{}

func (mldsa87Sig) ID() uint16             { return 0x0201 }
func (mldsa87Sig) Name() string           { return "ML-DSA-87" }
func (mldsa87Sig) Sizes() (int, int, int) { return mldsa87.PublicKeySize, 32, mldsa87.SignatureSize }

func mldsaFromSeed(sk []byte) (*mldsa87.PublicKey, *mldsa87.PrivateKey) {
	var seed [32]byte
	copy(seed[:], sk)
	return mldsa87.NewKeyFromSeed(&seed)
}

func (mldsa87Sig) GenerateKey() ([]byte, []byte, error) {
	seed := rng(32)
	pk, _ := mldsaFromSeed(seed)
	return pk.Bytes(), seed, nil
}

func (mldsa87Sig) ValidatePublic(pk []byte) error {
	return checkLen("ML-DSA-87", "public key", pk, mldsa87.PublicKeySize)
}
func (mldsa87Sig) ValidatePrivate(sk []byte) error {
	return checkLen("ML-DSA-87", "private key", sk, 32)
}

func (mldsa87Sig) Sign(sk, msg []byte) ([]byte, error) {
	if len(sk) != 32 {
		return nil, errBadKey
	}
	_, priv := mldsaFromSeed(sk)
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(priv, msg, nil, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (mldsa87Sig) Verify(pk, msg, sig []byte) bool {
	if len(pk) != mldsa87.PublicKeySize || len(sig) != mldsa87.SignatureSize {
		return false
	}
	var pub mldsa87.PublicKey
	if err := pub.UnmarshalBinary(pk); err != nil {
		return false
	}
	return mldsa87.Verify(&pub, msg, nil, sig)
}

func init() {
	for _, c := range []SigComponent{rsaPSS{}, ecdsaP521{}, ecdsaBrainpool{}, ed448Sig{}, ed25519Sig{},
		bip340Sig{}, sm2Sig{}, gostSig{}, blsSig{}, mldsa87Sig{}} {
		registerSig(c)
	}
}
