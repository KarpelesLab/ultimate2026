package u26

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/brainpool"
	"github.com/cloudflare/circl/sign/ed448"
	camellia "github.com/dgryski/go-camellia"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
	"github.com/zeebo/blake3"
	"go.cypherpunks.ru/gogost/v5/gost3410"
	"golang.org/x/crypto/chacha20"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 3713 Appendix A, 256-bit key.
func TestCamelliaRFC3713(t *testing.T) {
	key := unhex(t, "0123456789abcdeffedcba98765432100011223344556677 8899aabbccddeeff")
	pt := unhex(t, "0123456789abcdeffedcba9876543210")
	c, err := camellia.New(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 16)
	c.Encrypt(out, pt)
	if hex.EncodeToString(out) != "9acc237dff16d76c20ef7c919e3a7509" {
		t.Fatalf("Camellia-256 KAT: %x", out)
	}
}

// draft-irtf-cfrg-xchacha §2.2.1 HChaCha20 test vector, and the §2.6 construction
// (XChaCha20 = ChaCha20(HChaCha20(k, n[0:16]), 0^4 || n[16:24])).
func TestXChaCha20(t *testing.T) {
	key := unhex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	nonce := unhex(t, "000000090000004a0000000031415927")
	sub, err := chacha20.HChaCha20(key, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sub) != "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc" {
		t.Fatalf("HChaCha20 KAT: %x", sub)
	}
	n24 := unhex(t, "404142434445464748494a4b4c4d4e4f5051525354555658")
	x, _ := chacha20.NewUnauthenticatedCipher(key, n24)
	a := make([]byte, 300)
	x.XORKeyStream(a, a)
	sub2, _ := chacha20.HChaCha20(key, n24[:16])
	c, _ := chacha20.NewUnauthenticatedCipher(sub2, append([]byte{0, 0, 0, 0}, n24[16:]...))
	b := make([]byte, 300)
	c.XORKeyStream(b, b)
	if !bytes.Equal(a, b) {
		t.Fatal("XChaCha20 construction mismatch")
	}
}

// NIST SP 800-185 KMAC256 samples #4–#6.
func TestKMAC256(t *testing.T) {
	key := unhex(t, "404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F")
	small := unhex(t, "00010203")
	big200 := make([]byte, 200)
	for i := range big200 {
		big200[i] = byte(i)
	}
	cases := []struct {
		x    []byte
		s    string
		want string
	}{
		{small, "My Tagged Application", "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD"},
		{big200, "", "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69"},
		{big200, "My Tagged Application", "B58618F71F92E1D56C1B8C55DDD7CD188B97B4CA4D99831EB2699A837DA2E4D970FBACFDE50033AEA585F1A2708510C32D07880801BD182898FE476876FC8965"},
	}
	for i, c := range cases {
		got := KMAC256(key, c.x, 512, []byte(c.s))
		if !strings.EqualFold(hex.EncodeToString(got), c.want) {
			t.Errorf("KMAC256 sample %d: %x", i+4, got)
		}
	}
}

// BLAKE3 official test_vectors.json, input_len 0 (first 32 bytes of each mode).
func TestBLAKE3(t *testing.T) {
	h := blake3.New()
	if got := hex.EncodeToString(h.Sum(nil)); got != "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" {
		t.Errorf("hash: %s", got)
	}
	k, _ := blake3.NewKeyed([]byte("whats the Elvish word for friend"))
	if got := hex.EncodeToString(k.Sum(nil)); got != "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26" {
		t.Errorf("keyed: %s", got)
	}
	out := make([]byte, 32)
	blake3.DeriveKey("BLAKE3 2019-12-27 16:29:52 test vectors context", nil, out)
	if got := hex.EncodeToString(out); got != "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d" {
		t.Errorf("derive_key: %s", got)
	}
}

// §5.4 Streebog byte-order check (RFC 6986 M1).
func TestStreebogM1(t *testing.T) {
	got := Streebog512([]byte("012345678901234567890123456789012345678901234567890123456789012"))
	want := "1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48"
	if hex.EncodeToString(got) != want {
		t.Fatalf("Streebog-512(M1) = %x", got)
	}
}

// RFC 8032 §7.1 TEST 1 (Ed25519) and §7.4 "Blank" (Ed448).
func TestEdDSARFC8032(t *testing.T) {
	sk := unhex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	sig, _ := ed25519Sig{}.Sign(sk, nil)
	if hex.EncodeToString(sig) != "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" {
		t.Errorf("Ed25519 KAT: %x", sig)
	}
	if pk := ed25519.NewKeyFromSeed(sk).Public().(ed25519.PublicKey); hex.EncodeToString(pk) != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" {
		t.Errorf("Ed25519 pk: %x", pk)
	}
	sk448 := unhex(t, "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b")
	pk448 := ed448.NewKeyFromSeed(sk448).Public().(ed448.PublicKey)
	if hex.EncodeToString(pk448) != "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180" {
		t.Errorf("Ed448 pk: %x", pk448)
	}
	sig448, _ := ed448Sig{}.Sign(sk448, nil)
	if hex.EncodeToString(sig448) != "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600" {
		t.Errorf("Ed448 sig: %x", sig448)
	}
	// Non-canonical S (S + L) must be rejected.
	L := unhex(t, "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	bad := append([]byte{}, sig...)
	var carry int
	for i := 0; i < 32; i++ {
		v := int(bad[32+i]) + int(L[i]) + carry
		bad[32+i] = byte(v)
		carry = v >> 8
	}
	pk := ed25519.NewKeyFromSeed(sk).Public().(ed25519.PublicKey)
	if (ed25519Sig{}).Verify(pk, nil, bad) {
		t.Error("Ed25519 accepted non-canonical S")
	}
}

// RFC 7748 §6.1 X25519.
func TestX25519RFC7748(t *testing.T) {
	a := unhex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	bpk := unhex(t, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	z, err := groupX25519.dh(a, bpk)
	if err != nil || hex.EncodeToString(z) != "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742" {
		t.Fatalf("X25519 KAT: %x %v", z, err)
	}
	k, _ := ecdh.X25519().NewPrivateKey(a)
	if hex.EncodeToString(k.PublicKey().Bytes()) != "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" {
		t.Fatal("X25519 pk")
	}
	// all-zero output (low-order point) is an error
	if _, err := groupX25519.dh(a, make([]byte, 32)); err == nil {
		t.Fatal("X25519 accepted the zero point")
	}
}

// RFC 7919 ffdhe8192 prime, cross-checked with OpenSSL's built-in group.
const ffdhe8192Hex = "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91CAEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A4E677D2C38532A3A23BA4442CAF53EA63BB454329B7624C8917BDD64B1C0FD4CB38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E7FB29F8C183023C3587E38DA0077D9B4763E4E4B94B2BBC194C6651E77CAF992EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538CD72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B91178CCF2DD5CACEF403EC9D1810C6272B045B3B71F9DC6B80D63FDD4A8E9ADB1E6962A69526D43161C1A41D570D7938DAD4A40E329CCFF46AAA36AD004CF600C8381E425A31D951AE64FDB23FCEC9509D43687FEB69EDD1CC5E0B8CC3BDF64B10EF86B63142A3AB8829555B2F747C932665CB2C0F1CC01BD70229388839D2AF05E454504AC78B7582822846C0BA35C35F5C59160CC046FD8251541FC68C9C86B022BB7099876A460E7451A8A93109703FEE1C217E6C3826E52C51AA691E0E423CFC99E9E31650C1217B624816CDAD9A95F9D5B8019488D9C0A0A1FE3075A577E23183F81D4A3F2FA4571EFC8CE0BA8A4FE8B6855DFE72B0A66EDED2FBABFBE58A30FAFABE1C5D71A87E2F741EF8C1FE86FEA6BBFDE530677F0D97D11D49F7A8443D0822E506A9F4614E011E2A94838FF88CD68C8BB7C5C6424CFFFFFFFFFFFFFFFF"

func TestFFDHE8192Prime(t *testing.T) {
	want, _ := new(big.Int).SetString(ffdhe8192Hex, 16)
	if ffdheP.Cmp(want) != 0 {
		t.Fatal("ffdhe8192 prime mismatch")
	}
	if testing.Short() {
		return
	}
	if !ffdheP.ProbablyPrime(2) || !ffdheQ.ProbablyPrime(2) {
		t.Fatal("ffdhe8192 is not a safe prime")
	}
}

// brainpoolP512r1: domain parameters and arithmetic cross-checked with ProtonMail/go-crypto.
func TestBrainpoolCurve(t *testing.T) {
	c := brainpoolP512r1
	ref := brainpool.P512r1().Params()
	if ref.P.Cmp(c.p) != 0 || ref.N.Cmp(c.n) != 0 || ref.Gx.Cmp(c.gx) != 0 || ref.Gy.Cmp(c.gy) != 0 {
		t.Fatal("brainpool params differ from reference")
	}
	if !c.onCurve(c.gx, c.gy) {
		t.Fatal("G not on curve")
	}
	if _, _, ok := c.scalarMult(c.n, c.gx, c.gy); ok {
		t.Fatal("n·G != O")
	}
	// The twisted curve t1 has B_t = B·Z^6 with A·Z^4 = −3 (RFC 5639 §3).
	z := hexInt("12EE58E6764838B69782136F0F2D3BA06E27695716054092E60A80BEDB212B64E585D90BCE13761F85C3F1D2A64E3BE8FEA2220F01EBA5EEB0F35DBD29D922AB")
	z4 := new(big.Int).Exp(z, big.NewInt(4), c.p)
	a4 := new(big.Int).Mul(c.a, z4)
	a4.Mod(a4, c.p)
	if new(big.Int).Sub(c.p, a4).Int64() != 3 {
		t.Fatal("A·Z^4 != -3")
	}
	bt := new(big.Int).Mul(c.b, new(big.Int).Exp(z, big.NewInt(6), c.p))
	if bt.Mod(bt, c.p).Cmp(brainpool.P512t1().Params().B) != 0 {
		t.Fatal("B·Z^6 != B_t")
	}
	for i := 0; i < 3; i++ {
		k := randScalar(c.n)
		x, y, _ := c.scalarMult(k, c.gx, c.gy)
		rx, ry := brainpool.P512r1().ScalarBaseMult(k.Bytes())
		if rx.Cmp(x) != 0 || ry.Cmp(y) != 0 {
			t.Fatal("scalar multiplication differs from reference")
		}
	}
}

// GOST: constants from gogost; signatures cross-verified with gogost.
func TestGOSTInterop(t *testing.T) {
	g := gost3410.CurveIdtc26gost341012512paramSetA()
	if !gostCurve.onCurve(gostCurve.gx, gostCurve.gy) {
		t.Fatal("GOST G not on curve")
	}
	pk, sk, _ := gostSig{}.GenerateKey()
	msg := []byte("interop message")
	sig, _ := gostSig{}.Sign(sk, msg)
	pub, err := gost3410.NewPublicKeyBE(g, pk)
	if err != nil {
		t.Fatal(err)
	}
	h := Streebog512(msg)
	rev := make([]byte, 64)
	for i := range h {
		rev[i] = h[63-i]
	}
	// gogost uses e = OS2IP(digest) and the signature layout s || r; we pass
	// reverse(h) so that its e equals the §5.2 e = OS2IP(reverse(h)) mod q.
	ok, err := pub.VerifyDigest(rev, append(append([]byte{}, sig[64:]...), sig[:64]...))
	if err != nil || !ok {
		t.Fatal("gogost rejects our GOST signature")
	}
	prv, _ := gost3410.NewPrivateKeyBE(g, sk)
	gs, _ := prv.SignDigest(rev, randReader{})
	if !(gostSig{}).Verify(pk, msg, append(append([]byte{}, gs[64:]...), gs[:64]...)) {
		t.Fatal("we reject gogost's GOST signature")
	}
	// GOST ECDH agrees with gogost point multiplication.
	pk2, sk2, _ := groupGOST.generate()
	z, _ := groupGOST.dh(sk, pk2)
	pub2, _ := gost3410.NewPublicKeyBE(g, pk2)
	x, _, _ := g.Exp(os2ip(sk), pub2.X, pub2.Y)
	if os2ip(z).Cmp(x) != 0 {
		t.Fatal("GOST ECDH mismatch")
	}
	_ = sk2
}

// SM2 Z_A computed by hand from the §5.2 formula matches gmsm.
func TestSM2ZA(t *testing.T) {
	pk, _, _ := sm2Sig{}.GenerateKey()
	pub, _ := sm2.NewPublicKey(pk)
	p := sm2.P256().Params()
	a := new(big.Int).Sub(p.P, big.NewInt(3))
	h := sm3.New()
	h.Write([]byte{0x00, 0x60}) // ENTL = 96 bits
	h.Write([]byte("ultimate2026"))
	h.Write(i2osp(a, 32))
	h.Write(i2osp(p.B, 32))
	h.Write(i2osp(p.Gx, 32))
	h.Write(i2osp(p.Gy, 32))
	h.Write(pk[1:])
	want := h.Sum(nil)
	got, _ := sm2.CalculateZA(pub, sm2UID)
	if !bytes.Equal(got, want) {
		t.Fatal("SM2 Z_A mismatch")
	}
}

type randReader struct{}

func (randReader) Read(p []byte) (int, error) { copy(p, rng(len(p))); return len(p), nil }
