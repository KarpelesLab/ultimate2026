package u26

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"

	"github.com/zeebo/blake3"
)

// rng returns n bytes from the operating system CSPRNG (§2.1). No other
// independent entropy source is available to this implementation, so the
// optional TKDF mixing step is not applied.
func rng(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("u26: system RNG failure: " + err.Error())
	}
	return b
}

// ---------------------------------------------------------------------------
// §2.2 THash

// THashSize is the output length of THash (and of fingerprints).
const THashSize = 192

// THash(x) = SHA-512(x) || SHA3-512(x) || BLAKE3(x, out = 64) (§2.2).
func THash(x []byte) []byte {
	a := sha512.Sum512(x)
	b := sha3.Sum512(x)
	h := blake3.New()
	h.Write(x)
	c := make([]byte, 64)
	h.Digest().Read(c)
	return cat(a[:], b[:], c)
}

// ---------------------------------------------------------------------------
// §2.3 KMAC256 (NIST SP 800-185)

func leftEncode(x uint64) []byte {
	var b [9]byte
	n := 0
	for v := x; v > 0; v >>= 8 {
		n++
	}
	if n == 0 {
		n = 1
	}
	for i := 0; i < n; i++ {
		b[n-i] = byte(x >> (8 * uint(i)))
	}
	b[0] = byte(n)
	return b[:n+1]
}

func rightEncode(x uint64) []byte {
	l := leftEncode(x)
	out := append([]byte{}, l[1:]...)
	return append(out, l[0])
}

func encodeString(s []byte) []byte {
	return cat(leftEncode(uint64(len(s))*8), s)
}

func bytepad(x []byte, w int) []byte {
	out := cat(leftEncode(uint64(w)), x)
	for len(out)%w != 0 {
		out = append(out, 0)
	}
	return out
}

// KMAC256 computes KMAC256(K, X, L, S) with L in bits (a multiple of 8).
func KMAC256(K, X []byte, Lbits int, S []byte) []byte {
	if Lbits%8 != 0 {
		panic("u26: KMAC256 output length must be a whole number of bytes")
	}
	h := sha3.NewCSHAKE256([]byte("KMAC"), S)
	h.Write(bytepad(encodeString(K), 136))
	h.Write(X)
	h.Write(rightEncode(uint64(Lbits)))
	out := make([]byte, Lbits/8)
	h.Read(out)
	return out
}

// ---------------------------------------------------------------------------
// §2.4 TKDF

const tkdfBlake3Context = "ultimate2026 2026-12-03 TKDF v1"

// TKDF(ikm, label, L) = HKDF-SHA-512 ⊕ KMAC256 ⊕ BLAKE3-derive_key (§2.4).
func TKDF(ikm, label []byte, L int) []byte {
	if L < 1 || L > 16320 {
		panic("u26: TKDF output length out of range")
	}
	A, err := hkdf.Key(sha512.New, ikm, []byte("U26-TKDF-v1"), string(label), L)
	if err != nil {
		panic("u26: HKDF failure: " + err.Error())
	}
	B := KMAC256(ikm, label, 8*L, []byte("U26-TKDF-v1"))
	C := make([]byte, L)
	blake3.DeriveKey(tkdfBlake3Context, cat(lenBytes(label), ikm), C)
	return xorBytes(xorBytes(A, B), C)
}

// tkdfs is TKDF with a string label.
func tkdfs(ikm []byte, label string, L int) []byte { return TKDF(ikm, []byte(label), L) }

// ---------------------------------------------------------------------------
// §2.5 TMAC

// TMACKeySize and TMACTagSize are the TMAC key and tag lengths.
const (
	TMACKeySize = 128
	TMACTagSize = 96
)

// TMAC(K, x) = HMAC-SHA-512(k_h, x)[0:32] || KMAC256(k_k, x, 256, "U26-TMAC-v1")
// || BLAKE3-keyed(k_b, x, 32), with K = k_h(64) || k_k(32) || k_b(32) (§2.5).
func TMAC(K, x []byte) []byte {
	if len(K) != TMACKeySize {
		panic("u26: TMAC key must be 128 bytes")
	}
	m := hmac.New(sha512.New, K[0:64])
	m.Write(x)
	a := m.Sum(nil)[0:32]
	b := KMAC256(K[64:96], x, 256, []byte("U26-TMAC-v1"))
	h, err := blake3.NewKeyed(K[96:128])
	if err != nil {
		panic(err)
	}
	h.Write(x)
	c := h.Sum(nil)[0:32]
	return cat(a, b, c)
}

// tmacVerify recomputes TMAC and compares all 96 bytes in constant time.
func tmacVerify(K, x, tag []byte) bool {
	want := TMAC(K, x)
	return len(tag) == TMACTagSize && subtle.ConstantTimeCompare(want, tag) == 1
}
