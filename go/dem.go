package u26

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"

	camellia "github.com/dgryski/go-camellia"
	"golang.org/x/crypto/chacha20"
)

// ---------------------------------------------------------------------------
// §2.6 TStream

// TStreamKeySize is the TStream key length:
// ka(32) || kc(32) || kx(32) || iva(8) || ivc(8) || nx(16).
const TStreamKeySize = 128

// maxChunkBytes is the per-chunk-index TStream limit (2^24 bytes).
const maxChunkBytes = 1 << 24

func ctrStream(b cipher.Block, iv8 []byte, i uint32, n int) []byte {
	ctr := cat(iv8, u32(i), u32(0)) // 16-byte initial counter block
	out := make([]byte, n)
	cipher.NewCTR(b, ctr).XORKeyStream(out, out)
	return out
}

// TStream(K, i, n) = AES-256-CTR ⊕ Camellia-256-CTR ⊕ XChaCha20 keystreams (§2.6).
func TStream(K []byte, i uint32, n int) []byte {
	if len(K) != TStreamKeySize {
		panic("u26: TStream key must be 128 bytes")
	}
	if n < 0 || n > maxChunkBytes {
		panic("u26: TStream length exceeds 2^24 bytes")
	}
	ka, kc, kx := K[0:32], K[32:64], K[64:96]
	iva, ivc, nx := K[96:104], K[104:112], K[112:128]

	ab, err := aes.NewCipher(ka)
	if err != nil {
		panic(err)
	}
	s1 := ctrStream(ab, iva, i, n)

	cb, err := camellia.New(kc)
	if err != nil {
		panic(err)
	}
	s2 := ctrStream(cb, ivc, i, n)

	// XChaCha20 with 24-byte nonce nx || u64(i), initial block counter 0.
	// x/crypto/chacha20 implements draft-irtf-cfrg-xchacha for 24-byte nonces.
	xc, err := chacha20.NewUnauthenticatedCipher(kx, cat(nx, u64(uint64(i))))
	if err != nil {
		panic(err)
	}
	s3 := make([]byte, n)
	xc.XORKeyStream(s3, s3)

	for j := range s1 {
		s1[j] ^= s2[j] ^ s3[j]
	}
	return s1
}

// ---------------------------------------------------------------------------
// §2.7 DEM: chunked encrypt-then-MAC

// ErrAuth is returned when a DEM tag, wrap tag, key confirmation or signature fails.
var ErrAuth = errors.New("u26: authentication failed")

// demKeys holds the TStream and TMAC keys of one DEM stream.
type demKeys struct {
	enc []byte // 128-byte TStream key
	mac []byte // 128-byte TMAC key
}

// DEMKeys(secret, label, binding) = TKDF(secret, label || binding, 256) (§2.7).
func deriveDEMKeys(secret, label, binding []byte) demKeys {
	k := TKDF(secret, cat(label, binding), 256)
	return demKeys{enc: k[0:128], mac: k[128:256]}
}

func demMacInput(binding, aadHash []byte, i uint32, final uint8, c []byte) []byte {
	return cat([]byte("U26-DEM-v1"), binding, aadHash, u32(i), u8(final), lenBytes(c))
}

// demSeal returns u8(final) || bytes(c) || tag. aadHash is THash(aad).
func demSeal(k demKeys, binding, aadHash []byte, i uint32, final bool, p []byte) []byte {
	if len(p) > maxChunkBytes {
		panic("u26: DEM chunk too large")
	}
	var f uint8
	if final {
		f = 1
	}
	c := xorBytes(p, TStream(k.enc, i, len(p)))
	tag := TMAC(k.mac, demMacInput(binding, aadHash, i, f, c))
	return cat(u8(f), lenBytes(c), tag)
}

// demRecord is a parsed but not yet authenticated DEM record.
type demRecord struct {
	final uint8
	c     []byte
	tag   []byte
}

// readDEMRecord parses u8(final) || bytes(c) || tag(96) from r. maxLen bounds len(c).
func readDEMRecord(r *reader, maxLen int) (demRecord, error) {
	var rec demRecord
	rec.final = r.u8("DEM final flag")
	n := r.u32("DEM chunk length")
	if r.err != nil {
		return rec, r.err
	}
	if rec.final > 1 {
		return rec, fmt.Errorf("%w: DEM final flag %d", ErrFormat, rec.final)
	}
	if uint64(n) > uint64(maxLen) {
		return rec, fmt.Errorf("%w: DEM chunk length %d exceeds %d", ErrFormat, n, maxLen)
	}
	rec.c = r.take(int(n), "DEM ciphertext")
	rec.tag = r.take(TMACTagSize, "DEM tag")
	return rec, r.err
}

// demOpenRecord verifies the tag of rec and only then decrypts it.
func demOpenRecord(k demKeys, binding, aadHash []byte, i uint32, rec demRecord) ([]byte, error) {
	if !tmacVerify(k.mac, demMacInput(binding, aadHash, i, rec.final, rec.c), rec.tag) {
		return nil, ErrAuth
	}
	return xorBytes(rec.c, TStream(k.enc, i, len(rec.c))), nil
}

// demOpen parses and opens a single complete record (no trailing bytes).
func demOpen(k demKeys, binding, aadHash []byte, i uint32, record []byte) (p []byte, final bool, err error) {
	r := newReader(record)
	rec, err := readDEMRecord(r, maxChunkBytes)
	if err != nil {
		return nil, false, err
	}
	if err := r.finish(); err != nil {
		return nil, false, err
	}
	p, err = demOpenRecord(k, binding, aadHash, i, rec)
	return p, rec.final == 1, err
}
