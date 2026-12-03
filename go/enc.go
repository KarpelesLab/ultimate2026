package u26

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
)

// §6.4 U26-ENC multi-recipient encryption.

const (
	demSuite         = 0x01
	DefaultChunkSize = 1 << 20
	minChunkSize     = 1 << 16
	maxChunkSize     = 1 << 24
)

// Recipient is one recipient of an encrypted message. Anonymous recipients get
// 192 zero bytes instead of their fingerprint.
type Recipient struct {
	Key       *PublicKey
	Anonymous bool
}

var zeroFpr = make([]byte, THashSize)

// EncryptOptions tunes Encrypt. A zero ChunkSize means DefaultChunkSize.
type EncryptOptions struct {
	ChunkSize uint32
}

func validChunkSize(cs uint32) bool {
	return cs >= minChunkSize && cs <= maxChunkSize && cs&(cs-1) == 0
}

func wrapKey(ms []byte, j uint16) []byte {
	return TKDF(ms, cat([]byte("U26-ENC-v1 wrap"), u16(j)), 192)
}

// Encrypt encrypts m to every recipient with associated data aad (§6.4).
func Encrypt(recipients []Recipient, m, aad []byte, opts *EncryptOptions) ([]byte, error) {
	cs := uint32(DefaultChunkSize)
	if opts != nil && opts.ChunkSize != 0 {
		cs = opts.ChunkSize
	}
	if !validChunkSize(cs) {
		return nil, errors.New("u26: chunk size must be a power of two in [2^16, 2^24]")
	}
	if len(recipients) == 0 || len(recipients) > 0xFFFF {
		return nil, errors.New("u26: need 1 to 65535 recipients")
	}
	// kem_profile MUST be U26-KEM-MAX (§6.4).
	profile := ProfileKEMMax
	for _, rc := range recipients {
		if rc.Key.Profile != profile {
			return nil, errors.New("u26: every recipient key must be a U26-KEM-MAX key")
		}
	}
	nonce := rng(32)
	cek := tkdfs(cat(rng(64), nonce), "U26-ENC-v1 cek", 64)

	hdr := cat(header(TypeEncrypted), u16(profile), u8(demSuite), u32(cs), nonce, u16(uint16(len(recipients))))
	for j, rc := range recipients {
		ct, ms, err := Encapsulate(rc.Key)
		if err != nil {
			return nil, err
		}
		W := wrapKey(ms, uint16(j))
		wrapped := xorBytes(cek, W[0:64])
		tag := TMAC(W[64:192], cat([]byte("U26-ENC-v1 wrap"), u16(uint16(j)), wrapped))
		fpr := zeroFpr
		if !rc.Anonymous {
			fpr = rc.Key.Fingerprint()
		}
		hdr = append(hdr, cat(fpr, ct, wrapped, tag)...)
	}

	H := THash(hdr)
	k := deriveDEMKeys(cek, []byte("U26-ENC-v1 dem"), H)
	aadHash := THash(aad)
	out := hdr
	// Non-final chunks hold exactly cs bytes; the final chunk holds the rest
	// (1 … cs bytes, or 0 bytes only for an empty message), §6.4.
	i := uint32(0)
	for {
		n := len(m)
		final := n <= int(cs)
		if !final {
			n = int(cs)
		}
		out = append(out, demSeal(k, H, aadHash, i, final, m[:n])...)
		m = m[n:]
		if final {
			break
		}
		if i == 0xFFFFFFFF {
			return nil, errors.New("u26: message too long")
		}
		i++
	}
	return out, nil
}

// encEntry is a parsed RecipientEntry.
type encEntry struct {
	fpr     []byte
	ct      *kemCT
	wrapped []byte
	tag     []byte
}

// EncHeader is the parsed public part of an EncMessage.
type EncHeader struct {
	KEMProfile uint16
	ChunkSize  uint32
	Nonce      []byte
	entries    []encEntry
	headerLen  int
}

// RecipientFingerprints returns the recipient_fpr fields in order (zeros for anonymous entries).
func (h *EncHeader) RecipientFingerprints() [][]byte {
	var out [][]byte
	for _, e := range h.entries {
		out = append(out, e.fpr)
	}
	return out
}

// ParseEncHeader parses everything before the first chunk.
func ParseEncHeader(msg []byte) (*EncHeader, error) {
	r := newReader(msg)
	if err := expectHeader(r, TypeEncrypted); err != nil {
		return nil, err
	}
	h := &EncHeader{}
	h.KEMProfile = r.u16("kem_profile")
	suite := r.u8("dem_suite")
	h.ChunkSize = r.u32("chunk_size")
	h.Nonce = r.take(32, "nonce")
	nr := r.u16("recipient count")
	if r.err != nil {
		return nil, r.err
	}
	if suite != demSuite {
		return nil, fmt.Errorf("%w: unknown dem_suite %d", ErrFormat, suite)
	}
	if !validChunkSize(h.ChunkSize) {
		return nil, fmt.Errorf("%w: invalid chunk_size %d", ErrFormat, h.ChunkSize)
	}
	if nr == 0 {
		return nil, fmt.Errorf("%w: no recipients", ErrFormat)
	}
	if h.KEMProfile != ProfileKEMMax {
		return nil, fmt.Errorf("%w: kem_profile 0x%04x is not U26-KEM-MAX", ErrFormat, h.KEMProfile)
	}
	var err error
	for j := 0; j < int(nr); j++ {
		var e encEntry
		e.fpr = r.take(THashSize, "recipient_fpr")
		if r.err != nil {
			return nil, r.err
		}
		e.ct, err = readKEMCT(r, h.KEMProfile)
		if err != nil {
			return nil, err
		}
		e.wrapped = r.take(64, "wrapped_cek")
		e.tag = r.take(TMACTagSize, "wrap_tag")
		if r.err != nil {
			return nil, r.err
		}
		h.entries = append(h.entries, e)
	}
	h.headerLen = r.off
	return h, nil
}

// Decrypt decrypts an EncMessage with a KEM private key and checks aad (§6.4).
// No plaintext is returned unless every chunk authenticates and the stream is
// correctly terminated.
func Decrypt(sk *PrivateKey, msg, aad []byte) ([]byte, error) {
	if profiles[sk.Profile].role != RoleKEM {
		return nil, errors.New("u26: not a KEM private key")
	}
	h, err := ParseEncHeader(msg)
	if err != nil {
		return nil, err
	}
	if h.KEMProfile != sk.Profile {
		return nil, fmt.Errorf("%w: message KEM profile does not match key", ErrFormat)
	}
	// Candidates: entries addressed to fpr(PK) first, then anonymous entries, in order.
	myFpr := sk.Public.Fingerprint()
	var cands []int
	for j, e := range h.entries {
		if bytes.Equal(e.fpr, myFpr) {
			cands = append(cands, j)
		}
	}
	for j, e := range h.entries {
		if bytes.Equal(e.fpr, zeroFpr) {
			cands = append(cands, j)
		}
	}
	var cek []byte
	for _, j := range cands {
		e := h.entries[j]
		ms := decapsulate(sk, e.ct)
		W := wrapKey(ms, uint16(j))
		if tmacVerify(W[64:192], cat([]byte("U26-ENC-v1 wrap"), u16(uint16(j)), e.wrapped), e.tag) {
			cek = xorBytes(e.wrapped, W[0:64])
			break
		}
	}
	if cek == nil {
		return nil, fmt.Errorf("%w: no recipient entry opens with this key", ErrAuth)
	}

	H := THash(msg[:h.headerLen])
	k := deriveDEMKeys(cek, []byte("U26-ENC-v1 dem"), H)
	aadHash := THash(aad)
	r := newReader(msg)
	r.off = h.headerLen
	var out []byte
	for i := uint64(0); ; i++ {
		if r.remaining() == 0 {
			return nil, fmt.Errorf("%w: stream ends without a final chunk", ErrFormat)
		}
		if i > 0xFFFFFFFF {
			return nil, fmt.Errorf("%w: too many chunks", ErrFormat)
		}
		rec, err := readDEMRecord(r, int(h.ChunkSize))
		if err != nil {
			return nil, err
		}
		if rec.final == 0 && len(rec.c) != int(h.ChunkSize) {
			return nil, fmt.Errorf("%w: non-final chunk %d is not chunk_size bytes", ErrFormat, i)
		}
		p, err := demOpenRecord(k, H, aadHash, uint32(i), rec)
		if err != nil {
			return nil, err
		}
		out = append(out, p...)
		if rec.final == 1 {
			break
		}
	}
	if r.remaining() != 0 {
		return nil, fmt.Errorf("%w: data after the final chunk", ErrFormat)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Signed and encrypted messages (§6.4 last paragraph).

// signcryptBinding returns THash(sorted recipient_fpr fields), where the fields are
// those that appear in the RecipientEntries (192 zero bytes for anonymous
// recipients), sorted lexicographically and concatenated. See SPEC_ISSUES.md.
func signcryptBinding(fprs [][]byte) []byte {
	s := make([][]byte, len(fprs))
	copy(s, fprs)
	sort.Slice(s, func(i, j int) bool { return bytes.Compare(s[i], s[j]) < 0 })
	return THash(bytes.Join(s, nil))
}

// SignEncrypt signs THash(sorted recipient fingerprints) || m with ctx
// "U26-signcrypt-v1", then encrypts bytes(Signature) || m.
func SignEncrypt(sigSK *PrivateKey, recipients []Recipient, m, aad []byte, opts *EncryptOptions) ([]byte, error) {
	var fprs [][]byte
	for _, rc := range recipients {
		if rc.Anonymous {
			fprs = append(fprs, zeroFpr)
		} else {
			fprs = append(fprs, rc.Key.Fingerprint())
		}
	}
	sig, err := Sign(sigSK, cat(signcryptBinding(fprs), m), []byte("U26-signcrypt-v1"))
	if err != nil {
		return nil, err
	}
	return Encrypt(recipients, cat(lenBytes(sig), m), aad, opts)
}

// DecryptVerify reverses SignEncrypt, verifying the signature against sigPK.
func DecryptVerify(sk *PrivateKey, sigPK *PublicKey, msg, aad []byte) ([]byte, error) {
	h, err := ParseEncHeader(msg)
	if err != nil {
		return nil, err
	}
	pt, err := Decrypt(sk, msg, aad)
	if err != nil {
		return nil, err
	}
	r := newReader(pt)
	sig := r.bytes("signature")
	if r.err != nil {
		return nil, r.err
	}
	m := pt[r.off:]
	if err := Verify(sigPK, cat(signcryptBinding(h.RecipientFingerprints()), m), []byte("U26-signcrypt-v1"), sig); err != nil {
		return nil, err
	}
	return m, nil
}
