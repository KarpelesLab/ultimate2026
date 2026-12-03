// Package u26 is an independent Go implementation of the ultimate2026 ("U26")
// hybrid public-key specification (SPEC.md, draft v0.2): U26-SIG, U26-KEM/U26-ENC
// and U26-DH (U26-NIKE and the U26-HS handshake).
//
// This is a reference implementation. It is written for clarity and for
// cross-checking the specification, not for speed, and it is NOT constant time.
package u26

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrFormat is returned (wrapped) for any non-canonical or malformed encoding.
var ErrFormat = errors.New("u26: malformed encoding")

// ---------------------------------------------------------------------------
// §2.1 Encoding helpers: u8/u16/u32/u64 big-endian, bytes(x) = u32(len(x)) || x.

func u8(v uint8) []byte { return []byte{v} }

func u16(v uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return b[:]
}

func u32(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b[:]
}

func u64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

// lenBytes encodes bytes(x) = u32(len(x)) || x.
func lenBytes(x []byte) []byte {
	out := make([]byte, 0, 4+len(x))
	out = append(out, u32(uint32(len(x)))...)
	return append(out, x...)
}

// cat concatenates byte strings (the || operator).
func cat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// xorBytes returns a ⊕ b; both must have the same length.
func xorBytes(a, b []byte) []byte {
	if len(a) != len(b) {
		panic("u26: xor of unequal lengths")
	}
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// ---------------------------------------------------------------------------
// Strict reader used by every parser. Any short read is an error, and callers
// check reader.done() to reject trailing bytes (§1 principle 6).

type reader struct {
	b   []byte
	off int
	err error
}

func newReader(b []byte) *reader { return &reader{b: b} }

func (r *reader) fail(what string) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: %s at offset %d", ErrFormat, what, r.off)
	}
}

func (r *reader) take(n int, what string) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || len(r.b)-r.off < n {
		r.fail("truncated " + what)
		return nil
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v
}

func (r *reader) u8(what string) uint8 {
	v := r.take(1, what)
	if v == nil {
		return 0
	}
	return v[0]
}

func (r *reader) u16(what string) uint16 {
	v := r.take(2, what)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint16(v)
}

func (r *reader) u32(what string) uint32 {
	v := r.take(4, what)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v)
}

func (r *reader) u64(what string) uint64 {
	v := r.take(8, what)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint64(v)
}

// bytes reads bytes(x).
func (r *reader) bytes(what string) []byte {
	n := r.u32(what + " length")
	if r.err != nil {
		return nil
	}
	if uint64(n) > uint64(len(r.b)-r.off) {
		r.fail("truncated " + what)
		return nil
	}
	return r.take(int(n), what)
}

func (r *reader) remaining() int { return len(r.b) - r.off }

// finish returns the first error, or an error if bytes remain.
func (r *reader) finish() error {
	if r.err != nil {
		return r.err
	}
	if r.off != len(r.b) {
		return fmt.Errorf("%w: %d trailing bytes", ErrFormat, len(r.b)-r.off)
	}
	return nil
}
