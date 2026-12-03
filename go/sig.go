package u26

import (
	"bytes"
	"errors"
	"fmt"
)

// §5 U26-SIG: AND-composition of every signature component.

// Signature is a parsed composite signature (type 0x05).
type Signature struct {
	Profile uint16
	Fpr     []byte // fpr(PK), 192 bytes
	R       []byte // 64-byte randomizer
	IDs     []uint16
	Sigs    [][]byte
}

// sigMessage computes M' (§5.1).
func sigMessage(profile uint16, fpr, ctx, R, m []byte) []byte {
	mu := THash(cat([]byte("U26-SIG-v1 msg"), R, m))
	return cat([]byte("U26-SIG-v1"), u16(profile), fpr, u8(uint8(len(ctx))), ctx, R, mu)
}

// sigInput computes input_i = "U26-SIG-v1/" || u16(alg_id_i) || M'.
func sigInput(id uint16, Mp []byte) []byte { return cat([]byte("U26-SIG-v1/"), u16(id), Mp) }

// Sign produces a composite signature over m with application context ctx (§5.2).
// Every component signature is verified before release; a component that fails
// verification is retried up to 3 times, otherwise signing aborts.
func Sign(sk *PrivateKey, m, ctx []byte) ([]byte, error) {
	if profiles[sk.Profile].role != RoleSig {
		return nil, errors.New("u26: not a signing key")
	}
	if len(ctx) > 255 {
		return nil, errors.New("u26: context longer than 255 bytes")
	}
	R := tkdfs(cat(sk.Secret, rng(64)), "U26-SIG-v1 randomizer", 64)
	fpr := sk.Public.Fingerprint()
	Mp := sigMessage(sk.Profile, fpr, ctx, R, m)
	sigs := make([][]byte, len(sk.IDs))
	err := parallel(len(sk.IDs), func(i int) error {
		id := sk.IDs[i]
		c := sigComponents[id]
		in := sigInput(id, Mp)
		for attempt := 0; attempt < 4; attempt++ { // first try + up to 3 retries
			s, err := c.Sign(sk.Keys[i], in)
			if err == nil && c.Verify(sk.Public.Keys[i], in, s) {
				sigs[i] = s
				return nil
			}
		}
		return fmt.Errorf("u26: component 0x%04x (%s) failed sign-then-verify; aborting", id, c.Name())
	})
	if err != nil {
		return nil, err
	}
	out := cat(header(TypeSignature), u16(sk.Profile), fpr, R, u16(uint16(len(sk.IDs))))
	for i, id := range sk.IDs {
		out = append(out, u16(id)...)
		out = append(out, lenBytes(sigs[i])...)
	}
	return out, nil
}

// ParseSignature parses a composite signature canonically (no missing or trailing
// bytes, known profile, exact component list, exact component signature lengths).
func ParseSignature(b []byte) (*Signature, error) {
	r := newReader(b)
	if err := expectHeader(r, TypeSignature); err != nil {
		return nil, err
	}
	s := &Signature{}
	s.Profile = r.u16("profile")
	s.Fpr = r.take(THashSize, "fingerprint")
	s.R = r.take(64, "randomizer")
	if r.err != nil {
		return nil, r.err
	}
	p, err := getProfile(s.Profile)
	if err != nil {
		return nil, err
	}
	if p.role != RoleSig {
		return nil, fmt.Errorf("%w: signature profile is not a signature profile", ErrFormat)
	}
	sigs, err := readComponentList(r, p, "signature")
	if err != nil {
		return nil, err
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	for i, id := range p.ids {
		_, _, n := sigComponents[id].Sizes()
		if len(sigs[i]) != n {
			return nil, fmt.Errorf("%w: component 0x%04x signature length %d, want %d", ErrFormat, id, len(sigs[i]), n)
		}
	}
	s.IDs = p.ids
	s.Sigs = sigs
	return s, nil
}

// ErrInvalidSignature is returned by Verify for any rejected signature.
var ErrInvalidSignature = errors.New("u26: invalid signature")

// Verify checks a composite signature under the strict AND rule (§5.3).
func Verify(pk *PublicKey, m, ctx, sig []byte) error {
	if pk.role() != RoleSig {
		return errors.New("u26: not a signing public key")
	}
	if len(ctx) > 255 {
		return errors.New("u26: context longer than 255 bytes")
	}
	s, err := ParseSignature(sig)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	if s.Profile != pk.Profile || !bytes.Equal(s.Fpr, pk.Fingerprint()) {
		return fmt.Errorf("%w: signature is bound to a different key", ErrInvalidSignature)
	}
	// Component list already equals the profile's list, which equals pk's.
	Mp := sigMessage(s.Profile, s.Fpr, ctx, s.R, m)
	return parallel(len(s.IDs), func(i int) error {
		id := s.IDs[i]
		if !sigComponents[id].Verify(pk.Keys[i], sigInput(id, Mp), s.Sigs[i]) {
			return fmt.Errorf("%w: component 0x%04x (%s) rejected", ErrInvalidSignature, id, sigComponents[id].Name())
		}
		return nil
	})
}
