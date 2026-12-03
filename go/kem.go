package u26

import (
	"errors"
	"fmt"
)

// §6.2/§6.3 composite U26-KEM.

// kemCT is a parsed composite ciphertext CT = u16(n) || n × (u16(alg_id) || bytes(ct_i)).
type kemCT struct {
	profile uint16
	cts     [][]byte
	raw     []byte
}

func encodeKEMCT(ids []uint16, cts [][]byte) []byte {
	out := u16(uint16(len(ids)))
	for i, id := range ids {
		out = append(out, u16(id)...)
		out = append(out, lenBytes(cts[i])...)
	}
	return out
}

// readKEMCT reads a composite ciphertext for profile from r; only structural
// (public) errors are reported: count, ids, order and component lengths.
func readKEMCT(r *reader, profile uint16) (*kemCT, error) {
	p, err := getProfile(profile)
	if err != nil {
		return nil, err
	}
	if p.role != RoleKEM {
		return nil, fmt.Errorf("%w: not a KEM profile", ErrFormat)
	}
	start := r.off
	cts, err := readComponentList(r, p, "KEM ciphertext")
	if err != nil {
		return nil, err
	}
	for i, id := range p.ids {
		_, _, n, _ := kemComponents[id].Sizes()
		if len(cts[i]) != n {
			return nil, fmt.Errorf("%w: component 0x%04x ciphertext length %d, want %d", ErrFormat, id, len(cts[i]), n)
		}
	}
	return &kemCT{profile: profile, cts: cts, raw: r.b[start:r.off]}, nil
}

func kemCombine(profile uint16, fpr []byte, ids []uint16, cts, sss [][]byte) []byte {
	T := cat([]byte("U26-KEM-v1"), u16(profile), fpr)
	for i, id := range ids {
		T = append(T, u16(id)...)
		T = append(T, lenBytes(cts[i])...)
		T = append(T, lenBytes(sss[i])...)
	}
	return tkdfs(T, "U26-KEM-v1 combine", 64)
}

// Encapsulate runs every component KEM against pk and returns the serialized
// composite ciphertext CT and the 64-byte master secret MS (§6.2).
func Encapsulate(pk *PublicKey) (ct []byte, ms []byte, err error) {
	if pk.role() != RoleKEM {
		return nil, nil, errors.New("u26: not a KEM public key")
	}
	n := len(pk.IDs)
	cts := make([][]byte, n)
	sss := make([][]byte, n)
	err = parallel(n, func(i int) error {
		c, s, err := kemComponents[pk.IDs[i]].Encap(pk.Keys[i])
		if err != nil {
			return fmt.Errorf("component 0x%04x encap: %w", pk.IDs[i], err)
		}
		cts[i], sss[i] = c, s
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return encodeKEMCT(pk.IDs, cts), kemCombine(pk.Profile, pk.Fingerprint(), pk.IDs, cts, sss), nil
}

// decapsulate runs every component with implicit rejection (§6.3).
func decapsulate(sk *PrivateKey, ct *kemCT) []byte {
	n := len(sk.IDs)
	sss := make([][]byte, n)
	parallel(n, func(i int) error {
		id := sk.IDs[i]
		c := kemComponents[id]
		ss, err := c.Decap(sk.Keys[i], ct.cts[i])
		if err != nil {
			_, _, _, ssLen := c.Sizes()
			ss = TKDF(sk.Secret, cat([]byte("U26-KEM-v1 implicit-reject"), u16(id), ct.cts[i]), ssLen)
		}
		sss[i] = ss
		return nil
	})
	return kemCombine(sk.Profile, sk.Public.Fingerprint(), sk.IDs, ct.cts, sss)
}

// Decapsulate parses CT (explicit rejection only on structural errors) and
// returns MS. Component failures are replaced by implicit-rejection values.
func Decapsulate(sk *PrivateKey, ct []byte) ([]byte, error) {
	if profiles[sk.Profile].role != RoleKEM {
		return nil, errors.New("u26: not a KEM private key")
	}
	r := newReader(ct)
	c, err := readKEMCT(r, sk.Profile)
	if err != nil {
		return nil, err
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	return decapsulate(sk, c), nil
}
