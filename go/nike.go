package u26

import (
	"bytes"
	"errors"
	"fmt"
)

// §7.1 U26-NIKE: static non-interactive key agreement.

// NIKE derives the 64-byte shared secret between skSelf and the (already fully
// validated, since ParsePublicKey validates) peer public key.
func NIKE(skSelf *PrivateKey, pkPeer *PublicKey) ([]byte, error) {
	if profiles[skSelf.Profile].role != RoleNIKE {
		return nil, errors.New("u26: not a NIKE private key")
	}
	if pkPeer.Profile != skSelf.Profile || len(pkPeer.IDs) != len(skSelf.IDs) {
		return nil, errors.New("u26: NIKE peer key has a different profile")
	}
	for i := range skSelf.IDs {
		if pkPeer.IDs[i] != skSelf.IDs[i] {
			return nil, errors.New("u26: NIKE peer key has a different component list")
		}
	}
	n := len(skSelf.IDs)
	Z := make([][]byte, n)
	err := parallel(n, func(i int) error {
		id := skSelf.IDs[i]
		z, err := nikeComponents[id].DH(skSelf.Keys[i], pkPeer.Keys[i])
		// No output check for CSIDH: A = 0 is a legitimate curve (§3.6). Other
		// components already return errors on identity / all-zero results.
		if err == nil && id != 0x2201 && allZero(z) {
			err = errIdentity
		}
		if err != nil {
			return fmt.Errorf("u26: NIKE component 0x%04x: %w", id, err)
		}
		Z[i] = z
		return nil
	})
	if err != nil {
		return nil, err
	}
	fLo, fHi := skSelf.Public.Fingerprint(), pkPeer.Fingerprint()
	if bytes.Compare(fLo, fHi) > 0 {
		fLo, fHi = fHi, fLo
	}
	T := cat([]byte("U26-NIKE-v1"), u16(skSelf.Profile), fLo, fHi)
	for i, id := range skSelf.IDs {
		T = append(T, u16(id)...)
		T = append(T, lenBytes(Z[i])...)
	}
	return tkdfs(T, "U26-NIKE-v1 combine", 64), nil
}
