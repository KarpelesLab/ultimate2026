package u26

import (
	"sync"
	"testing"
	"time"
)

// Shared long-lived test identities (key generation, CSIDH in particular, is slow).
type party struct {
	sig, kem, nike *PrivateKey
	bundle         *Bundle
}

var (
	fixOnce sync.Once
	fixI    *party
	fixR    *party
	fixErr  error
)

func newParty(name string) (*party, error) {
	p := &party{}
	keys := make([]*PrivateKey, 3)
	err := parallel(3, func(i int) error {
		var err error
		keys[i], err = GenerateKey([]uint16{ProfileSigMax, ProfileKEMMax, ProfileNIKEMax}[i])
		return err
	})
	if err != nil {
		return nil, err
	}
	p.sig, p.kem, p.nike = keys[0], keys[1], keys[2]
	now := uint64(time.Now().Unix())
	p.bundle, err = NewBundle(p.sig, p.kem.Public, p.nike.Public, now, now+86400, name)
	return p, err
}

func fixtures(t *testing.T) (*party, *party) {
	t.Helper()
	fixOnce.Do(func() {
		var ps [2]*party
		fixErr = parallel(2, func(i int) error {
			var err error
			ps[i], err = newParty([]string{"initiator@example", "responder@example"}[i])
			return err
		})
		fixI, fixR = ps[0], ps[1]
	})
	if fixErr != nil {
		t.Fatal(fixErr)
	}
	return fixI, fixR
}
