package u26

import (
	"fmt"
	"sort"
)

// §3 Algorithm registry: component interfaces, profiles and object types.

// Object types (§4).
const (
	TypeSigPublicKey   = 0x01
	TypeSigPrivateKey  = 0x02
	TypeKEMPublicKey   = 0x03
	TypeKEMPrivateKey  = 0x04
	TypeSignature      = 0x05
	TypeEncrypted      = 0x06
	TypeBundle         = 0x07
	TypeProtected      = 0x08
	TypeNIKEPublicKey  = 0x09
	TypeNIKEPrivateKey = 0x0A
	TypeHandshake      = 0x0B
)

// Profiles (§3.1–§3.4).
const (
	ProfileSigMax  uint16 = 0x0001
	ProfileKEMMax  uint16 = 0x0002
	ProfileNIKEMax uint16 = 0x0003
	ProfileKEMEph  uint16 = 0x0004
)

// Role of a profile.
type Role int

const (
	RoleSig Role = iota + 1
	RoleKEM
	RoleNIKE
)

// SigComponent is one signature algorithm of U26-SIG (§3.1, §5.2).
type SigComponent interface {
	ID() uint16
	Name() string
	// Sizes from the §3.1 table (pk, sk, sig). A zero sig size means "variable".
	Sizes() (pk, sk, sig int)
	GenerateKey() (pk, sk []byte, err error)
	// ValidatePublic applies the §10.6 checks to a public key.
	ValidatePublic(pk []byte) error
	// ValidatePrivate checks the encoding of a private key.
	ValidatePrivate(sk []byte) error
	Sign(sk, msg []byte) ([]byte, error)
	Verify(pk, msg, sig []byte) bool
}

// KEMComponent is one KEM of U26-KEM (§3.2, §6.1).
type KEMComponent interface {
	ID() uint16
	Name() string
	// Sizes: pk, sk, ct, ss.
	Sizes() (pk, sk, ct, ss int)
	GenerateKey() (pk, sk []byte, err error)
	ValidatePublic(pk []byte) error
	ValidatePrivate(sk []byte) error
	Encap(pk []byte) (ct, ss []byte, err error)
	// Decap returns an error when the component signals one (the caller then
	// substitutes the implicit-rejection value, §6.3).
	Decap(sk, ct []byte) (ss []byte, err error)
}

// NIKEComponent is one static DH primitive of U26-NIKE (§3.3, §7.1).
type NIKEComponent interface {
	ID() uint16
	Name() string
	// Sizes: pk, sk, Z.
	Sizes() (pk, sk, z int)
	GenerateKey() (pk, sk []byte, err error)
	ValidatePublic(pk []byte) error
	ValidatePrivate(sk []byte) error
	// DH returns Z, or an error on identity / all-zero output. pk must already be validated.
	DH(sk, pk []byte) ([]byte, error)
}

type profileInfo struct {
	id     uint16
	name   string
	role   Role
	ids    []uint16
	pkType uint8
	skType uint8
}

var profiles = map[uint16]*profileInfo{}

var (
	sigComponents  = map[uint16]SigComponent{}
	kemComponents  = map[uint16]KEMComponent{}
	nikeComponents = map[uint16]NIKEComponent{}
)

func registerSig(c SigComponent)   { sigComponents[c.ID()] = c }
func registerKEM(c KEMComponent)   { kemComponents[c.ID()] = c }
func registerNIKE(c NIKEComponent) { nikeComponents[c.ID()] = c }

func init() {
	sigIDs := []uint16{0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0107, 0x0108, 0x0109,
		0x0201, 0x0202, 0x0203, 0x0204, 0x0205, 0x0206, 0x0207, 0x0208, 0x0209, 0x020A, 0x020B,
		0x020C, 0x020D, 0x020E}
	kemIDs := []uint16{0x1101, 0x1102, 0x1103, 0x1104, 0x1105, 0x1106, 0x1107, 0x1108,
		0x1201, 0x1202, 0x1203, 0x1204, 0x1205, 0x1206, 0x1207}
	var ephIDs []uint16
	for _, id := range kemIDs {
		if id != 0x1101 && id != 0x1207 {
			ephIDs = append(ephIDs, id)
		}
	}
	nikeIDs := []uint16{0x2101, 0x2102, 0x2103, 0x2104, 0x2105, 0x2106, 0x2107, 0x2201}
	profiles[ProfileSigMax] = &profileInfo{ProfileSigMax, "U26-SIG-MAX", RoleSig, sigIDs, TypeSigPublicKey, TypeSigPrivateKey}
	profiles[ProfileKEMMax] = &profileInfo{ProfileKEMMax, "U26-KEM-MAX", RoleKEM, kemIDs, TypeKEMPublicKey, TypeKEMPrivateKey}
	profiles[ProfileNIKEMax] = &profileInfo{ProfileNIKEMax, "U26-NIKE-MAX", RoleNIKE, nikeIDs, TypeNIKEPublicKey, TypeNIKEPrivateKey}
	profiles[ProfileKEMEph] = &profileInfo{ProfileKEMEph, "U26-KEM-EPH", RoleKEM, ephIDs, TypeKEMPublicKey, TypeKEMPrivateKey}
	for _, p := range profiles {
		if !sort.SliceIsSorted(p.ids, func(i, j int) bool { return p.ids[i] < p.ids[j] }) {
			panic("u26: profile component list not sorted")
		}
	}
}

func getProfile(id uint16) (*profileInfo, error) {
	p, ok := profiles[id]
	if !ok {
		return nil, fmt.Errorf("%w: unknown profile 0x%04x", ErrFormat, id)
	}
	return p, nil
}

// componentFuncs gives role-independent access to a component.
type componentFuncs struct {
	name            string
	pkSize, skSize  int
	generate        func() ([]byte, []byte, error)
	validatePublic  func([]byte) error
	validatePrivate func([]byte) error
}

func (p *profileInfo) component(id uint16) componentFuncs {
	switch p.role {
	case RoleSig:
		c := sigComponents[id]
		pk, sk, _ := c.Sizes()
		return componentFuncs{c.Name(), pk, sk, c.GenerateKey, c.ValidatePublic, c.ValidatePrivate}
	case RoleKEM:
		c := kemComponents[id]
		pk, sk, _, _ := c.Sizes()
		return componentFuncs{c.Name(), pk, sk, c.GenerateKey, c.ValidatePublic, c.ValidatePrivate}
	default:
		c := nikeComponents[id]
		pk, sk, _ := c.Sizes()
		return componentFuncs{c.Name(), pk, sk, c.GenerateKey, c.ValidatePublic, c.ValidatePrivate}
	}
}

// checkLen is a helper for exact-length checks.
func checkLen(name, what string, b []byte, n int) error {
	if len(b) != n {
		return fmt.Errorf("%w: %s %s length %d, want %d", ErrFormat, name, what, len(b), n)
	}
	return nil
}
