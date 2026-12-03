package u26

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"sync"
)

// §4 Common object format, composite public/private keys and fingerprints.

var magic = []byte("U26!")

const formatVersion = 0x01

// header returns "U26!" || u8(0x01) || u8(type).
func header(typ uint8) []byte { return cat(magic, []byte{formatVersion, typ}) }

// readHeader checks the 6-byte header and returns the object type.
func readHeader(r *reader) (uint8, error) {
	m := r.take(4, "magic")
	v := r.u8("version")
	t := r.u8("type")
	if r.err != nil {
		return 0, r.err
	}
	if !bytes.Equal(m, magic) {
		return 0, fmt.Errorf("%w: bad magic", ErrFormat)
	}
	if v != formatVersion {
		return 0, fmt.Errorf("%w: unsupported version %d", ErrFormat, v)
	}
	return t, nil
}

func expectHeader(r *reader, typ uint8) error {
	t, err := readHeader(r)
	if err != nil {
		return err
	}
	if t != typ {
		return fmt.Errorf("%w: object type 0x%02x, want 0x%02x", ErrFormat, t, typ)
	}
	return nil
}

// Fingerprint computes fpr(X) = THash("U26-fpr-v1" || X) for any serialized object (§4.1).
func Fingerprint(obj []byte) []byte { return THash(cat([]byte("U26-fpr-v1"), obj)) }

// DisplayKeyID returns hex(SHA3-256(fpr)[0:16]); for humans only (§4.1).
func DisplayKeyID(fpr []byte) string {
	h := sha3.Sum256(fpr)
	return hex.EncodeToString(h[:16])
}

// parallel runs f(0) … f(n−1) concurrently and returns the first error by index.
func parallel(n int, f func(i int) error) error {
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = f(i)
		}(i)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// §4.1 Composite public key

// PublicKey is a composite public key (types 0x01, 0x03, 0x09). Every component
// has passed its §10.6 validation.
type PublicKey struct {
	Profile uint16
	IDs     []uint16
	Keys    [][]byte
	raw     []byte
	fpr     []byte
}

// Bytes returns the canonical serialization.
func (pk *PublicKey) Bytes() []byte { return pk.raw }

// Fingerprint returns fpr(PublicKey).
func (pk *PublicKey) Fingerprint() []byte {
	if pk.fpr == nil {
		pk.fpr = Fingerprint(pk.raw)
	}
	return pk.fpr
}

func (pk *PublicKey) role() Role { return profiles[pk.Profile].role }

func encodePublicKey(profile uint16, ids []uint16, keys [][]byte) []byte {
	p := profiles[profile]
	out := cat(header(p.pkType), u16(profile), u16(uint16(len(ids))))
	for i, id := range ids {
		out = append(out, u16(id)...)
		out = append(out, lenBytes(keys[i])...)
	}
	return out
}

// readComponentList reads u16(n) || n × (u16(alg_id) || bytes(x_i)) and checks the
// ids are exactly the profile's set in ascending order.
func readComponentList(r *reader, p *profileInfo, what string) ([][]byte, error) {
	n := r.u16(what + " count")
	if r.err != nil {
		return nil, r.err
	}
	if int(n) != len(p.ids) {
		return nil, fmt.Errorf("%w: %s has %d components, profile %s needs %d", ErrFormat, what, n, p.name, len(p.ids))
	}
	out := make([][]byte, n)
	for i := 0; i < int(n); i++ {
		id := r.u16(what + " alg_id")
		v := r.bytes(what + " component")
		if r.err != nil {
			return nil, r.err
		}
		if id != p.ids[i] {
			return nil, fmt.Errorf("%w: %s component %d is 0x%04x, want 0x%04x", ErrFormat, what, i, id, p.ids[i])
		}
		out[i] = v
	}
	return out, nil
}

// ParsePublicKey parses and fully validates a composite public key.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	r := newReader(b)
	t, err := readHeader(r)
	if err != nil {
		return nil, err
	}
	prof := r.u16("profile")
	if r.err != nil {
		return nil, r.err
	}
	p, err := getProfile(prof)
	if err != nil {
		return nil, err
	}
	if t != p.pkType {
		return nil, fmt.Errorf("%w: object type 0x%02x does not match profile %s", ErrFormat, t, p.name)
	}
	keys, err := readComponentList(r, p, "public key")
	if err != nil {
		return nil, err
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	err = parallel(len(keys), func(i int) error {
		c := p.component(p.ids[i])
		if err := c.validatePublic(keys[i]); err != nil {
			return fmt.Errorf("component 0x%04x (%s): %w", p.ids[i], c.name, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	pk := &PublicKey{Profile: prof, IDs: p.ids, raw: append([]byte{}, b...)}
	for _, k := range keys {
		pk.Keys = append(pk.Keys, append([]byte{}, k...))
	}
	return pk, nil
}

// ---------------------------------------------------------------------------
// §4.2 Composite private key

// PrivateKey is a composite private key (types 0x02, 0x04, 0x0A).
type PrivateKey struct {
	Profile uint16
	Public  *PublicKey
	Secret  []byte // 64 bytes
	IDs     []uint16
	Keys    [][]byte
	raw     []byte
}

// Bytes returns the canonical serialization.
func (sk *PrivateKey) Bytes() []byte { return sk.raw }

func encodePrivateKey(profile uint16, pub []byte, secret []byte, ids []uint16, keys [][]byte) []byte {
	p := profiles[profile]
	out := cat(header(p.skType), u16(profile), lenBytes(pub), secret, u16(uint16(len(ids))))
	for i, id := range ids {
		out = append(out, u16(id)...)
		out = append(out, lenBytes(keys[i])...)
	}
	return out
}

// GenerateKey creates a fresh composite key pair for profile (components are
// generated concurrently).
func GenerateKey(profile uint16) (*PrivateKey, error) {
	p, err := getProfile(profile)
	if err != nil {
		return nil, err
	}
	n := len(p.ids)
	pks := make([][]byte, n)
	sks := make([][]byte, n)
	err = parallel(n, func(i int) error {
		c := p.component(p.ids[i])
		pk, sk, err := c.generate()
		if err != nil {
			return fmt.Errorf("component 0x%04x (%s) keygen: %w", p.ids[i], c.name, err)
		}
		pks[i], sks[i] = pk, sk
		return nil
	})
	if err != nil {
		return nil, err
	}
	pubRaw := encodePublicKey(profile, p.ids, pks)
	pub := &PublicKey{Profile: profile, IDs: p.ids, Keys: pks, raw: pubRaw}
	secret := rng(64)
	return &PrivateKey{
		Profile: profile, Public: pub, Secret: secret, IDs: p.ids, Keys: sks,
		raw: encodePrivateKey(profile, pubRaw, secret, p.ids, sks),
	}, nil
}

// ParsePrivateKey parses a composite private key, validating the embedded public
// key and the encoding of every component private key (§4.2). The optional
// sk_i/pk_i consistency round trip is available as CheckConsistency.
func ParsePrivateKey(b []byte) (*PrivateKey, error) {
	r := newReader(b)
	t, err := readHeader(r)
	if err != nil {
		return nil, err
	}
	prof := r.u16("profile")
	pubRaw := r.bytes("public key")
	secret := r.take(64, "secret")
	if r.err != nil {
		return nil, r.err
	}
	p, err := getProfile(prof)
	if err != nil {
		return nil, err
	}
	if t != p.skType {
		return nil, fmt.Errorf("%w: object type 0x%02x does not match profile %s", ErrFormat, t, p.name)
	}
	keys, err := readComponentList(r, p, "private key")
	if err != nil {
		return nil, err
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	pub, err := ParsePublicKey(pubRaw)
	if err != nil {
		return nil, fmt.Errorf("embedded public key: %w", err)
	}
	if pub.Profile != prof {
		return nil, fmt.Errorf("%w: embedded public key profile mismatch", ErrFormat)
	}
	for i, k := range keys {
		c := p.component(p.ids[i])
		if err := c.validatePrivate(k); err != nil {
			return nil, fmt.Errorf("component 0x%04x (%s): %w", p.ids[i], c.name, err)
		}
	}
	sk := &PrivateKey{Profile: prof, Public: pub, Secret: append([]byte{}, secret...), IDs: p.ids, raw: append([]byte{}, b...)}
	for _, k := range keys {
		sk.Keys = append(sk.Keys, append([]byte{}, k...))
	}
	return sk, nil
}

// CheckConsistency performs the §4.2 SHOULD check that every sk_i matches pk_i,
// with a sign-and-verify, encapsulate-and-decapsulate or DH round trip.
func (sk *PrivateKey) CheckConsistency() error {
	p := profiles[sk.Profile]
	return parallel(len(sk.IDs), func(i int) error {
		id := sk.IDs[i]
		pk := sk.Public.Keys[i]
		switch p.role {
		case RoleSig:
			c := sigComponents[id]
			msg := []byte("U26 consistency check")
			sig, err := c.Sign(sk.Keys[i], msg)
			if err != nil || !c.Verify(pk, msg, sig) {
				return fmt.Errorf("u26: component 0x%04x private key does not match public key", id)
			}
		case RoleKEM:
			c := kemComponents[id]
			ct, ss, err := c.Encap(pk)
			if err != nil {
				return err
			}
			ss2, err := c.Decap(sk.Keys[i], ct)
			if err != nil || !bytes.Equal(ss, ss2) {
				return fmt.Errorf("u26: component 0x%04x private key does not match public key", id)
			}
		case RoleNIKE:
			c := nikeComponents[id]
			epk, esk, err := c.GenerateKey()
			if err != nil {
				return err
			}
			z1, err1 := c.DH(sk.Keys[i], epk)
			z2, err2 := c.DH(esk, pk)
			if err1 != nil || err2 != nil || !bytes.Equal(z1, z2) {
				return fmt.Errorf("u26: component 0x%04x private key does not match public key", id)
			}
		}
		return nil
	})
}
