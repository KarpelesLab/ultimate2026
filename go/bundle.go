package u26

import (
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
)

// §8.1 Key bundle (type 0x07).

// ClockSkew is the allowance for created_unix lying in the future.
var ClockSkew = 5 * time.Minute

// Bundle is a parsed and validated key bundle.
type Bundle struct {
	SigPK, KemPK, NikePK *PublicKey
	Created, Expires     uint64
	UserID               string
	raw                  []byte
	fpr                  []byte
}

// Bytes returns the serialized bundle.
func (b *Bundle) Bytes() []byte { return b.raw }

// Fingerprint returns fpr(Bundle).
func (b *Bundle) Fingerprint() []byte {
	if b.fpr == nil {
		b.fpr = Fingerprint(b.raw)
	}
	return b.fpr
}

func bundleBody(sigPK, kemPK, nikePK *PublicKey, created, expires uint64, userID string) []byte {
	return cat(header(TypeBundle), lenBytes(sigPK.Bytes()), lenBytes(kemPK.Bytes()), lenBytes(nikePK.Bytes()),
		u64(created), u64(expires), lenBytes([]byte(userID)))
}

func checkBundleKeys(sigPK, kemPK, nikePK *PublicKey) error {
	if sigPK.Profile != ProfileSigMax || kemPK.Profile != ProfileKEMMax || nikePK.Profile != ProfileNIKEMax {
		return fmt.Errorf("%w: bundle keys must be U26-SIG-MAX, U26-KEM-MAX and U26-NIKE-MAX", ErrFormat)
	}
	// "All component keys in the bundle MUST be distinct key material."
	seen := map[string]bool{}
	for _, pk := range []*PublicKey{sigPK, kemPK, nikePK} {
		for _, k := range pk.Keys {
			if seen[string(k)] {
				return fmt.Errorf("%w: bundle reuses component key material", ErrFormat)
			}
			seen[string(k)] = true
		}
	}
	return nil
}

// NewBundle creates and signs a key bundle. expires = 0 means no expiry.
func NewBundle(sigSK *PrivateKey, kemPK, nikePK *PublicKey, created, expires uint64, userID string) (*Bundle, error) {
	if !utf8.ValidString(userID) {
		return nil, errors.New("u26: user id is not valid UTF-8")
	}
	if err := checkBundleKeys(sigSK.Public, kemPK, nikePK); err != nil {
		return nil, err
	}
	body := bundleBody(sigSK.Public, kemPK, nikePK, created, expires, userID)
	sig, err := Sign(sigSK, body, []byte("U26-bundle-v1"))
	if err != nil {
		return nil, err
	}
	return &Bundle{SigPK: sigSK.Public, KemPK: kemPK, NikePK: nikePK, Created: created, Expires: expires,
		UserID: userID, raw: cat(body, lenBytes(sig))}, nil
}

// ParseBundle parses and validates a bundle at time now (§8.1): signature, creation
// time (with ClockSkew), expiry and every component key.
func ParseBundle(b []byte, now time.Time) (*Bundle, error) {
	r := newReader(b)
	if err := expectHeader(r, TypeBundle); err != nil {
		return nil, err
	}
	sigRaw := r.bytes("signing key")
	kemRaw := r.bytes("KEM key")
	nikeRaw := r.bytes("NIKE key")
	created := r.u64("created")
	expires := r.u64("expires")
	uid := r.bytes("user id")
	bodyLen := r.off
	sig := r.bytes("bundle signature")
	if err := r.finish(); err != nil {
		return nil, err
	}
	if !utf8.Valid(uid) {
		return nil, fmt.Errorf("%w: user id is not valid UTF-8", ErrFormat)
	}
	keys := make([]*PublicKey, 3)
	err := parallel(3, func(i int) error {
		var err error
		keys[i], err = ParsePublicKey([][]byte{sigRaw, kemRaw, nikeRaw}[i])
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("bundle key: %w", err)
	}
	if keys[0].role() != RoleSig || keys[1].role() != RoleKEM || keys[2].role() != RoleNIKE {
		return nil, fmt.Errorf("%w: bundle key roles", ErrFormat)
	}
	if err := checkBundleKeys(keys[0], keys[1], keys[2]); err != nil {
		return nil, err
	}
	if err := Verify(keys[0], b[:bodyLen], []byte("U26-bundle-v1"), sig); err != nil {
		return nil, fmt.Errorf("bundle signature: %w", err)
	}
	nowU := uint64(now.Unix())
	if created > nowU+uint64(ClockSkew/time.Second) {
		return nil, errors.New("u26: bundle created in the future")
	}
	if expires != 0 && expires < nowU {
		return nil, errors.New("u26: bundle has expired")
	}
	return &Bundle{SigPK: keys[0], KemPK: keys[1], NikePK: keys[2], Created: created, Expires: expires,
		UserID: string(uid), raw: append([]byte{}, b...)}, nil
}
