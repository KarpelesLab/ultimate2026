package u26

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/scrypt"
)

// §8.2 Protected (passphrase-encrypted) private key, type 0x08.

// ProtectParams are the Argon2id and scrypt cost parameters.
type ProtectParams struct {
	ArgonMemKiB  uint32
	ArgonTime    uint32
	ArgonThreads uint32
	ScryptLogN   uint8
	ScryptR      uint32
	ScryptP      uint32
}

// MinProtectParams are the §8.2 minimum (and default) parameters.
var MinProtectParams = ProtectParams{1048576, 4, 4, 20, 8, 1}

// MaxProtectParams are the §8.2 maximum parameters; anything above is always refused.
var MaxProtectParams = ProtectParams{4194304, 64, 255, 24, 32, 16}

func (p ProtectParams) aboveMaximum() bool {
	m := MaxProtectParams
	return p.ArgonMemKiB > m.ArgonMemKiB || p.ArgonTime > m.ArgonTime || p.ArgonThreads > m.ArgonThreads ||
		p.ScryptLogN > m.ScryptLogN || p.ScryptR > m.ScryptR || p.ScryptP > m.ScryptP
}

func (p ProtectParams) encode() []byte {
	return cat(u32(p.ArgonMemKiB), u32(p.ArgonTime), u32(p.ArgonThreads), u8(p.ScryptLogN), u32(p.ScryptR), u32(p.ScryptP))
}

func (p ProtectParams) belowMinimum() bool {
	m := MinProtectParams
	return p.ArgonMemKiB < m.ArgonMemKiB || p.ArgonTime < m.ArgonTime || p.ArgonThreads < m.ArgonThreads ||
		p.ScryptLogN < m.ScryptLogN || p.ScryptR < m.ScryptR || p.ScryptP < m.ScryptP
}

func protectKeys(passphrase, salt []byte, p ProtectParams) (demKeys, []byte, error) {
	if p.ArgonThreads == 0 || p.ArgonThreads > 255 || p.ArgonTime == 0 || p.ArgonMemKiB < 8*p.ArgonThreads {
		return demKeys{}, nil, errors.New("u26: unsupported Argon2id parameters")
	}
	if p.ScryptLogN == 0 || p.ScryptLogN > 62 || p.ScryptR == 0 || p.ScryptP == 0 {
		return demKeys{}, nil, errors.New("u26: unsupported scrypt parameters")
	}
	P1 := argon2.IDKey(passphrase, salt, p.ArgonTime, p.ArgonMemKiB, uint8(p.ArgonThreads), 64)
	P2, err := scrypt.Key(passphrase, salt, 1<<p.ScryptLogN, int(p.ScryptR), int(p.ScryptP), 64)
	if err != nil {
		return demKeys{}, nil, err
	}
	PW := tkdfs(cat(P1, P2), "U26-protect-v1", 64)
	binding := THash(cat(salt, p.encode()))
	return deriveDEMKeys(PW, []byte("U26-protect-v1 dem"), binding), binding, nil
}

// Protect encrypts a serialized private key under passphrase. Parameters below
// MinProtectParams are refused unless testMode is set.
func Protect(privateKey, passphrase []byte, p ProtectParams, testMode bool) ([]byte, error) {
	if p.aboveMaximum() {
		return nil, errors.New("u26: protection parameters above the §8.2 maximum")
	}
	if p.belowMinimum() && !testMode {
		return nil, errors.New("u26: protection parameters below the §8.2 minimum")
	}
	salt := rng(32)
	k, binding, err := protectKeys(passphrase, salt, p)
	if err != nil {
		return nil, err
	}
	return cat(header(TypeProtected), salt, p.encode(), demSeal(k, binding, THash(nil), 0, true, privateKey)), nil
}

// Unprotect decrypts a protected private key and returns the serialized
// PrivateKey bytes. Parameters below the minimum are refused unless testMode is set.
func Unprotect(blob, passphrase []byte, testMode bool) ([]byte, ProtectParams, error) {
	r := newReader(blob)
	var p ProtectParams
	if err := expectHeader(r, TypeProtected); err != nil {
		return nil, p, err
	}
	salt := r.take(32, "salt")
	p.ArgonMemKiB = r.u32("argon2_m_kib")
	p.ArgonTime = r.u32("argon2_t")
	p.ArgonThreads = r.u32("argon2_p")
	p.ScryptLogN = r.u8("scrypt_log2_N")
	p.ScryptR = r.u32("scrypt_r")
	p.ScryptP = r.u32("scrypt_p")
	if r.err != nil {
		return nil, p, r.err
	}
	rec, err := readDEMRecord(r, maxChunkBytes)
	if err != nil {
		return nil, p, err
	}
	if err := r.finish(); err != nil {
		return nil, p, err
	}
	if rec.final != 1 {
		return nil, p, fmt.Errorf("%w: protected key record is not final", ErrFormat)
	}
	if p.aboveMaximum() {
		return nil, p, errors.New("u26: protection parameters above the §8.2 maximum")
	}
	if p.belowMinimum() && !testMode {
		return nil, p, errors.New("u26: protection parameters below the §8.2 minimum")
	}
	k, binding, err := protectKeys(passphrase, salt, p)
	if err != nil {
		return nil, p, err
	}
	pt, err := demOpenRecord(k, binding, THash(nil), 0, rec)
	if err != nil {
		return nil, p, err
	}
	return pt, p, nil
}
