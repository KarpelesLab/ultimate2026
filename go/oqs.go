package u26

/*
#cgo CFLAGS: -I${SRCDIR}/../third_party/prefix/include
#cgo LDFLAGS: -L${SRCDIR}/../third_party/prefix/lib -Wl,-rpath,${SRCDIR}/../third_party/prefix/lib -loqs -lntruprime -lrandombytes -lcpucycles
#include <stdlib.h>
#include <oqs/oqs.h>
#include <ntruprime.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"
)

// §3.5 pinned implementations: liboqs 0.17.0-rc1 (components 0x0202–0x020E,
// 0x1202, 0x1203, 0x1205–0x1207) and libntruprime (0x1204), reached through cgo.

var oqsInitOnce sync.Once

func oqsInit() { oqsInitOnce.Do(func() { C.OQS_init() }) }

func cbytes(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// ---- signatures ----

type oqsSig struct {
	id      uint16
	name    string // liboqs algorithm name (§3.1 code font)
	pk, sk  int    // sizes from the spec table
	sig     int
	once    sync.Once
	ptr     *C.OQS_SIG
	initErr error
}

func (s *oqsSig) get() (*C.OQS_SIG, error) {
	s.once.Do(func() {
		oqsInit()
		cn := C.CString(s.name)
		defer C.free(unsafe.Pointer(cn))
		s.ptr = C.OQS_SIG_new(cn)
		if s.ptr == nil {
			s.initErr = fmt.Errorf("u26: liboqs does not provide %q", s.name)
			return
		}
		if int(s.ptr.length_public_key) != s.pk || int(s.ptr.length_secret_key) != s.sk ||
			int(s.ptr.length_signature) != s.sig {
			s.initErr = fmt.Errorf("u26: liboqs %s sizes pk=%d sk=%d sig=%d differ from spec %d/%d/%d",
				s.name, s.ptr.length_public_key, s.ptr.length_secret_key, s.ptr.length_signature, s.pk, s.sk, s.sig)
		}
	})
	return s.ptr, s.initErr
}

func (s *oqsSig) ID() uint16             { return s.id }
func (s *oqsSig) Name() string           { return s.name }
func (s *oqsSig) Sizes() (int, int, int) { return s.pk, s.sk, s.sig }

func (s *oqsSig) GenerateKey() ([]byte, []byte, error) {
	p, err := s.get()
	if err != nil {
		return nil, nil, err
	}
	pk := make([]byte, s.pk)
	sk := make([]byte, s.sk)
	if C.OQS_SIG_keypair(p, cbytes(pk), cbytes(sk)) != C.OQS_SUCCESS {
		return nil, nil, fmt.Errorf("u26: %s keypair failed", s.name)
	}
	return pk, sk, nil
}

func (s *oqsSig) ValidatePublic(pk []byte) error  { return checkLen(s.name, "public key", pk, s.pk) }
func (s *oqsSig) ValidatePrivate(sk []byte) error { return checkLen(s.name, "private key", sk, s.sk) }

func (s *oqsSig) Sign(sk, msg []byte) ([]byte, error) {
	p, err := s.get()
	if err != nil {
		return nil, err
	}
	if len(sk) != s.sk {
		return nil, errors.New("u26: bad private key length")
	}
	sig := make([]byte, s.sig)
	var n C.size_t
	if C.OQS_SIG_sign(p, cbytes(sig), &n, cbytes(msg), C.size_t(len(msg)), cbytes(sk)) != C.OQS_SUCCESS {
		return nil, fmt.Errorf("u26: %s sign failed", s.name)
	}
	return sig[:int(n)], nil
}

func (s *oqsSig) Verify(pk, msg, sig []byte) bool {
	p, err := s.get()
	if err != nil || len(pk) != s.pk || len(sig) == 0 || len(sig) > s.sig {
		return false
	}
	return C.OQS_SIG_verify(p, cbytes(msg), C.size_t(len(msg)), cbytes(sig), C.size_t(len(sig)), cbytes(pk)) == C.OQS_SUCCESS
}

// ---- KEMs ----

type oqsKEM struct {
	id             uint16
	name           string
	pk, sk, ct, ss int
	once           sync.Once
	ptr            *C.OQS_KEM
	initErr        error
}

func (k *oqsKEM) get() (*C.OQS_KEM, error) {
	k.once.Do(func() {
		oqsInit()
		cn := C.CString(k.name)
		defer C.free(unsafe.Pointer(cn))
		k.ptr = C.OQS_KEM_new(cn)
		if k.ptr == nil {
			k.initErr = fmt.Errorf("u26: liboqs does not provide %q", k.name)
			return
		}
		if int(k.ptr.length_public_key) != k.pk || int(k.ptr.length_secret_key) != k.sk ||
			int(k.ptr.length_ciphertext) != k.ct || int(k.ptr.length_shared_secret) != k.ss {
			k.initErr = fmt.Errorf("u26: liboqs %s sizes pk=%d sk=%d ct=%d ss=%d differ from spec", k.name, k.ptr.length_public_key, k.ptr.length_secret_key, k.ptr.length_ciphertext, k.ptr.length_shared_secret)
		}
	})
	return k.ptr, k.initErr
}

func (k *oqsKEM) ID() uint16                  { return k.id }
func (k *oqsKEM) Name() string                { return k.name }
func (k *oqsKEM) Sizes() (int, int, int, int) { return k.pk, k.sk, k.ct, k.ss }

func (k *oqsKEM) GenerateKey() ([]byte, []byte, error) {
	p, err := k.get()
	if err != nil {
		return nil, nil, err
	}
	pk := make([]byte, k.pk)
	sk := make([]byte, k.sk)
	if C.OQS_KEM_keypair(p, cbytes(pk), cbytes(sk)) != C.OQS_SUCCESS {
		return nil, nil, fmt.Errorf("u26: %s keypair failed", k.name)
	}
	return pk, sk, nil
}

func (k *oqsKEM) ValidatePublic(pk []byte) error  { return checkLen(k.name, "public key", pk, k.pk) }
func (k *oqsKEM) ValidatePrivate(sk []byte) error { return checkLen(k.name, "private key", sk, k.sk) }

func (k *oqsKEM) Encap(pk []byte) ([]byte, []byte, error) {
	p, err := k.get()
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != k.pk {
		return nil, nil, errors.New("u26: bad public key length")
	}
	ct := make([]byte, k.ct)
	ss := make([]byte, k.ss)
	if C.OQS_KEM_encaps(p, cbytes(ct), cbytes(ss), cbytes(pk)) != C.OQS_SUCCESS {
		return nil, nil, fmt.Errorf("u26: %s encaps failed", k.name)
	}
	return ct, ss, nil
}

func (k *oqsKEM) Decap(sk, ct []byte) ([]byte, error) {
	p, err := k.get()
	if err != nil {
		return nil, err
	}
	if len(sk) != k.sk || len(ct) != k.ct {
		return nil, errors.New("u26: bad length")
	}
	ss := make([]byte, k.ss)
	if C.OQS_KEM_decaps(p, cbytes(ss), cbytes(ct), cbytes(sk)) != C.OQS_SUCCESS {
		return nil, fmt.Errorf("u26: %s decaps failed", k.name)
	}
	return ss, nil
}

// ---- sntrup1277 (libntruprime) ----

type sntrupKEM struct{}

const (
	sntrupPK = 2067
	sntrupSK = 3059
	sntrupCT = 1847
	sntrupSS = 32
)

func (sntrupKEM) ID() uint16                  { return 0x1204 }
func (sntrupKEM) Name() string                { return "sntrup1277" }
func (sntrupKEM) Sizes() (int, int, int, int) { return sntrupPK, sntrupSK, sntrupCT, sntrupSS }

func (sntrupKEM) GenerateKey() ([]byte, []byte, error) {
	pk := make([]byte, sntrupPK)
	sk := make([]byte, sntrupSK)
	C.ntruprime_kem_sntrup1277_keypair((*C.uchar)(unsafe.Pointer(&pk[0])), (*C.uchar)(unsafe.Pointer(&sk[0])))
	return pk, sk, nil
}

func (s sntrupKEM) ValidatePublic(pk []byte) error {
	return checkLen(s.Name(), "public key", pk, sntrupPK)
}
func (s sntrupKEM) ValidatePrivate(sk []byte) error {
	return checkLen(s.Name(), "private key", sk, sntrupSK)
}

func (sntrupKEM) Encap(pk []byte) ([]byte, []byte, error) {
	if len(pk) != sntrupPK {
		return nil, nil, errors.New("u26: bad public key length")
	}
	ct := make([]byte, sntrupCT)
	ss := make([]byte, sntrupSS)
	C.ntruprime_kem_sntrup1277_enc((*C.uchar)(unsafe.Pointer(&ct[0])), (*C.uchar)(unsafe.Pointer(&ss[0])), (*C.uchar)(unsafe.Pointer(&pk[0])))
	return ct, ss, nil
}

func (sntrupKEM) Decap(sk, ct []byte) ([]byte, error) {
	if len(sk) != sntrupSK || len(ct) != sntrupCT {
		return nil, errors.New("u26: bad length")
	}
	ss := make([]byte, sntrupSS)
	// libntruprime's dec returns void and applies implicit rejection.
	C.ntruprime_kem_sntrup1277_dec((*C.uchar)(unsafe.Pointer(&ss[0])), (*C.uchar)(unsafe.Pointer(&ct[0])), (*C.uchar)(unsafe.Pointer(&sk[0])))
	return ss, nil
}

func init() {
	for _, s := range []*oqsSig{
		{id: 0x0202, name: "Falcon-padded-1024", pk: 1793, sk: 2305, sig: 1280},
		{id: 0x0203, name: "SLH_DSA_PURE_SHAKE_256S", pk: 64, sk: 128, sig: 29792},
		{id: 0x0204, name: "SLH_DSA_PURE_SHA2_256S", pk: 64, sk: 128, sig: 29792},
		{id: 0x0205, name: "FAEST-256S", pk: 48, sk: 48, sig: 16626},
		{id: 0x0206, name: "FAEST-EM-256S", pk: 64, sk: 64, sig: 14554},
		{id: 0x0207, name: "MAYO-5", pk: 5554, sk: 40, sig: 964},
		{id: 0x0208, name: "OV-V-pkc-skc", pk: 446992, sk: 32, sig: 275},
		{id: 0x0209, name: "SNOVA_V_K", pk: 1216, sk: 96, sig: 896},
		{id: 0x020A, name: "QRUOV-5q31L10-shake", pk: 58516, sk: 32, sig: 807},
		{id: 0x020B, name: "mqom3_cat5_gf2_shorter_ct", pk: 104, sk: 144, sig: 10836},
		{id: 0x020C, name: "SDitH3-L5-gf2-short", pk: 132, sk: 275, sig: 15147},
		{id: 0x020D, name: "cross-rsdpg-256-small", pk: 106, sk: 64, sig: 36454},
		{id: 0x020E, name: "SQIsign-p664-17", pk: 169, sk: 549, sig: 406},
	} {
		registerSig(s)
	}
	for _, k := range []*oqsKEM{
		{id: 0x1202, name: "FrodoKEM-1344-SHAKE", pk: 21520, sk: 43088, ct: 21696, ss: 32},
		{id: 0x1203, name: "NTRU-HPS-4096-821", pk: 1230, sk: 1590, ct: 1230, ss: 32},
		{id: 0x1205, name: "HQC-5", pk: 7237, sk: 32, ct: 14421, ss: 32},
		{id: 0x1206, name: "BIKE-L5", pk: 5122, sk: 16494, ct: 5154, ss: 32},
		{id: 0x1207, name: "Classic-McEliece-8192128", pk: 1357824, sk: 14120, ct: 208, ss: 32},
	} {
		registerKEM(k)
	}
	registerKEM(sntrupKEM{})
}
