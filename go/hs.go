package u26

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"
)

// §7.2–§7.3 U26-HS: mutually authenticated three-message handshake.

// hsState holds the chaining key ck (64 bytes) and transcript hash h (192 bytes).
type hsState struct {
	ck []byte
	h  []byte
	// trace, if set, observes (ck, h) after every MixKey (used by the vector checker).
	trace func(after string, ck, h []byte)
}

func newHSState(prologue []byte, bundleR *Bundle) hsState {
	return hsState{
		ck: tkdfs([]byte("U26-HS-v1"), "U26-HS-v1 init", 64),
		h:  THash(cat([]byte("U26-HS-v1"), lenBytes(prologue), bundleR.Fingerprint())),
	}
}

func (s *hsState) mixHash(x []byte) { s.h = THash(cat(s.h, lenBytes(x))) }
func (s *hsState) mixKey(after string, v []byte) {
	s.ck = tkdfs(cat(s.ck, v), "U26-HS-v1 mix", 64)
	if s.trace != nil {
		s.trace(after, s.ck, s.h)
	}
}

func (s *hsState) sealKeys(label string) demKeys {
	return deriveDEMKeys(s.ck, []byte("U26-HS-v1 "+label), s.h)
}

func (s *hsState) seal(x []byte, label string) []byte {
	return demSeal(s.sealKeys(label), s.h, THash(nil), 0, true, x)
}

func (s *hsState) open(rec []byte, label string) ([]byte, error) {
	p, final, err := demOpen(s.sealKeys(label), s.h, THash(nil), 0, rec)
	if err != nil {
		return nil, err
	}
	if !final {
		return nil, fmt.Errorf("%w: handshake record is not final", ErrFormat)
	}
	return p, nil
}

func (s *hsState) confirm(label string) []byte {
	return TMAC(tkdfs(s.ck, "U26-HS-v1 confirm "+label, 128), s.h)
}

// splitAuth parses bytes(Signature) || Confirm(96).
func splitAuth(p []byte) (sig, conf []byte, err error) {
	r := newReader(p)
	sig = r.bytes("handshake signature")
	conf = r.take(TMACTagSize, "key confirmation")
	if err := r.finish(); err != nil {
		return nil, nil, err
	}
	return sig, conf, nil
}

func hsMessage(n uint8, fields ...[]byte) []byte {
	out := cat(header(TypeHandshake), u8(n))
	for _, f := range fields {
		out = append(out, lenBytes(f)...)
	}
	return out
}

// parseHSMessage checks the header and message number and returns the fields.
func parseHSMessage(msg []byte, n uint8, nfields int) ([][]byte, error) {
	r := newReader(msg)
	if err := expectHeader(r, TypeHandshake); err != nil {
		return nil, err
	}
	if got := r.u8("message number"); r.err == nil && got != n {
		return nil, fmt.Errorf("%w: handshake message %d, want %d", ErrFormat, got, n)
	}
	var out [][]byte
	for i := 0; i < nfields; i++ {
		out = append(out, r.bytes("handshake field"))
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseRoleKey(b []byte, profile uint16) (*PublicKey, error) {
	pk, err := ParsePublicKey(b)
	if err != nil {
		return nil, err
	}
	if pk.Profile != profile {
		return nil, fmt.Errorf("%w: handshake key has profile 0x%04x, want 0x%04x", ErrFormat, pk.Profile, profile)
	}
	return pk, nil
}

var errHSState = errors.New("u26: handshake step called out of order")

func samePublic(sk *PrivateKey, pk *PublicKey) bool {
	return bytes.Equal(sk.Public.Bytes(), pk.Bytes())
}

// ---------------------------------------------------------------------------
// Initiator

// InitiatorConfig holds I's static keys, its bundle and R's bundle.
type InitiatorConfig struct {
	SigSK, NikeSK *PrivateKey
	Bundle        *Bundle // Bundle_I
	PeerBundle    *Bundle // Bundle_R, known in advance
	Prologue      []byte
	// SendBundleFingerprint sends u8(1) || fpr(Bundle_I) instead of the full bundle.
	SendBundleFingerprint bool
}

// Initiator runs the I side of U26-HS.
type Initiator struct {
	cfg  InitiatorConfig
	st   hsState
	eI   *PrivateKey
	ekI  *PrivateKey
	eRpk *PublicKey
	step int
}

// NewInitiator checks the configuration and initializes the handshake state.
func NewInitiator(cfg InitiatorConfig) (*Initiator, error) {
	if !samePublic(cfg.SigSK, cfg.Bundle.SigPK) || !samePublic(cfg.NikeSK, cfg.Bundle.NikePK) {
		return nil, errors.New("u26: initiator keys do not match its bundle")
	}
	return &Initiator{cfg: cfg, st: newHSState(cfg.Prologue, cfg.PeerBundle)}, nil
}

// WriteMessage1 produces message 1.
func (in *Initiator) WriteMessage1() ([]byte, error) {
	if in.step != 0 {
		return nil, errHSState
	}
	in.step = -1
	R := in.cfg.PeerBundle
	var err error
	if err = parallel(2, func(i int) error {
		var e error
		if i == 0 {
			in.eI, e = GenerateKey(ProfileNIKEMax)
		} else {
			in.ekI, e = GenerateKey(ProfileKEMEph)
		}
		return e
	}); err != nil {
		return nil, err
	}
	cts, mss, err := Encapsulate(R.KemPK)
	if err != nil {
		return nil, err
	}
	in.st.mixHash(in.eI.Public.Bytes())
	in.st.mixHash(in.ekI.Public.Bytes())
	in.st.mixHash(cts)
	es, err := NIKE(in.eI, R.NikePK)
	if err != nil {
		return nil, err
	}
	in.st.mixKey("es", es)
	in.st.mixKey("static-kem", mss)
	in.step = 1
	return hsMessage(1, in.eI.Public.Bytes(), in.ekI.Public.Bytes(), cts), nil
}

// ReadMessage2 processes message 2 and authenticates R.
func (in *Initiator) ReadMessage2(msg []byte) error {
	if in.step != 1 {
		return errHSState
	}
	in.step = -1
	f, err := parseHSMessage(msg, 2, 3)
	if err != nil {
		return err
	}
	eRpk, err := parseRoleKey(f[0], ProfileNIKEMax)
	if err != nil {
		return err
	}
	cte, S2 := f[1], f[2]
	in.st.mixHash(f[0])
	in.st.mixHash(cte)
	ee, err := NIKE(in.eI, eRpk)
	if err != nil {
		return err
	}
	in.st.mixKey("ee", ee)
	mse, err := Decapsulate(in.ekI, cte)
	if err != nil {
		return err
	}
	in.st.mixKey("ephemeral-kem", mse)
	p, err := in.st.open(S2, "msg2")
	if err != nil {
		return err
	}
	sig, conf, err := splitAuth(p)
	if err != nil {
		return err
	}
	if err := Verify(in.cfg.PeerBundle.SigPK, in.st.h, []byte("U26-HS-v1 responder"), sig); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(conf, in.st.confirm("R")) != 1 {
		return fmt.Errorf("%w: responder key confirmation", ErrAuth)
	}
	in.st.mixHash(S2)
	in.eRpk = eRpk
	in.step = 2
	return nil
}

// WriteMessage3 produces message 3 and returns the established session.
func (in *Initiator) WriteMessage3() ([]byte, *Session, error) {
	if in.step != 2 {
		return nil, nil, errHSState
	}
	in.step = -1
	var id []byte
	if in.cfg.SendBundleFingerprint {
		id = cat(u8(1), in.cfg.Bundle.Fingerprint())
	} else {
		id = cat(u8(0), in.cfg.Bundle.Bytes())
	}
	S3a := in.st.seal(id, "msg3-id")
	in.st.mixHash(S3a)
	se, err := NIKE(in.cfg.NikeSK, in.eRpk)
	if err != nil {
		return nil, nil, err
	}
	in.st.mixKey("se", se)
	ss, err := NIKE(in.cfg.NikeSK, in.cfg.PeerBundle.NikePK)
	if err != nil {
		return nil, nil, err
	}
	in.st.mixKey("ss", ss)
	sig, err := Sign(in.cfg.SigSK, in.st.h, []byte("U26-HS-v1 initiator"))
	if err != nil {
		return nil, nil, err
	}
	S3b := in.st.seal(cat(lenBytes(sig), in.st.confirm("I")), "msg3-auth")
	in.st.mixHash(S3b)
	in.step = 3
	return hsMessage(3, S3a, S3b), newSession(in.st, true), nil
}

// ---------------------------------------------------------------------------
// Responder

// ResponderConfig holds R's static keys and bundle.
type ResponderConfig struct {
	SigSK, KemSK, NikeSK *PrivateKey
	Bundle               *Bundle // Bundle_R
	Prologue             []byte
	// LookupBundle resolves u8(1) || fpr(Bundle_I) from a cache. It may be nil.
	LookupBundle func(fpr []byte) ([]byte, error)
	// Now returns the time used for bundle validation (time.Now if nil).
	Now func() time.Time
}

// Responder runs the R side of U26-HS.
type Responder struct {
	cfg   ResponderConfig
	st    hsState
	eIpk  *PublicKey
	ekIpk *PublicKey
	eR    *PrivateKey
	peer  *Bundle
	step  int
}

// NewResponder checks the configuration and initializes the handshake state.
func NewResponder(cfg ResponderConfig) (*Responder, error) {
	b := cfg.Bundle
	if !samePublic(cfg.SigSK, b.SigPK) || !samePublic(cfg.KemSK, b.KemPK) || !samePublic(cfg.NikeSK, b.NikePK) {
		return nil, errors.New("u26: responder keys do not match its bundle")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Responder{cfg: cfg, st: newHSState(cfg.Prologue, cfg.Bundle)}, nil
}

// ReadMessage1 processes message 1.
func (re *Responder) ReadMessage1(msg []byte) error {
	if re.step != 0 {
		return errHSState
	}
	re.step = -1
	f, err := parseHSMessage(msg, 1, 3)
	if err != nil {
		return err
	}
	eIpk, err := parseRoleKey(f[0], ProfileNIKEMax)
	if err != nil {
		return err
	}
	ekIpk, err := parseRoleKey(f[1], ProfileKEMEph)
	if err != nil {
		return err
	}
	re.st.mixHash(f[0])
	re.st.mixHash(f[1])
	re.st.mixHash(f[2])
	es, err := NIKE(re.cfg.NikeSK, eIpk)
	if err != nil {
		return err
	}
	re.st.mixKey("es", es)
	mss, err := Decapsulate(re.cfg.KemSK, f[2])
	if err != nil {
		return err
	}
	re.st.mixKey("static-kem", mss)
	re.eIpk, re.ekIpk = eIpk, ekIpk
	re.step = 1
	return nil
}

// WriteMessage2 produces message 2.
func (re *Responder) WriteMessage2() ([]byte, error) {
	if re.step != 1 {
		return nil, errHSState
	}
	re.step = -1
	var err error
	re.eR, err = GenerateKey(ProfileNIKEMax)
	if err != nil {
		return nil, err
	}
	cte, mse, err := Encapsulate(re.ekIpk)
	if err != nil {
		return nil, err
	}
	re.st.mixHash(re.eR.Public.Bytes())
	re.st.mixHash(cte)
	ee, err := NIKE(re.eR, re.eIpk)
	if err != nil {
		return nil, err
	}
	re.st.mixKey("ee", ee)
	re.st.mixKey("ephemeral-kem", mse)
	sig, err := Sign(re.cfg.SigSK, re.st.h, []byte("U26-HS-v1 responder"))
	if err != nil {
		return nil, err
	}
	S2 := re.st.seal(cat(lenBytes(sig), re.st.confirm("R")), "msg2")
	re.st.mixHash(S2)
	re.step = 2
	return hsMessage(2, re.eR.Public.Bytes(), cte, S2), nil
}

// ReadMessage3 processes message 3, authenticates I and returns the session and
// I's validated bundle.
func (re *Responder) ReadMessage3(msg []byte) (*Session, *Bundle, error) {
	if re.step != 2 {
		return nil, nil, errHSState
	}
	re.step = -1
	f, err := parseHSMessage(msg, 3, 2)
	if err != nil {
		return nil, nil, err
	}
	S3a, S3b := f[0], f[1]
	id, err := re.st.open(S3a, "msg3-id")
	if err != nil {
		return nil, nil, err
	}
	if len(id) < 1 {
		return nil, nil, fmt.Errorf("%w: empty identity record", ErrFormat)
	}
	var raw []byte
	switch id[0] {
	case 0:
		raw = id[1:]
	case 1:
		if len(id) != 1+THashSize {
			return nil, nil, fmt.Errorf("%w: identity fingerprint length", ErrFormat)
		}
		if re.cfg.LookupBundle == nil {
			return nil, nil, errors.New("u26: initiator sent a bundle fingerprint but no cache is configured")
		}
		raw, err = re.cfg.LookupBundle(id[1:])
		if err != nil {
			return nil, nil, err
		}
		if !bytes.Equal(Fingerprint(raw), id[1:]) {
			return nil, nil, errors.New("u26: cached bundle does not match the fingerprint")
		}
	default:
		return nil, nil, fmt.Errorf("%w: identity record type %d", ErrFormat, id[0])
	}
	peer, err := ParseBundle(raw, re.cfg.Now())
	if err != nil {
		return nil, nil, err
	}
	re.st.mixHash(S3a)
	se, err := NIKE(re.eR, peer.NikePK)
	if err != nil {
		return nil, nil, err
	}
	re.st.mixKey("se", se)
	ss, err := NIKE(re.cfg.NikeSK, peer.NikePK)
	if err != nil {
		return nil, nil, err
	}
	re.st.mixKey("ss", ss)
	p, err := re.st.open(S3b, "msg3-auth")
	if err != nil {
		return nil, nil, err
	}
	sig, conf, err := splitAuth(p)
	if err != nil {
		return nil, nil, err
	}
	if err := Verify(peer.SigPK, re.st.h, []byte("U26-HS-v1 initiator"), sig); err != nil {
		return nil, nil, err
	}
	if subtle.ConstantTimeCompare(conf, re.st.confirm("I")) != 1 {
		return nil, nil, fmt.Errorf("%w: initiator key confirmation", ErrAuth)
	}
	re.st.mixHash(S3b)
	re.peer = peer
	re.step = 3
	return newSession(re.st, false), peer, nil
}

// ---------------------------------------------------------------------------
// Transport (§7.3 "Traffic keys")

type direction struct {
	key    []byte // K_dir, 256 bytes
	k      demKeys
	i      uint64
	closed bool
}

func newDirection(key []byte) *direction {
	return &direction{key: key, k: demKeys{enc: key[0:128], mac: key[128:256]}}
}

// Session is an established U26-HS session.
type Session struct {
	ID         []byte // session_id = THash("U26-HS-v1 session" || h)
	send, recv *direction
	aadHash    []byte
}

func newSession(st hsState, initiator bool) *Session {
	K := TKDF(st.ck, cat([]byte("U26-HS-v1 traffic"), st.h), 512)
	i2r, r2i := newDirection(K[0:256]), newDirection(K[256:512])
	s := &Session{ID: THash(cat([]byte("U26-HS-v1 session"), st.h)), aadHash: THash(nil)}
	if initiator {
		s.send, s.recv = i2r, r2i
	} else {
		s.send, s.recv = r2i, i2r
	}
	return s
}

// Seal produces the next record of the sending direction; final closes it.
func (s *Session) Seal(p []byte, final bool) ([]byte, error) {
	d := s.send
	if d.closed {
		return nil, errors.New("u26: sending direction is closed")
	}
	if d.i > 0xFFFFFFFF {
		return nil, errors.New("u26: record index exhausted; rekey")
	}
	if len(p) > maxChunkBytes {
		return nil, errors.New("u26: record too large")
	}
	rec := demSeal(d.k, s.ID, s.aadHash, uint32(d.i), final, p)
	d.advance()
	d.closed = final
	return rec, nil
}

// Open authenticates and decrypts the next record of the receiving direction.
func (s *Session) Open(rec []byte) (p []byte, final bool, err error) {
	d := s.recv
	if d.closed {
		return nil, false, errors.New("u26: receiving direction is closed")
	}
	if d.i > 0xFFFFFFFF {
		return nil, false, errors.New("u26: record index exhausted")
	}
	p, final, err = demOpen(d.k, s.ID, s.aadHash, uint32(d.i), rec)
	if err != nil {
		return nil, false, err
	}
	d.advance()
	d.closed = final
	return p, final, nil
}

// RekeyInterval: after record index RekeyInterval−1 is sealed or opened, the
// direction rekeys and its index restarts at 0 (§7.3, deterministic rekeying).
const RekeyInterval = 1 << 20

func (d *direction) advance() {
	d.i++
	if d.i == RekeyInterval {
		d.rekey()
	}
}

func (d *direction) rekey() {
	nk := tkdfs(d.key, "U26-HS-v1 rekey", 256)
	for i := range d.key {
		d.key[i] = 0
	}
	*d = *newDirection(nk)
}

// forceRekey applies K' = TKDF(K_dir, "U26-HS-v1 rekey", 256) to both directions
// immediately (test helper for the rekey path).
func (s *Session) forceRekey(send bool) {
	if send {
		s.send.rekey()
	} else {
		s.recv.rekey()
	}
}

// TranscriptHash returns the current transcript hash h (after message 3 it is
// the final h from which the session keys were derived).
func (in *Initiator) TranscriptHash() []byte { return append([]byte{}, in.st.h...) }

// TranscriptHash returns the current transcript hash h.
func (re *Responder) TranscriptHash() []byte { return append([]byte{}, re.st.h...) }
