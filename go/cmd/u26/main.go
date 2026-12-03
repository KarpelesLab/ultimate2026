// Command u26 implements the interop command-line contract of docs/cli.md.
//
// Exit codes: 0 success; 1 a cryptographic check failed; 2 usage error or
// malformed input. Values are printed as lowercase hex plus a newline on
// stdout; all diagnostics go to stderr.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	u26 "github.com/KarpelesLab/ultimate2026/go"
)

const implName = "go"

// exitError carries the exit code for a failure.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }

func usage(format string, a ...any) error {
	return &exitError{2, fmt.Errorf(format, a...)}
}

func malformed(err error) error { return &exitError{2, err} }

func checkFailed(err error) error { return &exitError{1, err} }

// ---------------------------------------------------------------------------
// Argument parsing: positionals plus --flags (anywhere on the line).

type args struct {
	pos   []string
	flags map[string][]string
	bools map[string]bool
}

// parseArgs splits argv. valueFlags take one argument; boolFlags take none.
func parseArgs(argv []string, valueFlags, boolFlags []string) (*args, error) {
	a := &args{flags: map[string][]string{}, bools: map[string]bool{}}
	isVal := map[string]bool{}
	for _, f := range valueFlags {
		isVal[f] = true
	}
	isBool := map[string]bool{}
	for _, f := range boolFlags {
		isBool[f] = true
	}
	for i := 0; i < len(argv); i++ {
		s := argv[i]
		if strings.HasPrefix(s, "--") {
			name := strings.TrimPrefix(s, "--")
			if k, val, ok := strings.Cut(name, "="); ok {
				if !isVal[k] {
					return nil, usage("unknown option --%s", k)
				}
				a.flags[k] = append(a.flags[k], val)
				continue
			}
			switch {
			case isVal[name]:
				if i+1 >= len(argv) {
					return nil, usage("option --%s needs a value", name)
				}
				a.flags[name] = append(a.flags[name], argv[i+1])
				i++
			case isBool[name]:
				a.bools[name] = true
			default:
				return nil, usage("unknown option --%s", name)
			}
			continue
		}
		a.pos = append(a.pos, s)
	}
	return a, nil
}

func (a *args) str(name string) (string, bool) {
	v := a.flags[name]
	if len(v) == 0 {
		return "", false
	}
	return v[len(v)-1], true
}

func (a *args) hex(name string) ([]byte, error) {
	s, _ := a.str(name)
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, usage("--%s: invalid hex: %v", name, err)
	}
	return b, nil
}

func (a *args) uint(name string, def uint64) (uint64, error) {
	s, ok := a.str(name)
	if !ok {
		return def, nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, usage("--%s: invalid number %q", name, s)
	}
	return v, nil
}

func (a *args) need(n int, min bool, synopsis string) error {
	if len(a.pos) < n || (!min && len(a.pos) != n) {
		return usage("usage: u26 %s", synopsis)
	}
	return nil
}

// ---------------------------------------------------------------------------
// File helpers

func readFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, usage("%v", err)
	}
	return b, nil
}

func writeFile(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return &exitError{2, err}
	}
	return nil
}

func loadPrivate(path string) (*u26.PrivateKey, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	k, err := u26.ParsePrivateKey(b)
	if err != nil {
		return nil, malformed(fmt.Errorf("%s: %w", path, err))
	}
	return k, nil
}

func loadPublic(path string) (*u26.PublicKey, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	k, err := u26.ParsePublicKey(b)
	if err != nil {
		return nil, malformed(fmt.Errorf("%s: %w", path, err))
	}
	return k, nil
}

func printHex(b []byte) { fmt.Fprintln(os.Stdout, hex.EncodeToString(b)) }

func parseAnon(a *args, n int) (map[int]bool, error) {
	out := map[int]bool{}
	s, ok := a.str("anon")
	if !ok || s == "" {
		return out, nil
	}
	for _, f := range strings.Split(s, ",") {
		i, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || i < 0 || i >= n {
			return nil, usage("--anon: invalid recipient index %q", f)
		}
		out[i] = true
	}
	return out, nil
}

func recipients(a *args, paths []string) ([]u26.Recipient, error) {
	anon, err := parseAnon(a, len(paths))
	if err != nil {
		return nil, err
	}
	var rs []u26.Recipient
	for i, p := range paths {
		pk, err := loadPublic(p)
		if err != nil {
			return nil, err
		}
		rs = append(rs, u26.Recipient{Key: pk, Anonymous: anon[i]})
	}
	return rs, nil
}

// ---------------------------------------------------------------------------
// Commands

var profileNames = map[string]uint16{
	"sig": u26.ProfileSigMax, "kem": u26.ProfileKEMMax, "nike": u26.ProfileNIKEMax, "kem-eph": u26.ProfileKEMEph,
}

func cmdKeygen(argv []string) error {
	a, err := parseArgs(argv, nil, nil)
	if err != nil {
		return err
	}
	if err := a.need(2, false, "keygen <sig|kem|nike|kem-eph> <out.key>"); err != nil {
		return err
	}
	prof, ok := profileNames[a.pos[0]]
	if !ok {
		return usage("unknown key type %q", a.pos[0])
	}
	k, err := u26.GenerateKey(prof)
	if err != nil {
		return &exitError{2, err}
	}
	return writeFile(a.pos[1], k.Bytes())
}

func cmdPubkey(argv []string) error {
	a, err := parseArgs(argv, nil, nil)
	if err != nil {
		return err
	}
	if err := a.need(2, false, "pubkey <in.key> <out.pub>"); err != nil {
		return err
	}
	k, err := loadPrivate(a.pos[0])
	if err != nil {
		return err
	}
	return writeFile(a.pos[1], k.Public.Bytes())
}

func cmdFingerprint(argv []string) error {
	a, err := parseArgs(argv, nil, nil)
	if err != nil {
		return err
	}
	if err := a.need(1, false, "fingerprint <file>"); err != nil {
		return err
	}
	b, err := readFile(a.pos[0])
	if err != nil {
		return err
	}
	printHex(u26.Fingerprint(b))
	return nil
}

func cmdSign(argv []string) error {
	a, err := parseArgs(argv, []string{"ctx"}, nil)
	if err != nil {
		return err
	}
	if err := a.need(3, false, "sign <key> <msg> <out.sig> [--ctx HEX]"); err != nil {
		return err
	}
	ctx, err := a.hex("ctx")
	if err != nil {
		return err
	}
	if len(ctx) > 255 {
		return usage("--ctx longer than 255 bytes")
	}
	k, err := loadPrivate(a.pos[0])
	if err != nil {
		return err
	}
	msg, err := readFile(a.pos[1])
	if err != nil {
		return err
	}
	sig, err := u26.Sign(k, msg, ctx)
	if err != nil {
		return malformed(err)
	}
	return writeFile(a.pos[2], sig)
}

func cmdVerify(argv []string) error {
	a, err := parseArgs(argv, []string{"ctx"}, nil)
	if err != nil {
		return err
	}
	if err := a.need(3, false, "verify <pub> <msg> <sig> [--ctx HEX]"); err != nil {
		return err
	}
	ctx, err := a.hex("ctx")
	if err != nil {
		return err
	}
	if len(ctx) > 255 {
		return usage("--ctx longer than 255 bytes")
	}
	pk, err := loadPublic(a.pos[0])
	if err != nil {
		return err
	}
	msg, err := readFile(a.pos[1])
	if err != nil {
		return err
	}
	sig, err := readFile(a.pos[2])
	if err != nil {
		return err
	}
	// A malformed signature is reported as an invalid signature (exit 1).
	if err := u26.Verify(pk, msg, ctx, sig); err != nil {
		return checkFailed(err)
	}
	return nil
}

func cmdKemEncaps(argv []string) error {
	a, err := parseArgs(argv, nil, nil)
	if err != nil {
		return err
	}
	if err := a.need(2, false, "kem-encaps <pub> <out.ct>"); err != nil {
		return err
	}
	pk, err := loadPublic(a.pos[0])
	if err != nil {
		return err
	}
	ct, ms, err := u26.Encapsulate(pk)
	if err != nil {
		return malformed(err)
	}
	if err := writeFile(a.pos[1], ct); err != nil {
		return err
	}
	printHex(ms)
	return nil
}

func cmdKemDecaps(argv []string) error {
	a, err := parseArgs(argv, nil, nil)
	if err != nil {
		return err
	}
	if err := a.need(2, false, "kem-decaps <key> <ct>"); err != nil {
		return err
	}
	k, err := loadPrivate(a.pos[0])
	if err != nil {
		return err
	}
	ct, err := readFile(a.pos[1])
	if err != nil {
		return err
	}
	// Only structural errors are explicit (SPEC §6.3); they are malformed input.
	ms, err := u26.Decapsulate(k, ct)
	if err != nil {
		return malformed(err)
	}
	printHex(ms)
	return nil
}

func encOptions(a *args) (*u26.EncryptOptions, error) {
	cs, err := a.uint("chunk", u26.DefaultChunkSize)
	if err != nil {
		return nil, err
	}
	if cs > 1<<32-1 {
		return nil, usage("--chunk too large")
	}
	return &u26.EncryptOptions{ChunkSize: uint32(cs)}, nil
}

func cmdEncrypt(argv []string) error {
	a, err := parseArgs(argv, []string{"aad", "anon", "chunk"}, nil)
	if err != nil {
		return err
	}
	if err := a.need(3, true, "encrypt <out> <msg> <pub>... [--aad HEX] [--anon I,J,...] [--chunk N]"); err != nil {
		return err
	}
	aad, err := a.hex("aad")
	if err != nil {
		return err
	}
	opts, err := encOptions(a)
	if err != nil {
		return err
	}
	rs, err := recipients(a, a.pos[2:])
	if err != nil {
		return err
	}
	msg, err := readFile(a.pos[1])
	if err != nil {
		return err
	}
	out, err := u26.Encrypt(rs, msg, aad, opts)
	if err != nil {
		return usage("%v", err)
	}
	return writeFile(a.pos[0], out)
}

func cmdDecrypt(argv []string) error {
	a, err := parseArgs(argv, []string{"aad"}, nil)
	if err != nil {
		return err
	}
	if err := a.need(3, false, "decrypt <key> <in> <out> [--aad HEX]"); err != nil {
		return err
	}
	aad, err := a.hex("aad")
	if err != nil {
		return err
	}
	k, err := loadPrivate(a.pos[0])
	if err != nil {
		return err
	}
	in, err := readFile(a.pos[1])
	if err != nil {
		return err
	}
	pt, err := u26.Decrypt(k, in, aad)
	if err != nil {
		return checkFailed(err)
	}
	return writeFile(a.pos[2], pt)
}

func cmdSigncrypt(argv []string) error {
	a, err := parseArgs(argv, []string{"aad", "anon", "chunk"}, nil)
	if err != nil {
		return err
	}
	if err := a.need(4, true, "signcrypt <sender.key> <out> <msg> <pub>... [--aad HEX] [--anon I,J,...]"); err != nil {
		return err
	}
	aad, err := a.hex("aad")
	if err != nil {
		return err
	}
	opts, err := encOptions(a)
	if err != nil {
		return err
	}
	sk, err := loadPrivate(a.pos[0])
	if err != nil {
		return err
	}
	rs, err := recipients(a, a.pos[3:])
	if err != nil {
		return err
	}
	msg, err := readFile(a.pos[2])
	if err != nil {
		return err
	}
	out, err := u26.SignEncrypt(sk, rs, msg, aad, opts)
	if err != nil {
		return usage("%v", err)
	}
	return writeFile(a.pos[1], out)
}

func cmdDecryptVerify(argv []string) error {
	a, err := parseArgs(argv, []string{"aad"}, nil)
	if err != nil {
		return err
	}
	if err := a.need(4, false, "decrypt-verify <key> <sender.pub> <in> <out> [--aad HEX]"); err != nil {
		return err
	}
	aad, err := a.hex("aad")
	if err != nil {
		return err
	}
	k, err := loadPrivate(a.pos[0])
	if err != nil {
		return err
	}
	spk, err := loadPublic(a.pos[1])
	if err != nil {
		return err
	}
	in, err := readFile(a.pos[2])
	if err != nil {
		return err
	}
	pt, err := u26.DecryptVerify(k, spk, in, aad)
	if err != nil {
		return checkFailed(err)
	}
	return writeFile(a.pos[3], pt)
}

func cmdNIKE(argv []string) error {
	a, err := parseArgs(argv, nil, nil)
	if err != nil {
		return err
	}
	if err := a.need(2, false, "nike <key> <peer.pub>"); err != nil {
		return err
	}
	k, err := loadPrivate(a.pos[0])
	if err != nil {
		return err
	}
	pk, err := loadPublic(a.pos[1])
	if err != nil {
		return err
	}
	s, err := u26.NIKE(k, pk)
	if err != nil {
		return checkFailed(err)
	}
	printHex(s)
	return nil
}

func cmdBundleCreate(argv []string) error {
	a, err := parseArgs(argv, []string{"created", "expires"}, nil)
	if err != nil {
		return err
	}
	if err := a.need(5, false, "bundle-create <sig.key> <kem.pub> <nike.pub> <user-id> <out> [--created T] [--expires T]"); err != nil {
		return err
	}
	created, err := a.uint("created", uint64(time.Now().Unix()))
	if err != nil {
		return err
	}
	expires, err := a.uint("expires", 0)
	if err != nil {
		return err
	}
	sk, err := loadPrivate(a.pos[0])
	if err != nil {
		return err
	}
	kem, err := loadPublic(a.pos[1])
	if err != nil {
		return err
	}
	nike, err := loadPublic(a.pos[2])
	if err != nil {
		return err
	}
	b, err := u26.NewBundle(sk, kem, nike, created, expires, a.pos[3])
	if err != nil {
		return usage("%v", err)
	}
	return writeFile(a.pos[4], b.Bytes())
}

func nowArg(a *args) (time.Time, error) {
	t, err := a.uint("now", uint64(time.Now().Unix()))
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(int64(t), 0), nil
}

func cmdBundleVerify(argv []string) error {
	a, err := parseArgs(argv, []string{"now"}, nil)
	if err != nil {
		return err
	}
	if err := a.need(1, false, "bundle-verify <bundle> [--now T]"); err != nil {
		return err
	}
	now, err := nowArg(a)
	if err != nil {
		return err
	}
	raw, err := readFile(a.pos[0])
	if err != nil {
		return err
	}
	b, err := u26.ParseBundle(raw, now)
	if err != nil {
		return checkFailed(err)
	}
	printHex(b.Fingerprint())
	return nil
}

var testProtectParams = u26.ProtectParams{ArgonMemKiB: 1024, ArgonTime: 1, ArgonThreads: 1, ScryptLogN: 10, ScryptR: 8, ScryptP: 1}

func cmdProtect(argv []string) error {
	a, err := parseArgs(argv, []string{"pass"}, []string{"test-params"})
	if err != nil {
		return err
	}
	if err := a.need(2, false, "protect <in> <out> --pass HEX [--test-params]"); err != nil {
		return err
	}
	if _, ok := a.str("pass"); !ok {
		return usage("protect: --pass is required")
	}
	pass, err := a.hex("pass")
	if err != nil {
		return err
	}
	in, err := readFile(a.pos[0])
	if err != nil {
		return err
	}
	params, test := u26.MinProtectParams, false
	if a.bools["test-params"] {
		params, test = testProtectParams, true
	}
	out, err := u26.Protect(in, pass, params, test)
	if err != nil {
		return usage("%v", err)
	}
	return writeFile(a.pos[1], out)
}

func cmdUnprotect(argv []string) error {
	a, err := parseArgs(argv, []string{"pass"}, []string{"test-mode"})
	if err != nil {
		return err
	}
	if err := a.need(2, false, "unprotect <in> <out> --pass HEX [--test-mode]"); err != nil {
		return err
	}
	if _, ok := a.str("pass"); !ok {
		return usage("unprotect: --pass is required")
	}
	pass, err := a.hex("pass")
	if err != nil {
		return err
	}
	in, err := readFile(a.pos[0])
	if err != nil {
		return err
	}
	pt, _, err := u26.Unprotect(in, pass, a.bools["test-mode"])
	if err != nil {
		return checkFailed(err)
	}
	return writeFile(a.pos[1], pt)
}

// ---------------------------------------------------------------------------
// Handshake over stdio

type framedIO struct {
	r *bufio.Reader
	w *bufio.Writer
}

const maxFrame = 64 << 20

func (f *framedIO) send(b []byte) error {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	if _, err := f.w.Write(l[:]); err != nil {
		return err
	}
	if _, err := f.w.Write(b); err != nil {
		return err
	}
	return f.w.Flush()
}

func (f *framedIO) recv() ([]byte, error) {
	var l [4]byte
	if _, err := io.ReadFull(f.r, l[:]); err != nil {
		return nil, fmt.Errorf("reading frame length: %w", err)
	}
	n := binary.BigEndian.Uint32(l[:])
	if n > maxFrame {
		return nil, fmt.Errorf("frame of %d bytes exceeds the %d-byte limit", n, maxFrame)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(f.r, b); err != nil {
		return nil, fmt.Errorf("reading frame: %w", err)
	}
	return b, nil
}

type hsReport struct {
	SessionID  string `json:"session_id"`
	H          string `json:"h"`
	Received   string `json:"received"`
	PeerUserID string `json:"peer_user_id,omitempty"`
}

func writeReport(path string, r hsReport) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'))
}

func loadBundle(path string, now time.Time) (*u26.Bundle, error) {
	raw, err := readFile(path)
	if err != nil {
		return nil, err
	}
	b, err := u26.ParseBundle(raw, now)
	if err != nil {
		return nil, checkFailed(fmt.Errorf("%s: %w", path, err))
	}
	return b, nil
}

func hsFail(err error) error {
	var e *exitError
	if errors.As(err, &e) {
		return err
	}
	return checkFailed(err)
}

func cmdHSInitiate(argv []string) error {
	a, err := parseArgs(argv, []string{"bundle", "sig-key", "nike-key", "peer-bundle", "prologue", "now", "report"}, []string{"cached"})
	if err != nil {
		return err
	}
	for _, f := range []string{"bundle", "sig-key", "nike-key", "peer-bundle", "report"} {
		if _, ok := a.str(f); !ok {
			return usage("hs-initiate: --%s is required", f)
		}
	}
	if len(a.pos) != 0 {
		return usage("hs-initiate takes no positional arguments")
	}
	prologue, err := a.hex("prologue")
	if err != nil {
		return err
	}
	get := func(n string) string { s, _ := a.str(n); return s }
	now, err := nowArg(a)
	if err != nil {
		return err
	}
	own, err := loadBundle(get("bundle"), now)
	if err != nil {
		return err
	}
	peer, err := loadBundle(get("peer-bundle"), now)
	if err != nil {
		return err
	}
	sigSK, err := loadPrivate(get("sig-key"))
	if err != nil {
		return err
	}
	nikeSK, err := loadPrivate(get("nike-key"))
	if err != nil {
		return err
	}
	in, err := u26.NewInitiator(u26.InitiatorConfig{SigSK: sigSK, NikeSK: nikeSK, Bundle: own, PeerBundle: peer,
		Prologue: prologue, SendBundleFingerprint: a.bools["cached"]})
	if err != nil {
		return usage("%v", err)
	}
	io := &framedIO{bufio.NewReader(os.Stdin), bufio.NewWriter(os.Stdout)}

	m1, err := in.WriteMessage1()
	if err != nil {
		return hsFail(err)
	}
	if err := io.send(m1); err != nil {
		return hsFail(err)
	}
	m2, err := io.recv()
	if err != nil {
		return hsFail(err)
	}
	if err := in.ReadMessage2(m2); err != nil {
		return hsFail(err)
	}
	m3, sess, err := in.WriteMessage3()
	if err != nil {
		return hsFail(err)
	}
	if err := io.send(m3); err != nil {
		return hsFail(err)
	}
	// Transport: ping (final 0) → pong (final 1) → empty (final 1).
	rec, err := sess.Seal([]byte("ping from "+implName), false)
	if err != nil {
		return hsFail(err)
	}
	if err := io.send(rec); err != nil {
		return hsFail(err)
	}
	r, err := io.recv()
	if err != nil {
		return hsFail(err)
	}
	pong, fin, err := sess.Open(r)
	if err != nil {
		return hsFail(err)
	}
	if !fin {
		return hsFail(errors.New("responder's reply is not final"))
	}
	rec, err = sess.Seal(nil, true)
	if err != nil {
		return hsFail(err)
	}
	if err := io.send(rec); err != nil {
		return hsFail(err)
	}
	return writeReport(get("report"), hsReport{SessionID: hex.EncodeToString(sess.ID), H: hex.EncodeToString(in.TranscriptHash()),
		Received: string(pong)})
}

func cmdHSRespond(argv []string) error {
	a, err := parseArgs(argv, []string{"bundle", "sig-key", "kem-key", "nike-key", "known-bundle", "prologue", "now", "report"}, nil)
	if err != nil {
		return err
	}
	for _, f := range []string{"bundle", "sig-key", "kem-key", "nike-key", "report"} {
		if _, ok := a.str(f); !ok {
			return usage("hs-respond: --%s is required", f)
		}
	}
	if len(a.pos) != 0 {
		return usage("hs-respond takes no positional arguments")
	}
	prologue, err := a.hex("prologue")
	if err != nil {
		return err
	}
	now, err := nowArg(a)
	if err != nil {
		return err
	}
	get := func(n string) string { s, _ := a.str(n); return s }
	own, err := loadBundle(get("bundle"), now)
	if err != nil {
		return err
	}
	cache := map[string][]byte{}
	for _, p := range a.flags["known-bundle"] {
		raw, err := readFile(p)
		if err != nil {
			return err
		}
		cache[string(u26.Fingerprint(raw))] = raw
	}
	var keys [3]*u26.PrivateKey
	for i, f := range []string{"sig-key", "kem-key", "nike-key"} {
		if keys[i], err = loadPrivate(get(f)); err != nil {
			return err
		}
	}
	re, err := u26.NewResponder(u26.ResponderConfig{SigSK: keys[0], KemSK: keys[1], NikeSK: keys[2], Bundle: own,
		Prologue: prologue, Now: func() time.Time { return now },
		LookupBundle: func(f []byte) ([]byte, error) {
			if b, ok := cache[string(f)]; ok {
				return b, nil
			}
			return nil, errors.New("initiator bundle fingerprint not in the --known-bundle cache")
		}})
	if err != nil {
		return usage("%v", err)
	}
	io := &framedIO{bufio.NewReader(os.Stdin), bufio.NewWriter(os.Stdout)}

	m1, err := io.recv()
	if err != nil {
		return hsFail(err)
	}
	if err := re.ReadMessage1(m1); err != nil {
		return hsFail(err)
	}
	m2, err := re.WriteMessage2()
	if err != nil {
		return hsFail(err)
	}
	if err := io.send(m2); err != nil {
		return hsFail(err)
	}
	m3, err := io.recv()
	if err != nil {
		return hsFail(err)
	}
	sess, peer, err := re.ReadMessage3(m3)
	if err != nil {
		return hsFail(err)
	}
	r, err := io.recv()
	if err != nil {
		return hsFail(err)
	}
	ping, fin, err := sess.Open(r)
	if err != nil {
		return hsFail(err)
	}
	if fin {
		return hsFail(errors.New("initiator's first record is final"))
	}
	rec, err := sess.Seal([]byte("pong from "+implName), true)
	if err != nil {
		return hsFail(err)
	}
	if err := io.send(rec); err != nil {
		return hsFail(err)
	}
	r, err = io.recv()
	if err != nil {
		return hsFail(err)
	}
	last, fin, err := sess.Open(r)
	if err != nil {
		return hsFail(err)
	}
	if !fin || len(last) != 0 {
		return hsFail(errors.New("initiator's closing record is not an empty final record"))
	}
	return writeReport(get("report"), hsReport{SessionID: hex.EncodeToString(sess.ID), H: hex.EncodeToString(re.TranscriptHash()),
		Received: string(ping), PeerUserID: peer.UserID})
}

// ---------------------------------------------------------------------------

var commands = map[string]func([]string) error{
	"keygen": cmdKeygen, "pubkey": cmdPubkey, "fingerprint": cmdFingerprint,
	"sign": cmdSign, "verify": cmdVerify,
	"kem-encaps": cmdKemEncaps, "kem-decaps": cmdKemDecaps,
	"encrypt": cmdEncrypt, "decrypt": cmdDecrypt, "signcrypt": cmdSigncrypt, "decrypt-verify": cmdDecryptVerify,
	"nike":          cmdNIKE,
	"bundle-create": cmdBundleCreate, "bundle-verify": cmdBundleVerify,
	"protect": cmdProtect, "unprotect": cmdUnprotect,
	"hs-initiate": cmdHSInitiate, "hs-respond": cmdHSRespond,
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: u26 <command> [args...]; see docs/cli.md")
		os.Exit(2)
	}
	cmd, ok := commands[os.Args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, "u26: unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		code := 2
		var e *exitError
		if errors.As(err, &e) {
			code = e.code
		}
		fmt.Fprintf(os.Stderr, "u26 %s: %s\n", os.Args[1], strings.ReplaceAll(err.Error(), "\n", " "))
		os.Exit(code)
	}
}
