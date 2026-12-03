package u26

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Checker for the official test vectors (vectors/README.md, format version 1).
// It lives in package u26 so it can replay the handshake from recorded
// ephemeral keys and observe the ck/h trace.

// VectorParts lists the vector files in checking order.
var VectorParts = []string{"manifest", "primitives", "components", "sig", "kem", "enc", "nike", "bundle", "protect", "hs"}

type vecChecker struct {
	dir        string
	w          io.Writer
	pass, fail int
	keys       map[string]*PrivateKey
}

// CheckVectors checks every vector in dir (restricted to parts if non-empty),
// printing one PASS/FAIL line per check.
func CheckVectors(dir string, parts []string, w io.Writer) (pass, fail int) {
	c := &vecChecker{dir: dir, w: w, keys: map[string]*PrivateKey{}}
	want := map[string]bool{}
	for _, p := range parts {
		want[strings.TrimSpace(p)] = true
	}
	for _, p := range VectorParts {
		if len(want) > 0 && !want[p] {
			continue
		}
		if err := c.runPart(p); err != nil {
			c.report(p, "load", err)
		}
	}
	return c.pass, c.fail
}

func (c *vecChecker) report(part, name string, err error) {
	if err == nil {
		c.pass++
		fmt.Fprintf(c.w, "PASS %s/%s\n", part, name)
	} else {
		c.fail++
		fmt.Fprintf(c.w, "FAIL %s/%s: %v\n", part, name, err)
	}
}

func (c *vecChecker) check(part, name string, f func() error) {
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("panic: %v", r)
			}
		}()
		err = f()
	}()
	c.report(part, name, err)
}

func (c *vecChecker) readFile(rel string) ([]byte, error) {
	return os.ReadFile(filepath.Join(c.dir, rel))
}

func (c *vecChecker) loadJSON(part string, v any) error {
	b, err := c.readFile(part + ".json")
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (c *vecChecker) key(name string) (*PrivateKey, error) {
	if k, ok := c.keys[name]; ok {
		return k, nil
	}
	path := name
	if !strings.Contains(name, "/") {
		path = "keys/" + name + ".key"
	}
	b, err := c.readFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", name, err)
	}
	c.keys[name] = k
	return k, nil
}

func hx(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintf("bad hex in vector: %v", err))
	}
	return b
}

type vecMessage struct {
	Hex     *string `json:"hex"`
	Pattern string  `json:"pattern"`
	Length  int     `json:"length"`
}

func (m vecMessage) bytes() []byte {
	if m.Hex != nil {
		return hx(*m.Hex)
	}
	if m.Pattern != "mod251" {
		panic("unknown message pattern " + m.Pattern)
	}
	b := make([]byte, m.Length)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

type vecMutation struct {
	Op     string `json:"op"`
	Offset int    `json:"offset"`
	Mask   byte   `json:"mask"`
	Length int    `json:"length"`
}

func applyMutations(b []byte, ms []vecMutation) []byte {
	b = append([]byte{}, b...)
	for _, m := range ms {
		switch m.Op {
		case "flip":
			b[m.Offset] ^= m.Mask
		case "truncate":
			b = b[:m.Length]
		default:
			panic("unknown mutation " + m.Op)
		}
	}
	return b
}

func expectEq(what string, got, want []byte) error {
	if !bytes.Equal(got, want) {
		g, w := hex.EncodeToString(got), hex.EncodeToString(want)
		if len(g) > 64 {
			g = g[:64] + "…"
		}
		if len(w) > 64 {
			w = w[:64] + "…"
		}
		return fmt.Errorf("%s mismatch: got %s want %s", what, g, w)
	}
	return nil
}

func expectValid(valid bool, err error) error {
	if valid && err != nil {
		return fmt.Errorf("expected valid, got %v", err)
	}
	if !valid && err == nil {
		return errors.New("expected rejection, but accepted")
	}
	return nil
}

func (c *vecChecker) runPart(part string) error {
	switch part {
	case "manifest":
		return c.manifest()
	case "primitives":
		return c.primitives()
	case "components":
		return c.components()
	case "sig":
		return c.sig()
	case "kem":
		return c.kem()
	case "enc":
		return c.enc()
	case "nike":
		return c.nike()
	case "bundle":
		return c.bundle()
	case "protect":
		return c.protect()
	case "hs":
		return c.hs()
	}
	return fmt.Errorf("unknown part %q", part)
}

func (c *vecChecker) manifest() error {
	var m struct {
		Files map[string]string `json:"files"`
	}
	if err := c.loadJSON("MANIFEST", &m); err != nil {
		return err
	}
	for f, sum := range m.Files {
		f, sum := f, sum
		c.check("manifest", f, func() error {
			b, err := c.readFile(f)
			if err != nil {
				return err
			}
			h := sha256.Sum256(b)
			return expectEq("sha256", h[:], hx(sum))
		})
	}
	return nil
}

// ---------------------------------------------------------------------------

func (c *vecChecker) primitives() error {
	var v struct {
		THash []struct{ Input, Output string } `json:"thash"`
		KMAC  []struct {
			Key, Data, Custom, Output string
			Outbits                   int
		} `json:"kmac256"`
		TKDF []struct {
			Ikm, Label, Output string
			Length             int
		} `json:"tkdf"`
		TMAC    []struct{ Key, Input, Tag string } `json:"tmac"`
		TStream []struct {
			Key, Output   string
			Index, Length int
		} `json:"tstream"`
		DEM []struct {
			Secret, Label, Binding, Aad, Plaintext, Record string
			Index                                          uint32
			Final                                          int
		} `json:"dem_seal"`
		Streebog []struct{ Input, Output string } `json:"streebog512"`
		FFDHE    string                           `json:"ffdhe8192_p"`
		CSIDHP   string                           `json:"csidh_p"`
		CSIDH    []struct {
			AIn  string `json:"A_in"`
			Sk   string `json:"sk"`
			AOut string `json:"A_out"`
		} `json:"csidh"`
		CSIDHExp []struct {
			Name      string `json:"name"`
			AIn       string `json:"A_in"`
			Exponents string `json:"exponents"`
			AOut      string `json:"A_out"`
		} `json:"csidh_exponents"`
		CSIDHValidate []struct {
			A     string `json:"A"`
			Valid bool   `json:"valid"`
		} `json:"csidh_validate"`
	}
	if err := c.loadJSON("primitives", &v); err != nil {
		return err
	}
	P := "primitives"
	for i, t := range v.THash {
		c.check(P, fmt.Sprintf("thash[%d]", i), func() error { return expectEq("THash", THash(hx(t.Input)), hx(t.Output)) })
	}
	for i, t := range v.KMAC {
		c.check(P, fmt.Sprintf("kmac256[%d]", i), func() error {
			return expectEq("KMAC256", KMAC256(hx(t.Key), hx(t.Data), t.Outbits, hx(t.Custom)), hx(t.Output))
		})
	}
	for i, t := range v.TKDF {
		c.check(P, fmt.Sprintf("tkdf[%d]", i), func() error {
			return expectEq("TKDF", TKDF(hx(t.Ikm), hx(t.Label), t.Length), hx(t.Output))
		})
	}
	for i, t := range v.TMAC {
		c.check(P, fmt.Sprintf("tmac[%d]", i), func() error { return expectEq("TMAC", TMAC(hx(t.Key), hx(t.Input)), hx(t.Tag)) })
	}
	for i, t := range v.TStream {
		c.check(P, fmt.Sprintf("tstream[%d]", i), func() error {
			return expectEq("TStream", TStream(hx(t.Key), uint32(t.Index), t.Length), hx(t.Output))
		})
	}
	for i, t := range v.DEM {
		c.check(P, fmt.Sprintf("dem_seal[%d]", i), func() error {
			k := deriveDEMKeys(hx(t.Secret), hx(t.Label), hx(t.Binding))
			rec := demSeal(k, hx(t.Binding), THash(hx(t.Aad)), t.Index, t.Final == 1, hx(t.Plaintext))
			if err := expectEq("record", rec, hx(t.Record)); err != nil {
				return err
			}
			p, fin, err := demOpen(k, hx(t.Binding), THash(hx(t.Aad)), t.Index, hx(t.Record))
			if err != nil || fin != (t.Final == 1) {
				return fmt.Errorf("DEMOpen: %v", err)
			}
			return expectEq("DEMOpen plaintext", p, hx(t.Plaintext))
		})
	}
	for i, t := range v.Streebog {
		c.check(P, fmt.Sprintf("streebog512[%d]", i), func() error {
			return expectEq("Streebog-512", Streebog512(hx(t.Input)), hx(t.Output))
		})
	}
	c.check(P, "ffdhe8192_p", func() error { return expectEq("ffdhe8192 p", ffdheP.Bytes(), hx(v.FFDHE)) })
	c.check(P, "csidh_p", func() error { return expectEq("CSIDH p", csidhP.Bytes(), new(big.Int).SetBytes(hx(v.CSIDHP)).Bytes()) })
	for i, t := range v.CSIDH {
		c.check(P, fmt.Sprintf("csidh[%d]", i), func() error {
			e, err := csidhParsePrivate(hx(t.Sk))
			if err != nil {
				return err
			}
			return expectEq("A_out", i2osp(csidhAction(os2ip(hx(t.AIn)), e), 512), hx(t.AOut))
		})
	}
	for _, t := range v.CSIDHExp {
		c.check(P, "csidh_exponents/"+t.Name, func() error {
			if len(t.Exponents) != csidhN {
				return fmt.Errorf("exponent string length %d", len(t.Exponents))
			}
			e := make([]int8, csidhN)
			for i, ch := range t.Exponents {
				switch ch {
				case '+':
					e[i] = 1
				case '-':
					e[i] = -1
				case '0':
				default:
					return fmt.Errorf("bad exponent character %q", ch)
				}
			}
			return expectEq("A_out", i2osp(csidhAction(os2ip(hx(t.AIn)), e), 512), hx(t.AOut))
		})
	}
	for i, t := range v.CSIDHValidate {
		c.check(P, fmt.Sprintf("csidh_validate[%d]", i), func() error {
			_, err := csidhValidatePublic(hx(t.A))
			return expectValid(t.Valid, err)
		})
	}
	return nil
}

// ---------------------------------------------------------------------------

func componentIndex(sk *PrivateKey, alg uint16) (int, error) {
	for i, id := range sk.IDs {
		if id == alg {
			return i, nil
		}
	}
	return 0, fmt.Errorf("key has no component 0x%04x", alg)
}

func (c *vecChecker) components() error {
	var v struct {
		Sig []struct {
			Alg                           uint16
			Name, Key, Message, Signature string
			Valid                         bool
		} `json:"sig"`
		KEM []struct {
			Alg                   uint16
			Name, Key, Ciphertext string
			SharedSecret          *string `json:"shared_secret"`
		} `json:"kem"`
		NIKE []struct {
			Alg                     uint16
			Name, Key, Peer, Shared string
		} `json:"nike"`
	}
	if err := c.loadJSON("components", &v); err != nil {
		return err
	}
	P := "components"
	for i, t := range v.Sig {
		c.check(P, fmt.Sprintf("sig[%d]/%04x-%s", i, t.Alg, t.Name), func() error {
			sk, err := c.key(t.Key)
			if err != nil {
				return err
			}
			j, err := componentIndex(sk, t.Alg)
			if err != nil {
				return err
			}
			ok := sigComponents[t.Alg].Verify(sk.Public.Keys[j], hx(t.Message), hx(t.Signature))
			if ok != t.Valid {
				return fmt.Errorf("verify = %v, want %v", ok, t.Valid)
			}
			return nil
		})
	}
	for i, t := range v.KEM {
		c.check(P, fmt.Sprintf("kem[%d]/%04x-%s", i, t.Alg, t.Name), func() error {
			sk, err := c.key(t.Key)
			if err != nil {
				return err
			}
			j, err := componentIndex(sk, t.Alg)
			if err != nil {
				return err
			}
			ss, err := kemComponents[t.Alg].Decap(sk.Keys[j], hx(t.Ciphertext))
			if t.SharedSecret == nil {
				if err == nil {
					return errors.New("expected a component error, got a shared secret")
				}
				return nil
			}
			if err != nil {
				return err
			}
			return expectEq("shared secret", ss, hx(*t.SharedSecret))
		})
	}
	for i, t := range v.NIKE {
		c.check(P, fmt.Sprintf("nike[%d]/%04x-%s", i, t.Alg, t.Name), func() error {
			sk, err := c.key(t.Key)
			if err != nil {
				return err
			}
			peer, err := c.key(t.Peer)
			if err != nil {
				return err
			}
			j, err := componentIndex(sk, t.Alg)
			if err != nil {
				return err
			}
			z, err := nikeComponents[t.Alg].DH(sk.Keys[j], peer.Public.Keys[j])
			if err != nil {
				return err
			}
			return expectEq("Z", z, hx(t.Shared))
		})
	}
	return nil
}

func (c *vecChecker) sig() error {
	var v struct {
		Cases []struct {
			Name, Key, Ctx string
			Message        vecMessage
			SignatureFile  string `json:"signature_file"`
			Valid          bool
			Mutations      []vecMutation
		}
	}
	if err := c.loadJSON("sig", &v); err != nil {
		return err
	}
	for _, t := range v.Cases {
		c.check("sig", t.Name, func() error {
			sk, err := c.key(t.Key)
			if err != nil {
				return err
			}
			s, err := c.readFile(t.SignatureFile)
			if err != nil {
				return err
			}
			s = applyMutations(s, t.Mutations)
			return expectValid(t.Valid, Verify(sk.Public, t.Message.bytes(), hx(t.Ctx), s))
		})
	}
	return nil
}

func (c *vecChecker) kem() error {
	var v struct {
		Cases []struct {
			Name, Key      string
			CiphertextFile string `json:"ciphertext_file"`
			MasterSecret   string `json:"master_secret"`
			Mutations      []vecMutation
		}
	}
	if err := c.loadJSON("kem", &v); err != nil {
		return err
	}
	for _, t := range v.Cases {
		c.check("kem", t.Name, func() error {
			sk, err := c.key(t.Key)
			if err != nil {
				return err
			}
			ct, err := c.readFile(t.CiphertextFile)
			if err != nil {
				return err
			}
			ms, err := Decapsulate(sk, applyMutations(ct, t.Mutations))
			if err != nil {
				return err
			}
			return expectEq("master secret", ms, hx(t.MasterSecret))
		})
	}
	return nil
}

func (c *vecChecker) enc() error {
	var v struct {
		Cases []struct {
			Name, File, Aad string
			DecryptWith     []string `json:"decrypt_with"`
			Sender          string
			Plaintext       *vecMessage
			Error           bool
			Mutations       []vecMutation
		}
	}
	if err := c.loadJSON("enc", &v); err != nil {
		return err
	}
	for _, t := range v.Cases {
		c.check("enc", t.Name, func() error {
			msg, err := c.readFile(t.File)
			if err != nil {
				return err
			}
			msg = applyMutations(msg, t.Mutations)
			for _, kn := range t.DecryptWith {
				sk, err := c.key(kn)
				if err != nil {
					return err
				}
				var pt []byte
				if t.Sender != "" {
					// Signed and encrypted (§6.4): decrypt, split bytes(Signature), verify.
					var ssk *PrivateKey
					if ssk, err = c.key(t.Sender); err != nil {
						return err
					}
					pt, err = DecryptVerify(sk, ssk.Public, msg, hx(t.Aad))
				} else {
					pt, err = Decrypt(sk, msg, hx(t.Aad))
				}
				if t.Error {
					if err == nil {
						return fmt.Errorf("%s: expected an error, decrypted %d bytes", kn, len(pt))
					}
					continue
				}
				if err != nil {
					return fmt.Errorf("%s: %w", kn, err)
				}
				if err := expectEq(kn+" plaintext", pt, t.Plaintext.bytes()); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return nil
}

func (c *vecChecker) nike() error {
	var v struct {
		Cases []struct {
			Name, Key, Peer, Shared string
			Components              []struct {
				Alg uint16
				Z   string
			}
		}
	}
	if err := c.loadJSON("nike", &v); err != nil {
		return err
	}
	for _, t := range v.Cases {
		c.check("nike", t.Name, func() error {
			sk, err := c.key(t.Key)
			if err != nil {
				return err
			}
			peer, err := c.key(t.Peer)
			if err != nil {
				return err
			}
			for _, comp := range t.Components {
				j, err := componentIndex(sk, comp.Alg)
				if err != nil {
					return err
				}
				z, err := nikeComponents[comp.Alg].DH(sk.Keys[j], peer.Public.Keys[j])
				if err != nil {
					return fmt.Errorf("component 0x%04x: %w", comp.Alg, err)
				}
				if err := expectEq(fmt.Sprintf("Z[0x%04x]", comp.Alg), z, hx(comp.Z)); err != nil {
					return err
				}
			}
			for _, dir := range [][2]*PrivateKey{{sk, peer}, {peer, sk}} {
				s, err := NIKE(dir[0], dir[1].Public)
				if err != nil {
					return err
				}
				if err := expectEq("shared", s, hx(t.Shared)); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return nil
}

func (c *vecChecker) bundle() error {
	var v struct {
		Cases []struct {
			Name, File  string
			Now         int64
			Valid       bool
			Fingerprint string
			UserID      string `json:"user_id"`
			Mutations   []vecMutation
		}
	}
	if err := c.loadJSON("bundle", &v); err != nil {
		return err
	}
	for _, t := range v.Cases {
		c.check("bundle", t.Name, func() error {
			b, err := c.readFile(t.File)
			if err != nil {
				return err
			}
			bd, err := ParseBundle(applyMutations(b, t.Mutations), time.Unix(t.Now, 0))
			if err := expectValid(t.Valid, err); err != nil {
				return err
			}
			if t.Valid {
				if err := expectEq("fingerprint", bd.Fingerprint(), hx(t.Fingerprint)); err != nil {
					return err
				}
				if bd.UserID != t.UserID {
					return fmt.Errorf("user id %q, want %q", bd.UserID, t.UserID)
				}
			}
			return nil
		})
	}
	return nil
}

func (c *vecChecker) protect() error {
	var v struct {
		Cases []struct {
			Name, File, Passphrase string
			TestMode               bool   `json:"test_mode"`
			PlaintextFile          string `json:"plaintext_file"`
			Error                  bool
		}
	}
	if err := c.loadJSON("protect", &v); err != nil {
		return err
	}
	for _, t := range v.Cases {
		c.check("protect", t.Name, func() error {
			b, err := c.readFile(t.File)
			if err != nil {
				return err
			}
			pt, _, err := Unprotect(b, hx(t.Passphrase), t.TestMode)
			if t.Error {
				if err == nil {
					return errors.New("expected an error")
				}
				return nil
			}
			if err != nil {
				return err
			}
			want, err := c.readFile(t.PlaintextFile)
			if err != nil {
				return err
			}
			if err := expectEq("private key", pt, want); err != nil {
				return err
			}
			_, err = ParsePrivateKey(pt)
			return err
		})
	}
	return nil
}

// ---------------------------------------------------------------------------
// hs.json: replay the receiving side of each message (vectors/README.md).

type vecTrace struct {
	After string `json:"after"`
	Ck    string `json:"ck"`
	H     string `json:"h"`
}

func compareTrace(got []vecTrace, want []vecTrace) error {
	if len(got) != len(want) {
		return fmt.Errorf("trace has %d MixKey steps, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].After != want[i].After {
			return fmt.Errorf("trace step %d is %q, want %q", i, got[i].After, want[i].After)
		}
		if err := expectEq("ck after "+want[i].After, hx(got[i].Ck), hx(want[i].Ck)); err != nil {
			return err
		}
		if err := expectEq("h after "+want[i].After, hx(got[i].H), hx(want[i].H)); err != nil {
			return err
		}
	}
	return nil
}

func (s *hsState) clone() hsState {
	return hsState{ck: append([]byte{}, s.ck...), h: append([]byte{}, s.h...)}
}

func (c *vecChecker) hs() error {
	var v struct {
		Prologue  string
		Now       int64
		Initiator struct {
			Bundle     string
			SigKey     string `json:"sig_key"`
			NikeKey    string `json:"nike_key"`
			EphNikeKey string `json:"eph_nike_key"`
			EphKEMKey  string `json:"eph_kem_key"`
		}
		Responder struct {
			Bundle     string
			SigKey     string `json:"sig_key"`
			KEMKey     string `json:"kem_key"`
			NikeKey    string `json:"nike_key"`
			EphNikeKey string `json:"eph_nike_key"`
		}
		Msg1File string     `json:"msg1_file"`
		Msg2File string     `json:"msg2_file"`
		Trace12  []vecTrace `json:"trace_msg1_msg2"`
		Variants []struct {
			Name      string
			Msg3File  string     `json:"msg3_file"`
			Trace     []vecTrace `json:"trace"`
			HFinal    string     `json:"h_final"`
			SessionID string     `json:"session_id"`
			KI2R      string     `json:"k_i2r"`
			KR2I      string     `json:"k_r2i"`
		}
		Transport struct {
			Variant string
			Records []struct {
				Dir     string
				Final   int
				Payload string
				Record  string
			}
		}
	}
	if err := c.loadJSON("hs", &v); err != nil {
		return err
	}
	now := time.Unix(v.Now, 0)
	clock := func() time.Time { return now }
	var (
		bundleI, bundleR      *Bundle
		sigI, nikeI, eI, ekI  *PrivateKey
		sigR, kemR, nikeR, eR *PrivateKey
		msg1, msg2            []byte
		stAfter1, stAfter2    hsState
		ok1, ok2              bool
	)
	load := func() error {
		var err error
		rb := func(rel string) (*Bundle, error) {
			b, err := c.readFile(rel)
			if err != nil {
				return nil, err
			}
			return ParseBundle(b, now)
		}
		if bundleI, err = rb(v.Initiator.Bundle); err != nil {
			return err
		}
		if bundleR, err = rb(v.Responder.Bundle); err != nil {
			return err
		}
		for _, p := range []struct {
			dst  **PrivateKey
			path string
		}{{&sigI, v.Initiator.SigKey}, {&nikeI, v.Initiator.NikeKey}, {&eI, v.Initiator.EphNikeKey},
			{&ekI, v.Initiator.EphKEMKey}, {&sigR, v.Responder.SigKey}, {&kemR, v.Responder.KEMKey},
			{&nikeR, v.Responder.NikeKey}, {&eR, v.Responder.EphNikeKey}} {
			if *p.dst, err = c.key(p.path); err != nil {
				return err
			}
		}
		if msg1, err = c.readFile(v.Msg1File); err != nil {
			return err
		}
		msg2, err = c.readFile(v.Msg2File)
		return err
	}
	if err := load(); err != nil {
		return err
	}
	prologue := hx(v.Prologue)

	// 1. Responder reads msg1.
	c.check("hs", "msg1", func() error {
		var tr []vecTrace
		re, err := NewResponder(ResponderConfig{SigSK: sigR, KemSK: kemR, NikeSK: nikeR, Bundle: bundleR, Prologue: prologue, Now: clock})
		if err != nil {
			return err
		}
		re.st.trace = func(a string, ck, h []byte) {
			tr = append(tr, vecTrace{a, hex.EncodeToString(ck), hex.EncodeToString(h)})
		}
		if err := re.ReadMessage1(msg1); err != nil {
			return err
		}
		if err := compareTrace(tr, v.Trace12[:2]); err != nil {
			return err
		}
		stAfter1, ok1 = re.st.clone(), true
		return nil
	})
	// 2. Initiator reads msg2 from that state with E_I and EK_I.
	c.check("hs", "msg2", func() error {
		if !ok1 {
			return errors.New("msg1 step failed")
		}
		var tr []vecTrace
		in, err := NewInitiator(InitiatorConfig{SigSK: sigI, NikeSK: nikeI, Bundle: bundleI, PeerBundle: bundleR, Prologue: prologue})
		if err != nil {
			return err
		}
		in.st = stAfter1.clone()
		in.st.trace = func(a string, ck, h []byte) {
			tr = append(tr, vecTrace{a, hex.EncodeToString(ck), hex.EncodeToString(h)})
		}
		in.eI, in.ekI, in.step = eI, ekI, 1
		if err := in.ReadMessage2(msg2); err != nil {
			return err
		}
		if err := compareTrace(tr, v.Trace12[2:]); err != nil {
			return err
		}
		stAfter2, ok2 = in.st.clone(), true
		return nil
	})
	// 3. Responder reads each msg3 variant.
	sessions := map[string]hsState{}
	for _, vr := range v.Variants {
		c.check("hs", "msg3-"+vr.Name, func() error {
			if !ok2 {
				return errors.New("msg2 step failed")
			}
			msg3, err := c.readFile(vr.Msg3File)
			if err != nil {
				return err
			}
			var tr []vecTrace
			re, err := NewResponder(ResponderConfig{SigSK: sigR, KemSK: kemR, NikeSK: nikeR, Bundle: bundleR, Prologue: prologue, Now: clock,
				LookupBundle: func(f []byte) ([]byte, error) {
					if bytes.Equal(f, bundleI.Fingerprint()) {
						return bundleI.Bytes(), nil
					}
					return nil, errors.New("unknown bundle fingerprint")
				}})
			if err != nil {
				return err
			}
			re.st = stAfter2.clone()
			re.st.trace = func(a string, ck, h []byte) {
				tr = append(tr, vecTrace{a, hex.EncodeToString(ck), hex.EncodeToString(h)})
			}
			re.eR, re.step = eR, 2
			sess, peer, err := re.ReadMessage3(msg3)
			if err != nil {
				return err
			}
			if !bytes.Equal(peer.Bytes(), bundleI.Bytes()) {
				return errors.New("peer bundle mismatch")
			}
			if err := compareTrace(tr, vr.Trace); err != nil {
				return err
			}
			if err := expectEq("h_final", re.st.h, hx(vr.HFinal)); err != nil {
				return err
			}
			if err := expectEq("session_id", sess.ID, hx(vr.SessionID)); err != nil {
				return err
			}
			if err := expectEq("k_i2r", sess.recv.key, hx(vr.KI2R)); err != nil {
				return err
			}
			if err := expectEq("k_r2i", sess.send.key, hx(vr.KR2I)); err != nil {
				return err
			}
			sessions[vr.Name] = re.st.clone()
			return nil
		})
	}
	// 4. Transport records.
	c.check("hs", "transport", func() error {
		st, ok := sessions[v.Transport.Variant]
		if !ok {
			return fmt.Errorf("variant %q not established", v.Transport.Variant)
		}
		resp := newSession(st, false) // receives i2r
		init := newSession(st, true)  // receives r2i
		for i, r := range v.Transport.Records {
			s := resp
			if r.Dir == "r2i" {
				s = init
			}
			p, fin, err := s.Open(hx(r.Record))
			if err != nil {
				return fmt.Errorf("record %d (%s): %w", i, r.Dir, err)
			}
			if fin != (r.Final == 1) {
				return fmt.Errorf("record %d final flag", i)
			}
			if err := expectEq(fmt.Sprintf("record %d payload", i), p, hx(r.Payload)); err != nil {
				return err
			}
		}
		return nil
	})
	return nil
}
