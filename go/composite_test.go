package u26

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestKeySerialization(t *testing.T) {
	I, _ := fixtures(t)
	for _, sk := range []*PrivateKey{I.sig, I.kem, I.nike} {
		pk2, err := ParsePublicKey(sk.Public.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pk2.Bytes(), sk.Public.Bytes()) || len(pk2.Fingerprint()) != 192 {
			t.Fatal("public key round trip")
		}
		sk2, err := ParsePrivateKey(sk.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sk2.Bytes(), sk.Bytes()) {
			t.Fatal("private key round trip")
		}
		if _, err := ParsePublicKey(append(append([]byte{}, sk.Public.Bytes()...), 0)); err == nil {
			t.Fatal("trailing byte accepted")
		}
		if len(DisplayKeyID(sk.Public.Fingerprint())) != 32 {
			t.Fatal("display key id")
		}
	}
	if err := I.kem.CheckConsistency(); err != nil {
		t.Fatal(err)
	}
	if err := I.sig.CheckConsistency(); err != nil {
		t.Fatal(err)
	}
}

func TestCompositeSignature(t *testing.T) {
	I, R := fixtures(t)
	msg := []byte("composite signature test")
	ctx := []byte("test-ctx")
	sig, err := Sign(I.sig, msg, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(I.sig.Public, msg, ctx, sig); err != nil {
		t.Fatal(err)
	}
	if Verify(I.sig.Public, msg, []byte("other"), sig) == nil {
		t.Fatal("wrong ctx accepted")
	}
	if Verify(I.sig.Public, append(msg, '!'), ctx, sig) == nil {
		t.Fatal("wrong message accepted")
	}
	if Verify(R.sig.Public, msg, ctx, sig) == nil {
		t.Fatal("wrong key accepted")
	}
	if Verify(I.sig.Public, msg, ctx, append(append([]byte{}, sig...), 0)) == nil {
		t.Fatal("trailing byte accepted")
	}
	s, err := ParseSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	// Tamper with individual components: every one must cause rejection (AND rule).
	off := 6 + 2 + 192 + 64 + 2
	for i := range s.IDs {
		compOff := off + 2 + 4
		if i == 0 || i == 8 || i == len(s.IDs)-1 || i == 11 {
			bad := append([]byte{}, sig...)
			bad[compOff+len(s.Sigs[i])/2] ^= 0x80
			if err := Verify(I.sig.Public, msg, ctx, bad); err == nil {
				t.Fatalf("tampered component 0x%04x accepted", s.IDs[i])
			}
		}
		off = compOff + len(s.Sigs[i])
	}
	// Stripping a component (subset) is rejected structurally.
	stripped := cat(sig[:6+2+192+64], u16(uint16(len(s.IDs)-1)), sig[6+2+192+64+2+2+4+len(s.Sigs[0]):])
	if Verify(I.sig.Public, msg, ctx, stripped) == nil {
		t.Fatal("stripped signature accepted")
	}
}

func TestCompositeKEM(t *testing.T) {
	_, R := fixtures(t)
	ct, ms, err := Encapsulate(R.kem.Public)
	if err != nil {
		t.Fatal(err)
	}
	ms2, err := Decapsulate(R.kem, ct)
	if err != nil || !bytes.Equal(ms, ms2) {
		t.Fatal("composite KEM mismatch")
	}
	// A corrupted component ciphertext gives implicit rejection, not an error.
	bad := append([]byte{}, ct...)
	bad[len(bad)-10] ^= 1
	ms3, err := Decapsulate(R.kem, bad)
	if err != nil || bytes.Equal(ms3, ms) {
		t.Fatal("implicit rejection failed")
	}
	if _, err := Decapsulate(R.kem, ct[:len(ct)-1]); err == nil {
		t.Fatal("structurally invalid ciphertext accepted")
	}
}

func TestEncrypt(t *testing.T) {
	I, R := fixtures(t)
	anon, err := GenerateKey(ProfileKEMMax)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := GenerateKey(ProfileKEMMax)
	if err != nil {
		t.Fatal(err)
	}
	rcpts := []Recipient{{Key: R.kem.Public}, {Key: I.kem.Public}, {Key: anon.Public, Anonymous: true}}
	aad := []byte("associated data")
	opts := &EncryptOptions{ChunkSize: 1 << 16}
	sizes := []int{0, 1, 1 << 16, 5*(1<<15) + 7}
	for _, n := range sizes {
		m := rng(n)
		ct, err := Encrypt(rcpts, m, aad, opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, sk := range []*PrivateKey{R.kem, I.kem, anon} {
			pt, err := Decrypt(sk, ct, aad)
			if err != nil || !bytes.Equal(pt, m) {
				t.Fatalf("size %d: decrypt failed: %v", n, err)
			}
		}
		if _, err := Decrypt(stranger, ct, aad); err == nil {
			t.Fatal("non-recipient decrypted")
		}
		if _, err := Decrypt(R.kem, ct, []byte("other aad")); !errors.Is(err, ErrAuth) {
			t.Fatalf("wrong aad: %v", err)
		}
		h, _ := ParseEncHeader(ct)
		// Truncation: drop the final record entirely (or cut it short).
		if n > 1<<16 {
			lastRec := 1 + 4 + (n % (1 << 16)) + 96
			if _, err := Decrypt(R.kem, ct[:len(ct)-lastRec], aad); err == nil {
				t.Fatal("stream without final chunk accepted")
			}
		}
		if _, err := Decrypt(R.kem, ct[:len(ct)-1], aad); err == nil {
			t.Fatal("truncated stream accepted")
		}
		if _, err := Decrypt(R.kem, append(append([]byte{}, ct...), 0), aad); err == nil {
			t.Fatal("data after final chunk accepted")
		}
		bad := append([]byte{}, ct...)
		bad[h.headerLen+10] ^= 1
		if _, err := Decrypt(R.kem, bad, aad); err == nil {
			t.Fatal("tampered chunk accepted")
		}
	}
	// Signed and encrypted.
	sc, err := SignEncrypt(I.sig, rcpts, []byte("signed secret"), aad, nil)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := DecryptVerify(anon, I.sig.Public, sc, aad)
	if err != nil || string(pt) != "signed secret" {
		t.Fatalf("signcrypt: %v", err)
	}
	if _, err := DecryptVerify(R.kem, R.sig.Public, sc, aad); err == nil {
		t.Fatal("signcrypt verified with the wrong signer")
	}
}

func TestNIKEComposite(t *testing.T) {
	I, R := fixtures(t)
	a, err := NIKE(I.nike, R.nike.Public)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NIKE(R.nike, I.nike.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) || len(a) != 64 {
		t.Fatal("NIKE disagreement")
	}
	if _, err := NIKE(I.nike, R.kem.Public); err == nil {
		t.Fatal("NIKE with a KEM key")
	}
}

func TestBundle(t *testing.T) {
	I, _ := fixtures(t)
	now := time.Now()
	b, err := ParseBundle(I.bundle.Bytes(), now)
	if err != nil {
		t.Fatal(err)
	}
	if b.UserID != "initiator@example" || !bytes.Equal(b.Fingerprint(), I.bundle.Fingerprint()) {
		t.Fatal("bundle round trip")
	}
	if _, err := ParseBundle(I.bundle.Bytes(), now.Add(48*time.Hour)); err == nil {
		t.Fatal("expired bundle accepted")
	}
	if _, err := ParseBundle(I.bundle.Bytes(), now.Add(-time.Hour)); err == nil {
		t.Fatal("future bundle accepted")
	}
	bad := append([]byte{}, I.bundle.Bytes()...)
	// flip a byte of the user id
	idx := bytes.Index(bad, []byte("initiator@example"))
	bad[idx] ^= 0x20
	if _, err := ParseBundle(bad, now); err == nil {
		t.Fatal("tampered bundle accepted")
	}
	if _, err := NewBundle(I.sig, I.kem.Public, I.kem.Public, 0, 0, "x"); err == nil {
		t.Fatal("bundle with wrong key roles accepted")
	}
}

func TestProtectedKey(t *testing.T) {
	I, _ := fixtures(t)
	low := ProtectParams{ArgonMemKiB: 64, ArgonTime: 1, ArgonThreads: 1, ScryptLogN: 4, ScryptR: 8, ScryptP: 1}
	if _, err := Protect(I.nike.Bytes(), []byte("pw"), low, false); err == nil {
		t.Fatal("low parameters accepted outside test mode")
	}
	blob, err := Protect(I.nike.Bytes(), []byte("correct horse"), low, true)
	if err != nil {
		t.Fatal(err)
	}
	pt, params, err := Unprotect(blob, []byte("correct horse"), true)
	if err != nil || !bytes.Equal(pt, I.nike.Bytes()) || params != low {
		t.Fatalf("unprotect: %v", err)
	}
	if _, _, err := Unprotect(blob, []byte("wrong"), true); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if _, _, err := Unprotect(blob, []byte("correct horse"), false); err == nil {
		t.Fatal("low parameters accepted when decrypting outside test mode")
	}
}

func runHandshake(t *testing.T, I, R *party, byFpr bool) {
	cache := map[string][]byte{string(I.bundle.Fingerprint()): I.bundle.Bytes()}
	ini, err := NewInitiator(InitiatorConfig{SigSK: I.sig, NikeSK: I.nike, Bundle: I.bundle, PeerBundle: R.bundle,
		Prologue: []byte("test prologue"), SendBundleFingerprint: byFpr})
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewResponder(ResponderConfig{SigSK: R.sig, KemSK: R.kem, NikeSK: R.nike, Bundle: R.bundle,
		Prologue: []byte("test prologue"),
		LookupBundle: func(f []byte) ([]byte, error) {
			if b, ok := cache[string(f)]; ok {
				return b, nil
			}
			return nil, errors.New("unknown bundle")
		}})
	if err != nil {
		t.Fatal(err)
	}
	m1, err := ini.WriteMessage1()
	if err != nil {
		t.Fatal(err)
	}
	if err := res.ReadMessage1(m1); err != nil {
		t.Fatal(err)
	}
	m2, err := res.WriteMessage2()
	if err != nil {
		t.Fatal(err)
	}
	if err := ini.ReadMessage2(m2); err != nil {
		t.Fatal(err)
	}
	m3, si, err := ini.WriteMessage3()
	if err != nil {
		t.Fatal(err)
	}
	sr, peer, err := res.ReadMessage3(m3)
	if err != nil {
		t.Fatal(err)
	}
	if peer.UserID != I.bundle.UserID || !bytes.Equal(si.ID, sr.ID) {
		t.Fatal("session mismatch")
	}
	t.Logf("handshake sizes: m1=%d m2=%d m3=%d", len(m1), len(m2), len(m3))

	// Transport both directions.
	for i := 0; i < 3; i++ {
		rec, _ := si.Seal([]byte("ping"), false)
		p, fin, err := sr.Open(rec)
		if err != nil || string(p) != "ping" || fin {
			t.Fatal("i2r record")
		}
		rec, _ = sr.Seal([]byte("pong"), false)
		p, _, err = si.Open(rec)
		if err != nil || string(p) != "pong" {
			t.Fatal("r2i record")
		}
	}
	// Tampered and replayed records are rejected.
	rec, _ := si.Seal([]byte("x"), false)
	bad := append([]byte{}, rec...)
	bad[5] ^= 1
	if _, _, err := sr.Open(bad); err == nil {
		t.Fatal("tampered record accepted")
	}
	if _, _, err := sr.Open(rec); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sr.Open(rec); err == nil {
		t.Fatal("replayed record accepted")
	}
	// Rekey both sides of i2r.
	si.forceRekey(true)
	sr.forceRekey(false)
	rec, _ = si.Seal([]byte("after rekey"), true)
	if p, fin, err := sr.Open(rec); err != nil || !fin || string(p) != "after rekey" {
		t.Fatal("rekeyed final record")
	}
	if _, err := si.Seal([]byte("more"), false); err == nil {
		t.Fatal("send after final")
	}
}

func TestHandshake(t *testing.T) {
	I, R := fixtures(t)
	t.Run("full-bundle", func(t *testing.T) { t.Parallel(); runHandshake(t, I, R, false) })
	t.Run("bundle-fingerprint", func(t *testing.T) {
		if testing.Short() {
			t.Skip("second handshake skipped in -short mode")
		}
		t.Parallel()
		runHandshake(t, I, R, true)
	})
}

func TestHandshakeRejectsWrongPeer(t *testing.T) {
	I, R := fixtures(t)
	// I believes R's bundle is I's own: R cannot decapsulate/authenticate, so I must fail at message 2.
	ini, _ := NewInitiator(InitiatorConfig{SigSK: I.sig, NikeSK: I.nike, Bundle: I.bundle, PeerBundle: I.bundle})
	res, _ := NewResponder(ResponderConfig{SigSK: R.sig, KemSK: R.kem, NikeSK: R.nike, Bundle: R.bundle})
	if testing.Short() {
		t.Skip("slow")
	}
	m1, err := ini.WriteMessage1()
	if err != nil {
		t.Fatal(err)
	}
	if err := res.ReadMessage1(m1); err == nil {
		// R's transcript already differs (different fpr(Bundle_R)); message 2 must not verify.
		m2, err := res.WriteMessage2()
		if err != nil {
			t.Fatal(err)
		}
		if ini.ReadMessage2(m2) == nil {
			t.Fatal("initiator accepted the wrong responder")
		}
	}
}

// Deterministic rekeying (§7.3): after index 2^20−1 both sides switch keys.
func TestTransportRekey(t *testing.T) {
	st := hsState{ck: rng(64), h: rng(192)}
	a, b := newSession(st, true), newSession(st, false)
	a.send.i, b.recv.i = RekeyInterval-1, RekeyInterval-1
	old := append([]byte{}, a.send.key...)
	rec, _ := a.Seal([]byte("last before rekey"), false)
	if _, _, err := b.Open(rec); err != nil {
		t.Fatal(err)
	}
	if a.send.i != 0 || b.recv.i != 0 || bytes.Equal(a.send.key, old) || !bytes.Equal(a.send.key, tkdfs(old, "U26-HS-v1 rekey", 256)) {
		t.Fatal("no rekey after index 2^20-1")
	}
	rec, _ = a.Seal([]byte("first after rekey"), true)
	if p, fin, err := b.Open(rec); err != nil || !fin || string(p) != "first after rekey" {
		t.Fatal("record after rekey")
	}
}
