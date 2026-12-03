package u26

import (
	"bytes"
	"fmt"
	"testing"
)

func TestSigComponents(t *testing.T) {
	for _, id := range profiles[ProfileSigMax].ids {
		c := sigComponents[id]
		t.Run(fmt.Sprintf("%04x-%s", id, c.Name()), func(t *testing.T) {
			t.Parallel()
			pkSize, skSize, sigSize := c.Sizes()
			pk, sk, err := c.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			if len(pk) != pkSize || len(sk) != skSize {
				t.Fatalf("key sizes %d/%d, want %d/%d", len(pk), len(sk), pkSize, skSize)
			}
			if err := c.ValidatePublic(pk); err != nil {
				t.Fatal(err)
			}
			if err := c.ValidatePrivate(sk); err != nil {
				t.Fatal(err)
			}
			msg := []byte("U26 component test message")
			for i := 0; i < 2; i++ {
				sig, err := c.Sign(sk, msg)
				if err != nil {
					t.Fatal(err)
				}
				if len(sig) != sigSize {
					t.Fatalf("signature size %d, want %d", len(sig), sigSize)
				}
				if !c.Verify(pk, msg, sig) {
					t.Fatal("valid signature rejected")
				}
				if c.Verify(pk, append(msg, 0), sig) {
					t.Fatal("signature accepted for another message")
				}
				bad := append([]byte{}, sig...)
				bad[len(bad)/2] ^= 0x01
				if c.Verify(pk, msg, bad) {
					t.Fatal("tampered signature accepted")
				}
			}
			if c.ValidatePublic(pk[:len(pk)-1]) == nil {
				t.Fatal("truncated public key accepted")
			}
		})
	}
}

func TestKEMComponents(t *testing.T) {
	for _, id := range profiles[ProfileKEMMax].ids {
		c := kemComponents[id]
		t.Run(fmt.Sprintf("%04x-%s", id, c.Name()), func(t *testing.T) {
			t.Parallel()
			pkSize, skSize, ctSize, ssSize := c.Sizes()
			pk, sk, err := c.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			if len(pk) != pkSize || len(sk) != skSize {
				t.Fatalf("key sizes %d/%d, want %d/%d", len(pk), len(sk), pkSize, skSize)
			}
			if err := c.ValidatePublic(pk); err != nil {
				t.Fatal(err)
			}
			if err := c.ValidatePrivate(sk); err != nil {
				t.Fatal(err)
			}
			ct, ss, err := c.Encap(pk)
			if err != nil {
				t.Fatal(err)
			}
			if len(ct) != ctSize || len(ss) != ssSize {
				t.Fatalf("ct/ss sizes %d/%d, want %d/%d", len(ct), len(ss), ctSize, ssSize)
			}
			ss2, err := c.Decap(sk, ct)
			if err != nil || !bytes.Equal(ss, ss2) {
				t.Fatalf("decap mismatch (%v)", err)
			}
			bad := append([]byte{}, ct...)
			bad[len(bad)-1] ^= 0x01
			if ss3, err := c.Decap(sk, bad); err == nil && bytes.Equal(ss3, ss) {
				t.Fatal("tampered ciphertext decapsulated to the same secret")
			}
		})
	}
}

func TestNIKEComponentsClassical(t *testing.T) {
	for _, id := range profiles[ProfileNIKEMax].ids {
		if id == 0x2201 {
			continue // CSIDH: see csidh_test.go
		}
		c := nikeComponents[id]
		t.Run(fmt.Sprintf("%04x-%s", id, c.Name()), func(t *testing.T) {
			t.Parallel()
			pkA, skA, _ := c.GenerateKey()
			pkB, skB, _ := c.GenerateKey()
			for _, pk := range [][]byte{pkA, pkB} {
				if err := c.ValidatePublic(pk); err != nil {
					t.Fatal(err)
				}
			}
			z1, err1 := c.DH(skA, pkB)
			z2, err2 := c.DH(skB, pkA)
			if err1 != nil || err2 != nil || !bytes.Equal(z1, z2) {
				t.Fatalf("DH mismatch: %v %v", err1, err2)
			}
			_, _, zSize := c.Sizes()
			if len(z1) != zSize {
				t.Fatalf("Z size %d want %d", len(z1), zSize)
			}
			bad := append([]byte{}, pkA...)
			bad[len(bad)-1] ^= 0x01
			if id == 0x2101 { // a flipped bit may still be a subgroup element; use y ≥ p instead
				for k := range bad {
					bad[k] = 0xFF
				}
			}
			if id != 0x2104 && id != 0x2105 && c.ValidatePublic(bad) == nil {
				t.Fatal("corrupted public key accepted")
			}
		})
	}
}

// RSA validation rules (§10.6) and the RSA-KEM range check (§6.1).
func TestRSAValidation(t *testing.T) {
	pk, sk, err := rsaGenerate()
	if err != nil {
		t.Fatal(err)
	}
	even := append([]byte{}, pk...)
	even[511] &^= 1
	if _, err := rsaParsePublic(even); err == nil {
		t.Fatal("even modulus accepted")
	}
	short := append([]byte{0}, pk[1:]...)
	if _, err := rsaParsePublic(short); err == nil {
		t.Fatal("short modulus accepted")
	}
	swapped := cat(sk[256:], sk[:256])
	if _, err := rsaParsePrivate(swapped); err == nil {
		t.Fatal("p < q accepted")
	}
	one := make([]byte, 512)
	one[511] = 1
	if _, err := (rsaKEM{}).Decap(sk, one); err == nil {
		t.Fatal("RSA-KEM accepted c = 1")
	}
}
