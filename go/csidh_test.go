package u26

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

func TestCSIDHParameters(t *testing.T) {
	if csidhP.BitLen() != 4095 || new(big.Int).Mod(csidhP, big.NewInt(8)).Int64() != 3 {
		t.Fatal("p is not a 4095-bit integer ≡ 3 (mod 8)")
	}
	if !csidhP.ProbablyPrime(4) {
		t.Fatal("p is not prime")
	}
	if csidhL[0] != 3 || csidhL[len(csidhL)-1] != 2897 {
		t.Fatal("prime list endpoints")
	}
	for _, l := range csidhL {
		if l == 1151 {
			t.Fatal("1151 present")
		}
	}
}

func TestCSIDHValidation(t *testing.T) {
	if _, err := csidhValidatePublic(make([]byte, 512)); err != nil {
		t.Fatalf("E_0 rejected: %v", err)
	}
	for i := 0; i < 3; i++ {
		A := randFp()
		if _, err := csidhValidatePublic(i2osp(A, 512)); err == nil {
			t.Fatal("random A accepted")
		}
	}
	if _, err := csidhValidatePublic(i2osp(big.NewInt(2), 512)); err == nil {
		t.Fatal("A = 2 accepted")
	}
	if _, err := csidhValidatePublic(i2osp(csidhP, 512)); err == nil {
		t.Fatal("A = p accepted")
	}
	sk := make([]byte, 53)
	sk[52] = 0x02
	if _, err := csidhParsePrivate(sk); err == nil {
		t.Fatal("private key with unused bit set accepted")
	}
}

// [+1,…,+1] then [−1,…,−1] returns to E_0 (A = 0).
func TestCSIDHInverse(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	e := make([]int8, csidhN)
	for i := range e {
		e[i] = 1
	}
	A := csidhAction(big.NewInt(0), e)
	if !csidhSupersingular(A) {
		t.Fatal("action output not supersingular")
	}
	for i := range e {
		e[i] = -1
	}
	if B := csidhAction(A, e); B.Sign() != 0 {
		t.Fatalf("round trip gave A = %x…", B.Bytes()[:8])
	}
}

// Commutativity: [a]([b]E_0) = [b]([a]E_0), using the fixture NIKE keys' CSIDH components.
func TestCSIDHCommutativity(t *testing.T) {
	I, R := fixtures(t)
	last := len(I.nike.IDs) - 1
	if I.nike.IDs[last] != 0x2201 {
		t.Fatal("CSIDH is not the last NIKE component")
	}
	z := make([][]byte, 2)
	parallel(2, func(i int) error {
		if i == 0 {
			z[0], _ = csidhDH(I.nike.Keys[last], R.nike.Public.Keys[last])
		} else {
			z[1], _ = csidhDH(R.nike.Keys[last], I.nike.Public.Keys[last])
		}
		return nil
	})
	if z[0] == nil || !bytes.Equal(z[0], z[1]) {
		t.Fatal("CSIDH shared values differ")
	}
	if _, err := csidhValidatePublic(z[0]); err != nil {
		t.Fatalf("shared curve not valid: %v", err)
	}
}

// SQALE reference-code KATs from ../vectors/sqale_kat.json (independent C implementation).
func TestCSIDHSQALEKAT(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	raw, err := os.ReadFile("../vectors/sqale_kat.json")
	if err != nil {
		t.Skip("sqale_kat.json not available")
	}
	var kat struct {
		Vectors []struct {
			Name      string `json:"name"`
			AIn       string `json:"A_in"`
			Exponents string `json:"exponents"`
			AOutHex   string `json:"A_out_hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &kat); err != nil {
		t.Fatal(err)
	}
	for _, v := range kat.Vectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			e := make([]int8, csidhN)
			switch v.Exponents {
			case "+1 for i<221, 0 otherwise":
				for i := 0; i < 221; i++ {
					e[i] = 1
				}
			case "+1 if i%3==0 else -1 for i<221, 0 otherwise":
				for i := 0; i < 221; i++ {
					e[i] = -1
					if i%3 == 0 {
						e[i] = 1
					}
				}
			default:
				t.Skipf("unknown exponent rule %q", v.Exponents)
			}
			A, ok := new(big.Int).SetString(v.AIn, 16)
			if !ok {
				t.Fatal("A_in")
			}
			want, _ := new(big.Int).SetString(v.AOutHex, 16)
			if got := csidhAction(A, e); got.Cmp(want) != 0 {
				t.Fatalf("got %x…", got.Bytes()[:16])
			}
		})
	}
}
