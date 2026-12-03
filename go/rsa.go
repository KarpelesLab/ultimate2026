package u26

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"math/big"
)

// RSA-4096 helpers shared by RSA-PSS (0x0101) and RSA-KEM (0x1101), with the
// §4.3 encodings: pk = I2OSP(n, 512); sk = I2OSP(p, 256) || I2OSP(q, 256), p > q;
// d = e⁻¹ mod lcm(p−1, q−1); e = 65537.

const rsaE = 65537

var bigE = big.NewInt(rsaE)

// smallPrimes are the primes below 2^16 used by the §10.6 trial-division check.
var smallPrimes = func() []uint64 {
	const lim = 1 << 16
	sieve := make([]bool, lim)
	var ps []uint64
	for i := 2; i < lim; i++ {
		if !sieve[i] {
			ps = append(ps, uint64(i))
			for j := i * i; j < lim; j += i {
				sieve[j] = true
			}
		}
	}
	return ps
}()

func rsaGenerate() ([]byte, []byte, error) {
	for {
		k, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, nil, err
		}
		if k.E != rsaE || len(k.Primes) != 2 || k.N.BitLen() != 4096 {
			continue
		}
		p, q := k.Primes[0], k.Primes[1]
		if p.Cmp(q) < 0 {
			p, q = q, p
		}
		if p.BitLen() > 2048 || q.BitLen() > 2048 {
			continue
		}
		return i2osp(k.N, 512), cat(i2osp(p, 256), i2osp(q, 256)), nil
	}
}

// rsaParsePublic applies the §10.6 RSA checks: exactly 4096 bits, odd, no prime factor below 2^16.
func rsaParsePublic(pk []byte) (*rsa.PublicKey, error) {
	if len(pk) != 512 {
		return nil, fmt.Errorf("%w: RSA public key length", ErrFormat)
	}
	n := os2ip(pk)
	if n.BitLen() != 4096 || n.Bit(0) == 0 {
		return nil, fmt.Errorf("%w: RSA modulus is not an odd 4096-bit integer", ErrFormat)
	}
	var m big.Int
	for _, sp := range smallPrimes {
		if m.Mod(n, new(big.Int).SetUint64(sp)).Sign() == 0 {
			return nil, fmt.Errorf("%w: RSA modulus has a small prime factor", ErrFormat)
		}
	}
	return &rsa.PublicKey{N: n, E: rsaE}, nil
}

func rsaParsePrivate(sk []byte) (*rsa.PrivateKey, error) {
	if len(sk) != 512 {
		return nil, fmt.Errorf("%w: RSA private key length", ErrFormat)
	}
	p, q := os2ip(sk[:256]), os2ip(sk[256:])
	if p.Cmp(q) <= 0 {
		return nil, fmt.Errorf("%w: RSA private key requires p > q", ErrFormat)
	}
	n := new(big.Int).Mul(p, q)
	if n.BitLen() != 4096 || !p.ProbablyPrime(20) || !q.ProbablyPrime(20) {
		return nil, fmt.Errorf("%w: RSA private key primes invalid", ErrFormat)
	}
	one := big.NewInt(1)
	p1 := new(big.Int).Sub(p, one)
	q1 := new(big.Int).Sub(q, one)
	g := new(big.Int).GCD(nil, nil, p1, q1)
	lcm := new(big.Int).Div(new(big.Int).Mul(p1, q1), g)
	d := new(big.Int).ModInverse(bigE, lcm)
	if d == nil {
		return nil, fmt.Errorf("%w: RSA e not invertible", ErrFormat)
	}
	k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: rsaE}, D: d, Primes: []*big.Int{p, q}}
	k.Precompute()
	if err := k.Validate(); err != nil {
		return nil, fmt.Errorf("%w: RSA private key: %v", ErrFormat, err)
	}
	return k, nil
}

func rsaSignPSS(k *rsa.PrivateKey, digest []byte) ([]byte, error) {
	return rsa.SignPSS(rand.Reader, k, crypto.SHA512, digest, &rsa.PSSOptions{SaltLength: 64, Hash: crypto.SHA512})
}

func rsaVerifyPSS(k *rsa.PublicKey, digest, sig []byte) error {
	return rsa.VerifyPSS(k, crypto.SHA512, digest, sig, &rsa.PSSOptions{SaltLength: 64, Hash: crypto.SHA512})
}
