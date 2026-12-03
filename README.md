# ultimate2026

Post-quantum keys are already tens of kilobytes, and nobody knows which assumption will survive.
ultimate2026 therefore puts every serious public-key primitive of 2026 into one composite scheme.

- **U26-SIG**: 17 signature schemes (RSA-4096, P-521, Brainpool, Ed448, Ed25519, secp256k1, SM2, GOST, BLS,
  ML-DSA, FN-DSA, HAWK, SLH-DSA, FAEST, MAYO, CROSS, SQIsign). All of them must verify.
- **U26-ENC**: 15 KEMs (RSA-KEM, ffdhe8192, six ECDH curves, ML-KEM, FrodoKEM, NTRU, NTRU Prime, HQC, BIKE,
  Classic McEliece), combined into one shared secret. Payloads use a cascade of AES-256, Camellia-256 and
  XChaCha20 with three MACs.
- **U26-DH**: a static non-interactive key agreement (7 DH groups plus CSIDH-4096) and a three-message
  handshake that layers ephemeral DH, an ephemeral KEM, a static KEM, static DH and composite signatures.

| | Public key | Per use |
|---|---|---|
| Signature | ≈ 13.9 KB | ≈ 84.5 KB per signature |
| Encryption | ≈ 1.40 MB | ≈ 48.6 KB per recipient |
| Key agreement | ≈ 2.1 KB | ≈ 1.8 MB per handshake |

See [SPEC.md](SPEC.md). Status: draft 0.1, not peer reviewed, no reference implementation yet.
