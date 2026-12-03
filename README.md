<p align="center"><img src="web/brand/logo.svg" alt="Padlocks nested inside padlocks: all the algorithms." width="520"></p>

# ultimate2026

ultimate2026 (U26) is a public-key scheme family with one rule: **as long as any one of the algorithms used remains
strong, the whole assembly survives.**

Nobody knows which assumption will survive, and post-quantum keys are already large. So U26 combines every serious
public-key primitive of 2026 into composite schemes. It also combines its hashes, KDFs, ciphers and MACs the same way.

- **U26-SIG**: 23 signature schemes, and **all** of them must verify.
  - Classical: RSA-4096, P-521, brainpoolP512r1, Ed448, Ed25519, BIP-340/secp256k1, SM2, GOST 2012-512, BLS12-381.
  - Post-quantum: ML-DSA-87, Falcon-1024, SLH-DSA (both SHAKE and SHA2), FAEST and FAEST-EM, MAYO, UOV, SNOVA, QR-UOV,
    MQOM, SDitH, CROSS, SQIsign.
- **U26-ENC**: 15 KEMs combined into one shared secret.
  - Classical: RSA-KEM, ffdhe8192, and DH on six curves.
  - Post-quantum: ML-KEM-1024, FrodoKEM-1344, NTRU-HPS-4096-821, sntrup1277, HQC-5, BIKE-L5, Classic McEliece 8192128.
  - Payloads are encrypted with an AES-256 + Camellia-256 + XChaCha20 cascade under three MACs.
- **U26-DH**: a static non-interactive key agreement over 7 DH groups plus CSIDH-4096, and a three-message
  handshake. The handshake layers ephemeral DH, an ephemeral KEM, a static KEM, static DH and composite signatures.

| | Public key | Per use |
|---|---|---|
| Signature | 518.7 KB | 164.2 KB per signature |
| Encryption | 1.40 MB | 48.6 KB per recipient |
| Key agreement | 2.1 KB | 2.55 MB per handshake (470 KB with a cached bundle) |

## Repository

| Path | Contents |
|---|---|
| [SPEC.md](SPEC.md) | The specification (draft 0.2) |
| [python/](python/) | Reference implementation |
| [go/](go/) | Second, independent implementation |
| [rust/](rust/) | Rust implementation on purecrypto, also compiled to WebAssembly |
| [vectors/](vectors/) | Official test vectors. Every implementation must pass them. |
| `web/` | The website, deployed to https://karpeleslab.github.io/ultimate2026/ |
| `js/` | WebAssembly build of the Rust implementation for browsers and Node |
| `docs/tls.md` | How TLS 1.3 would carry U26: key exchange group, KEM-based authentication, certificates |
| `docs/x509.md` | X.509 and PEM profile: OIDs, certificates, CSRs, PEM labels |
| `docs/ssh.md` | How SSH would use U26: key exchange with host authentication, user authentication, `authorized_keys` |
| `interop/` | Cross-implementation tests driven through the common `u26` CLI (`docs/cli.md`) |
| `scripts/build-deps.sh` | Builds the pinned native libraries: liboqs 0.17.0-rc1 and libntruprime |

Status: draft, not peer reviewed. The Python and Go implementations are not constant time. The Rust one is constant
time in its private-key operations, except SQIsign signing and some key generation and key loading paths (see
[rust/README.md](rust/README.md#constant-time)). Do not use any of them to protect real data yet.
