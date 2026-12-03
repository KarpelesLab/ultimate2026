# u26: Rust implementation of ultimate2026 (on purecrypto)

This is the third implementation of [SPEC.md](../SPEC.md) (draft v0.2), after `python/` and `go/`. All cryptography
comes from **purecrypto** (pure Rust, no foreign code), pinned to git rev
`0dc0fd657254bfd653d9704631104c9bd2ffd1c3` (pushed master). The only U26-specific crypto code is the combiners and CSIDH-4096,
which purecrypto lacks.

**Status:** see [COMPAT.md](COMPAT.md).

- All 46 components are implemented. purecrypto now has UOV, SNOVA, QR-UOV, MQOM and SDitH.
- **BIKE-L5 mismatches** the pinned liboqs version: purecrypto implements spec v5.2, liboqs 0.17.0-rc1 implements
  v5.1. As a result, KEM-MAX ciphertexts do not interoperate with the Python and Go implementations.
- Everything else is byte compatible with the official vectors.

## Layout

| Path | Contents |
|---|---|
| `src/sym.rs` | §2: THash, KMAC256, TKDF, TMAC, TStream, DEM records |
| `src/components/` | §3: uniform `SigComponent` / `KemComponent` / `NikeComponent` traits and the registry (`classical.rs`, `pq.rs`, `ffdh.rs`). Placeholders for unsupported components remain available (none is used at the current pin). |
| `src/components/csidh.rs`, `csidh_field.rs` | §3.6: CSIDH-4096. Group action, supersingularity validation, a DP-optimised evaluation strategy. Field arithmetic is purecrypto's `MontModulus<64>`, or a portable 32-bit-limb backend on wasm32. |
| `src/keys.rs` | §4: composite keys, fingerprints, canonical parsing |
| `src/sig.rs`, `kem.rs`, `enc.rs`, `nike.rs` | §5, §6, §7.1 |
| `src/hs.rs` | §7.2–§7.3: U26-HS state, step-wise initiator and responder, transport with deterministic rekeying |
| `src/bundle.rs`, `protect.rs` | §8 |
| `src/wasm.rs` | wasm-bindgen API (feature `wasm`) |
| `src/main.rs` | the `u26` binary: docs/cli.md, plus `u26 vectors` and `u26 components` |
| `src/vectors/` | the official vector checker. It is shared by `u26 vectors` and the wasm build (`run_vectors`), so the JS CLI prints identical output. |
| `wasm/build.sh`, `wasm/smoke.cjs` | wasm packaging and a Node smoke test |
| `examples/` | interop diagnostics used for COMPAT.md (`diag_kem`, `diag_vectors`, `emit_components`, `emit_keys`) |

The library target is named `ultimate2026`, so that `ultimate2026.wasm` does not collide with the `u26` binary on
wasm32. The package and the binary are named `u26`.

## Build, test, check the vectors

```sh
cd rust
cargo build --release                       # library + the `u26` binary (target/release/u26)
cargo test                                  # fast tests (~40 s)
cargo test --release -- --ignored           # slow tests: CSIDH, NIKE-MAX, handshake, rekey, official vectors
./target/release/u26 vectors ../vectors     # official vectors: one PASS/FAIL/SKIP line per check
./target/release/u26 vectors ../vectors keys   # extra: every vector private key loads and matches its public key
./target/release/u26 components             # which components this build supports
```

`.cargo/config.toml` keeps `target/` inside `rust/`, and it fetches the git dependency with the git CLI.

### Official vector results

`u26 vectors ../vectors` reports **219 passed, 19 failed, 0 skipped** and exits 1.

- **FAIL (19):** exactly the checks that decapsulate a BIKE-L5 ciphertext produced by liboqs (COMPAT.md):
  - `component-kem/BIKE-L5` with the valid ciphertext. The implicit-rejection vector passes.
  - All 6 `kem/*` cases.
  - The 7 successful-decryption `enc/*` cases.
  - All 5 `hs/*` steps. The first handshake trace entry (`es`, pure NIKE including CSIDH) matches, and
    `static-kem` does not.

  `examples/diag_vectors.rs` replays `enc.json` and `hs.json` with the BIKE shared secrets computed by liboqs (via
  the Python reference, see COMPAT.md). All 26 checks then pass: every handshake trace entry, `h_final`, the
  session id, the traffic keys and the five transport records.
- **PASS:**
  - manifest
  - all primitives: THash, KMAC256, TKDF, TMAC, TStream, DEM, Streebog, both constants, the CSIDH group action,
    both SQALE exponent vectors and the 6 CSIDH validation cases
  - all component vectors except BIKE (valid) and the 5 missing signature schemes
  - NIKE, including CSIDH-4096
  - protected keys
  - the enc error cases

  Note that the enc error cases currently pass vacuously, because decryption already fails at the wrap tag
  (SPEC_ISSUES.md #6).

The ignored test `official_vectors_only_fail_where_purecrypto_mismatches` asserts that every FAIL is BIKE-related.

## The `u26` command

It implements [docs/cli.md](../docs/cli.md) (impl name `rust`):

- `keygen`, `pubkey`, `fingerprint`
- `sign`, `verify`
- `kem-encaps`, `kem-decaps`
- `encrypt`, `decrypt`, `signcrypt`, `decrypt-verify`
- `nike`
- `bundle-create`, `bundle-verify`
- `protect`, `unprotect`
- `hs-initiate`, `hs-respond` (stdio framing, JSON report)

Exit codes are 0, 1 (a cryptographic check failed), 2 (usage or malformed input) and 3 (unsupported component,
which the interop harness counts as a skip). Exit 3 is reserved for a component the build cannot run; with the current purecrypto pin, no command
uses it. Unknown options exit 2.

### X.509 and PEM (docs/x509.md; not part of the interop contract yet)

| Command | Effect |
|---|---|
| `u26 x509-selfsign <sig.key> <subject> <out> [--days N] [--ca] [--now T] [--pem]` | Self-signed certificate for a U26-SIG-MAX key (a root CA with `--ca`). `subject` is RFC 4514, e.g. `"CN=Root,O=Example,C=FR"`. |
| `u26 x509-issue <ca.key> <ca.crt> <subject.pub> <subject> <out> [--days N] [--ca] [--san a,b] [--now T] [--pem]` | Certificate for any U26 SIG/KEM/NIKE public key. keyUsage follows the key type. SAN entries are DNS names, emails (`@`), URIs (`://`) or IP addresses. |
| `u26 csr-create <key> <subject> <out> [--signing-key sig.key] [--pem]` | PKCS#10 CSR. A SIG key signs itself. A KEM or NIKE key needs `--signing-key` (carried in `id-u26-at-signing-key`). |
| `u26 x509-from-csr <ca.key> <ca.crt> <csr> <out> [--days N] [--now T] [--pem]` | Verifies the CSR, then issues a certificate for it. |
| `u26 x509-show <cert\|csr\|crl>` | Prints a JSON description of any certificate, CSR or CRL, U26 or not. |
| `u26 x509-verify <cert\|csr\|crl> [--issuer crt] [--now T]` | Exit 0 if valid. Exit 1 with the reason (`expired`, `issuer name mismatch`, `signature invalid: …`, `unsupported algorithm (…)`) otherwise. |
| `u26 pem <in> <out> [--label L]` | Binary to PEM (the label comes from the U26 header or the X.509 kind), or PEM to binary (the label is checked). |

Every command (and every key argument of the docs/cli.md commands) accepts objects as raw binary or as PEM.

Implementation: `src/x509.rs`.
- DER encoding and decoding use purecrypto's `der` module.
- OIDs are encoded in u26 itself, because purecrypto's OID helpers take 64-bit arcs, and the UUID arc of `id-u26` is 128-bit.
- U26 signatures use U26-SIG with the per-structure context (`"U26-X509-v1 certificate"`, `"… csr"`, `"… crl"`).
- Every other signature algorithm is verified through purecrypto's `x509::AnyPublicKey::verify`. That covers RSA PKCS#1/PSS, ECDSA, EdDSA, ML-DSA and SLH-DSA.

## WebAssembly

The JavaScript package built on this lives in `../js/` (npm `ultimate2026`). See `js/README.md` for loading it
in browsers.


```sh
cargo build --target wasm32-unknown-unknown --features wasm --release   # succeeds (lib + bin)
./wasm/build.sh web        # or nodejs / bundler: wasm-bindgen 0.2.121 → target/pkg-<target>/
node wasm/smoke.cjs        # after ./wasm/build.sh nodejs
U26_SMOKE_CSIDH=1 node wasm/smoke.cjs   # also checks nike.json in wasm (~100 s)
```

- **Size:** `ultimate2026_bg.wasm` is **4.4 MB** (4,390,541 bytes after wasm-bindgen, no wasm-opt).
- **Stack:** `.cargo/config.toml` gives wasm32 a 16 MiB stack, because MAYO-5, BIKE and SQIsign need large stack
  frames.
- **Randomness:** with the `wasm` feature the library draws randomness from `crypto.getRandomValues`, through
  wasm-bindgen.
- **The `purecrypto` import:** purecrypto's own wasm `OsRng` (used internally, e.g. for RSA blinding) imports
  `purecrypto.random_get` from the host. `wasm/build.sh` patches the generated glue to serve that import from
  `getRandomValues` on the module memory, so the package needs nothing extra.
- **No clock:** the library reads no clock. Bundle and handshake APIs take `now` (Unix seconds).

The API:

- `components()` returns a JSON list of `{id, name, role, supported}`.
- Keys and hashing: `keygen(kind)`, `pubkey`, `fingerprint`.
- Signatures: `sign(sk, msg, ctx)`, `verify(pk, msg, sig, ctx)`.
- KEM: `kem_encaps(pk)` returns `{ct, ms}`; `kem_decaps`.
- Encryption: build a `new Recipients()` with `.add(pk, anonymous)`, then call
  `encrypt(recipients, msg, aad, chunkSize)` or `signcrypt(senderSk, recipients, msg, aad)`. Decrypt with
  `decrypt(sk, data, aad)` or `decrypt_verify(sk, senderPk, data, aad)`.
- Key agreement: `nike_agree(sk, peerPk)`.
- Bundles: `bundle_create(sigSk, kemPk, nikePk, userId, created, expires)`, `bundle_verify(bundle, now)`.
- Protected keys: `protect_key(sk, pass, testParams)`, `unprotect_key(blob, pass, testMode)`.
- Handshake, step-wise: `new HsInitiator(ownBundle, sigSk, nikeSk, peerBundle, prologue, now)` with
  `.writeMsg1()`, `.readMsg2(m)`, `.writeMsg3(cached)`, then `.seal(p, final)` and `.open(rec)`, plus
  `.lastFinal`, `.sessionId` and `.transcriptHash`. `new HsResponder(ownBundle, sigSk, kemSk, nikeSk, prologue, now)`
  has `.addKnownBundle(b)`, `.readMsg1(m)`, `.writeMsg2()`, `.readMsg3(m)` (which returns the peer user id), then
  `.seal` and `.open`.

Errors are thrown as JS `Error`s.

## Performance (x86-64, release)

| Operation | Native | wasm (Node 26) |
|---|---|---|
| CSIDH-4096 group action, 417 primes (keygen / NIKE) | ≈ 23 s ¹ | ≈ 85 s ¹ |
| CSIDH-4096 public-key validation | ≈ 0.9 s | ≈ 5 s |
| KEM-MAX encaps / decaps | ≈ 0.4 s / 0.15 s | ≈ 2.5 s / 0.7 s |
| `u26 vectors` (full) | ≈ 2 min | — |

¹ Scaled from the product count: the constant-time action costs 1.7× the earlier variable-time one, which measured
13–14 s natively and 50 s in wasm. Not yet re-measured on this machine.

The KEM-MAX encapsulation cost is dominated by the ffdhe8192 subgroup check (y^q) and RSA.

CSIDH uses classic Vélu isogenies with an optimal (DP) evaluation strategy. One 4096-bit Montgomery product costs
about 3 µs natively and 18 µs in wasm. A full constant-time action costs about 8.2 M products: 2.3 M computing the
isogenies, 4.1 M pushing the curve and twist points through them, and 1.8 M in ladders. The variable-time action it
replaced needed 4.8 M, because it pushed one point and handled each sign in its own round.
The next step for speed is √élu (Bernstein–De Feo–Leroux–Smith) for the large ℓ, which would give roughly a 3×
speedup.

## Constant time

What is constant time comes from purecrypto.

- **Constant time (per purecrypto's documentation):**
  - Symmetric primitives: SHA-2, SHA-3, BLAKE3, KMAC, HMAC, table-free AES and Camellia, ChaCha20.
  - Every private-key operation of ML-KEM, ML-DSA, SLH-DSA, FAEST, MAYO, CROSS, FrodoKEM, NTRU, NTRU Prime, HQC,
    BIKE and Classic McEliece.
  - Falcon signing.
  - ECDSA, ECDH, EdDSA, X25519/X448, BIP-340, SM2, GOST and BLS scalar multiplications.
  - RSA private operations (blinded CRT with a fault check).
  - The ffdhe8192 private exponentiation: `pow_bits`, a fixed 1024-bit window ladder.
- **Constant time in u26:**
  - TMAC, wrap-tag and key-confirmation comparisons use a constant-time 96-byte compare.
  - The RSA private exponent `d` is derived with `inv_mod_ct_boxed`.
  - Composite decapsulation always runs every component. Its only explicit errors are structural (public).
  - **CSIDH-4096** (u26 code, `src/components/csidh.rs`). Every prime gets exactly one isogeny, and only its direction
    depends on the key. Each round samples a point on the curve and one on the twist, and a constant-time swap picks
    the kernel generator (the dummy-free two-point method of Cervantes-Vázquez et al., 2019). The evaluation
    strategy depends only on which primes remain, and the only branch on a point is "the kernel generator is at
    infinity". That has probability 1/ℓ for either sign, so retries reveal only randomness. Both field backends
    (purecrypto's `MontModulus` natively, the 32-bit one in wasm) reduce and swap through masks.
  - SQIsign key generation and signing: the quaternion layer is variable time in purecrypto, as in the reference.
  - Falcon key generation and key import.
  - RSA key generation, and the primality check on RSA key load.
  - The BIKE key conversion: it scans the secret `h0`/`h1` bit positions to build the liboqs `wlist`.
  - Public-key validation and every verification step (they handle public data only).

Like the other two implementations, this is reference-quality code. Do not use it to protect real data.
