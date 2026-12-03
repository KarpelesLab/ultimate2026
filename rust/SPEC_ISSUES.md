# SPEC_ISSUES: findings from the Rust implementation

Spec: `SPEC.md` draft v0.2. The Go findings (`go/SPEC_ISSUES.md`) are already resolved in the spec and are not
repeated here. Entries are ordered by how much they affect interoperability.

## 1. §3.2 / §3.5 BIKE-L5: "v5.1" is pinned, and the available pure-Rust BIKE is v5.2

The registry pins BIKE-L5 to "v5.1" through liboqs 0.17.0-rc1, and the vectors confirm that liboqs uses
`e = H(m)`. Spec v5.2 (2024-10-10) changed this to `e = H(m, μ)`, where μ is the first 32 bytes of the public key.
The two versions are not wire compatible. purecrypto implements only v5.2, so the Rust implementation cannot
interoperate on any U26-KEM-MAX or U26-KEM-EPH ciphertext (see `COMPAT.md`).

The spec is unambiguous here; this entry is a heads-up rather than a defect. Pinning a superseded revision of a
moving candidate is fragile. If the pin moves to v5.2, it needs a new component ID under §3.5, and the vectors
change. The private-key format is also an implementation artefact: liboqs stores `wlist ‖ h0 ‖ h1 ‖ pk ‖ σ`
(16494 B), while the BIKE spec's KAT format is `h0 ‖ h1 ‖ σ` plus implementation extras. Consider pinning the
private-key encoding explicitly, for example as a seed, the way ML-KEM and HQC do.

## 2. §5.2 ECDSA nonce: deterministic RFC 6979 is neither "random" nor "hedged"

> "The nonce is random or hedged (RFC 6979 §3.6 with fresh additional data)."

purecrypto's boxed-curve ECDSA (P-521, brainpoolP512r1) offers only plain deterministic RFC 6979 nonces. Its
signatures are valid and interoperable. Read strictly, though, the SPEC forbids them. **Chosen:** use deterministic
RFC 6979 and flag it in `COMPAT.md`. Suggest saying "random, hedged or deterministic (RFC 6979)". A verifier cannot
tell the difference, and §1 principle 7 is already met for ECDSA by `R` being mixed into every `input_i`.

## 3. docs/cli.md: no exit code for "this implementation lacks a component" (resolved: exit 3)

The contract knows 0, 1 (a check failed) and 2 (usage or malformed input). An implementation that cannot run a
component, here the five signature schemes missing from purecrypto, is in neither case 1 nor case 2.
**Resolved:** docs/cli.md now reserves exit 3, which the harness counts as a skip, and `u26` uses it. Before
that it exited 2, with `u26: unsupported component 0x0208 (OV-V-pkc-skc): not available in purecrypto` on
stderr. The interop harness should treat this as "not run" rather than as "rejected". Suggest reserving exit 3 for
it.

## 4. §8.1 / §7.3 time source

Bundle validation needs `now`. A browser or WebAssembly build has no reliable clock inside the module.
**Chosen:** every validating API in the library takes `now` explicitly. The CLI supplies the system time, and the
wasm API takes `now` from JavaScript. This is not a spec defect, but §8.1 could say that `now` is an input.

## 5. Reference-implementation discrepancies found while cross-checking (not spec issues)

- `python/u26/components.py`: the P-521 group order constant in `P521 = _OpenSSLCurve(...)` is wrong. It has
  extra `F` digits and is a 529-bit number. Python uses it only for the `[1, q−1]` range check on `r` and `s`, so
  that check is too lax (OpenSSL still rejects out-of-range values, so there is no interop impact). The correct
  order is `0x01FF…FFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409` (521 bits).
- `python/u26/components.py` `EdDSA.check_pk` rejects Ed25519/Ed448 public keys that do not decode to a point.
  §10.6 (as amended) says "length only at import". A bundle carrying such a key would be rejected by Python and
  accepted by Go and Rust. This cannot happen with honest keys.

## 6. Vectors: negative cases that pass for the wrong reason

When an implementation cannot decapsulate a component correctly (here BIKE), the ENC error vectors
(`enc-wrong-aad`, `enc-final-flag-flip`, …) still "pass", because decryption fails earlier than intended.
`signcrypt-wrong-sender` likewise passes without the signature ever being checked. **Suggest** giving each error
vector an expected error *class* (`wrap`, `chunk-auth`, `structure`, `signature`). Checkers could then confirm
that the failure happened at the intended step. The Rust checker adds `-partial` checks that run the supported
part of each check (for example the handshake key schedule, or a composite signature's available components), and
it prints the error message of every failure.
