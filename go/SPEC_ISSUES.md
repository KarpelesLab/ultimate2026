# SPEC_ISSUES — findings from the independent Go implementation

Spec: `SPEC.md` draft v0.2. Each entry gives the section, the quoted text, the problem, and what
`go/` does. Entries are ordered by how likely they are to break interoperability.

## Resolution status (after the coordinator's SPEC.md amendment)

All the issues below were resolved in the amended SPEC.md, and `go/` now follows the resolutions:

- #1 Streebog: the digest is the conventional byte string (`1b54d01a…` for M1), unreversed. `Streebog512()` returns gogost's output.
- #2 CSIDH sk: the 7 unused bits MUST be zero. #13: up to 32 random points, then reject. #8: **no** output check for CSIDH (A = 0 is allowed).
- #3 signcrypt, #6 Bernstein-curve keys (length only), #7 private-key ranges (SM2 d ∈ [1, n−2] for sig and ECDH), #10 bundle rules,
  #11 decryption candidates, #12 exact lengths, and #16: adopted as written below.
- #4 chunking: an encryptor MUST NOT emit an empty final chunk unless the plaintext is empty. Decryptors accept both forms.
- #5: an sk column was added to §3.2.
- #9 rekey: deterministic. After record index 2^20−1 is sealed or opened, that direction rekeys. No time trigger. Implemented in `Session` (`RekeyInterval`).
- #11: `kem_profile` MUST be 0x0002 (U26-KEM-EPH is refused in U26-ENC).
- #14: per-parameter minimum and maximum for protected keys. Values above the maximum are always refused. Values below the minimum are refused unless test mode is on.
- §6.1 (new): an FFDH result in {0, 1, p−1} is an error.

The original reports follow, unchanged.

## 1. §5.4 Streebog byte order: prose and check value contradict each other (interop-breaking)

> "the digest as the byte string an implementation like OpenSSL's gost-engine or gogost returns. Check: for … M1 …
> the digest is `486f64c1…1a1ad0541b`."

gogost (v5.14.1, `gost34112012512.New().Sum`) returns `1b54d01a4af5b9d5…c1646f48` for M1, the byte reversal of the
check value. gogost's own test suite expects `1b54d01a…` for the forward message bytes `"0123…012"`, and so does the
widely quoted gost-engine output. `486f64c1…` is RFC 6986's way of printing the digest as a number (least significant
byte first in the conventional byte string). So "what gogost returns" and "the check value" cannot both be true.

This matters for the GOST signature (0x0108): `e = OS2IP(reverse(h)) mod q`.
- If h is the conventional digest (`1b54…`), then e is exactly the GOST R 34.10-2012 / gost-engine digest-to-integer
  mapping, and signatures interoperate with gogost/gost-engine `SignDigest(reverse(h))`.
- If h is the check value (`486f…`), then e = OS2IP(conventional digest), which is *not* the GOST convention.

**Chosen:** follow the explicit check value. `Streebog512()` returns reverse(gogost output), so
`Streebog512(M1) = 486f64c1…`, and e = OS2IP(reverse(that)). The choice is isolated in `Streebog512`
(`comp_sig.go`), so it can be flipped once the reference vectors settle it.
**Suggested fix:** change the check value to `1b54d01a…` (then the §5.2 formula is the standard GOST one), or keep
`486f…` and remove the reference to gogost/gost-engine output.

## 2. §3.6 CSIDH private key: "top three bits" does not match 417 exponents

> "e ∈ {−1, +1}^417, encoded in 53 bytes … The top three bits of the last byte MUST be zero."

53 bytes hold 424 bits, and bits 0…416 are used, so the last byte uses only bit 0 and has **seven** unused bits
(417…423), not three. (Three unused bits would mean 421 exponents.)

**Chosen:** all seven unused bits MUST be zero (`sk[52] & 0xFE == 0`). This follows principle 6 (one valid
encoding). Key generation always clears them.

## 3. §6.4 Signed-and-encrypted: "sorted recipient fingerprints" is undefined with anonymous recipients

> "sign `THash(sorted recipient fingerprints) || plaintext` with `ctx = "U26-signcrypt-v1"`"

- An anonymous recipient's fingerprint is not in the message, so a recipient cannot recompute the sorted list unless
  the fingerprints are taken *as they appear in the entries*.
- The sort order and how the list is serialized (plain concatenation? `bytes()`? count prefix?) are not stated.
- Duplicates are not addressed.

**Chosen:** take the `recipient_fpr` fields exactly as they appear in the RecipientEntries (192 zero bytes for an
anonymous entry), keep duplicates, sort them lexicographically by bytes, concatenate them with no prefixes, and apply
THash. The signature is checked against the signer's key supplied by the caller.

## 4. §6.4 Chunking when the plaintext length is a positive multiple of `chunk_size`

> "Every non-final chunk MUST hold exactly `chunk_size` plaintext bytes. The final chunk holds 0 to `chunk_size` bytes."

For `len(m) = k·chunk_size` (k ≥ 1), both "k chunks with the last marked final" and "k full chunks plus an empty final
chunk" are valid. Encryption output is randomized, so this does not break vectors, but the split should be fixed.

**Chosen:** the encryptor does not emit an empty trailing chunk; the last full chunk is final. The decryptor
accepts both forms.

## 5. §3.2 KEM private-key encodings and sizes are not listed

Table §3.2 gives pk/ct/ss but no sk column, and §4.3 covers only classical keys.
**Chosen:** DH-KEM private keys use the DH encodings of §4.3 (same as the NIKE table §3.3). RSA-KEM uses the RSA
encoding. ML-KEM uses the 64-byte seed (§3.5). Post-quantum components use the pinned library formats:
FrodoKEM-1344-SHAKE 43088, NTRU-HPS-4096-821 1590, sntrup1277 3059, HQC-5 **32** (liboqs 0.17.0-rc1 stores a seed),
BIKE-L5 16494, Classic-McEliece-8192128 14120. Suggest adding an sk column.

## 6. §10.6 no validation rule for X25519, X448, Ed25519, Ed448 public keys

The table covers RSA, Weierstrass EC, BLS, FFDH, CSIDH, ML-KEM and "other post-quantum" keys, but not the
Bernstein curves. Principle 6 ("Parsers MUST reject anything else") suggests rejecting non-canonical X25519 u-coordinates
(≥ p, or the top bit set), while RFC 7748 says to accept and mask them.

**Chosen:** length check only. X25519 and X448 accept any 32 or 56 bytes (RFC 7748 behaviour; low-order points are caught by
the all-zero-output rule). Ed25519 and Ed448 keys that do not decode fail every verification. Negative test vectors in
this area could therefore disagree between implementations. Please pin a rule.

## 7. §4.3 and §10.6 private-key ranges are not stated

**Chosen:** ECDSA and ECDH scalars d ∈ [1, n−1] (P-521, brainpoolP512r1, GOST, BIP-340). For SM2 the libraries
enforce GB/T 32918.1's d ∈ [1, n−2], so d = n−1 is rejected. BLS sk ∈ [1, r−1]. RSA: p > q, both prime, n exactly
4096 bits. ffdhe8192: 1 ≤ x < 2^1024 (as stated). Suggest stating these explicitly, especially the SM2 `n−2` bound.

## 8. §7.1 "error on identity or all-zero output" applied to CSIDH

The comment in `NIKE()` covers all components. For CSIDH an all-zero Z means the shared curve is E_0 (A = 0).
**Chosen:** treat this as an error, as written, for every component including CSIDH. It cannot happen with honest
keys. Clarify whether this is intended.

## 9. §7.3 Rekeying has no synchronisation rule

> "Implementations SHOULD rekey every 2^20 records or every hour, whichever comes first … The record index restarts at 0"

Both peers must rekey at the same record. The spec has no in-band signal for it, and the time-based trigger is not
synchronised between peers.
**Chosen:** expose `Session.RekeySend`/`RekeyRecv` and leave the trigger to the application. Suggest a deterministic
rule, for example "after every 2^20 records only", or a flag bit in the record.

## 10. §8.1 Bundle details left open

- "a small allowance for clock skew": **chosen 300 s** (`ClockSkew`).
- The bundle's key profiles are not stated. **Chosen:** require SigPK = U26-SIG-MAX, KemPK = U26-KEM-MAX (U26-KEM-EPH is
  "used only inside U26-HS"), NikePK = U26-NIKE-MAX.
- "All component keys in the bundle MUST be distinct key material": how to check this is not stated. **Chosen:** reject
  if any two component public keys in the bundle are byte-identical.
- `user_id_utf8`: **chosen** to reject invalid UTF-8.
- Expiry: "in the past" is taken as `expires_unix < now` (a bundle is still valid during the second it expires).

## 11. §6.4 Decryption candidate list

> "Candidate entries are the one whose `recipient_fpr` equals `fpr(PK)`, followed by any anonymous entries"

Several entries may carry the same fingerprint. **Chosen:** all matching entries in order, then all anonymous
entries in order. Also unspecified: whether `kem_profile` may be U26-KEM-EPH (0x0004). **Chosen:** any KEM profile is
accepted, but all recipients of one message must share it.

## 12. §5.3 Component signature lengths

Not stated: whether a component signature may be shorter than the table size (liboqs reports a *maximum* length).
All pinned implementations produced exactly the table sizes in testing. **Chosen:** require the exact table length when
parsing (principle 6).

## 13. §3.6 CSIDH validation is probabilistic, with no retry bound

Algorithm 3 can end inconclusive when a random point's order is too small. The number of retries is unspecified.
**Chosen:** up to 32 random points, then reject. The early "not supersingular" exit happens as soon as some leaf has
[ℓ_i]·[(p+1)/ℓ_i]P ≠ O.

## 14. §8.2 Protected-key parameter bounds

- `argon2_p` is a u32, but common Argon2 APIs (golang.org/x/crypto/argon2) take at most 255 lanes.
  **Chosen:** reject p > 255.
- There are no upper bounds, so a hostile file can request huge memory or time (DoS). Suggest maxima.
- "Parameters below these MUST be refused": **chosen** to compare each parameter separately (any single one below its
  minimum causes refusal).

## 15. §4.2 Private-key consistency check

The SHOULD check (sign-and-verify / encap-decap per component) costs seconds (SLH-DSA-256s, CSIDH), so `go/` runs it
only on request (`PrivateKey.CheckConsistency`), not on every load.

## 16. Minor or editorial

- §2.7 does not say that a `final` byte other than 0 or 1 MUST be rejected. `go/` rejects it.
- §4.1 implies, but does not state, that the header type must match the profile's role (SIG→0x01/0x02,
  KEM→0x03/0x04, NIKE→0x09/0x0A). `go/` enforces it.
- §7.3 implies, but does not state, that `E_I.pk`/`E_R.pk` must be U26-NIKE-MAX and `EK_I.pk` U26-KEM-EPH. `go/` enforces it.
- §7.3 does not give a maximum record length for transport. TStream allows at most 2^24 bytes per index, and `go/` refuses larger records.
