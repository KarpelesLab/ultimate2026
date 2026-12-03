# ultimate2026 — Specification

**Version:** 0.2 (draft) · **Date:** 2026-12-03 · **Status:** experimental, not peer reviewed.
The wire format is not stable until 1.0.

ultimate2026 ("U26") is a family of three public-key schemes built on one rule:

> **As long as any one of the algorithms used remains strong, the whole assembly survives.**

To get there, U26 combines every serious public-key primitive available in 2026, and it also combines several symmetric
primitives. No single primitive, hash function, cipher or MAC is a point of failure.

| Scheme | Purpose | Composition rule |
|---|---|---|
| **U26-SIG** | Digital signatures | **AND**: a signature is valid only if *every* component signature is valid. A forger must break all components. |
| **U26-ENC** (built on **U26-KEM**) | Public-key encryption | The shared secret is derived from *every* component KEM, so it stays secret while *any* component holds. |
| **U26-DH** | Key agreement: static non-interactive (**U26-NIKE**) and an authenticated handshake (**U26-HS**) | The shared secret is derived from *every* component DH and KEM, and both sides are authenticated with U26-SIG. |

Post-quantum public keys are already tens of kilobytes to megabytes, so U26 does not try to save bytes. It optimizes for
one thing: **not having to guess which assumption survives.**

The key words MUST, MUST NOT, SHOULD and MAY are to be read as in RFC 2119.

Changes since 0.1 are listed in Appendix C.

---

## 1. Design principles

1. **Any-one-survives.** Every combination step (signature AND-composition, KEM combiner, NIKE combiner, hash combiner,
   KDF combiner, cipher cascade, MAC concatenation, password-hash combination) is chosen so that the result is secure if
   **any one** of its inputs is secure. Adding one more independent, correctly implemented component never weakens the
   assembly, so U26 includes every one that is implemented and not known to be broken.
2. **Assumption diversity.** The post-quantum part covers:
   - lattices: module, NTRU, NTRU Prime and unstructured;
   - hash functions, separately for SHA-2 and SHA-3;
   - symmetric one-way functions: AES and Rijndael-256 Even–Mansour;
   - multivariate: UOV, MAYO, SNOVA, QR-UOV and plain MQ;
   - codes: Goppa, QC-MDPC, quasi-cyclic Hamming, syndrome decoding and restricted syndrome decoding;
   - isogenies: SQIsign and CSIDH.

   The classical part covers factoring, finite-field DL, pairings, and EC-DL on curves from **independent origins**:
   NIST, Brainpool, Bernstein (Curve25519/448), SECG Koblitz, China's SM2 and Russia's TC26.
3. **Symmetric diversity.**
   - Hashing combines SHA-2, SHA-3 and BLAKE3.
   - Key derivation XORs HKDF-SHA-512, KMAC256 and BLAKE3.
   - Encryption cascades AES-256, Camellia-256 and XChaCha20.
   - Authentication concatenates HMAC-SHA-512, KMAC256 and keyed BLAKE3.
4. **No downgrade, no subsets.** A profile fixes the exact component set. Implementations MUST NOT accept, produce or
   negotiate partial component sets. A different combination gets a new profile ID.
5. **Key separation.** Signing, KEM and NIKE keys are distinct key pairs. No component key is used in more than one role.
6. **Canonical encodings.** Every object has exactly one valid encoding. Parsers MUST reject anything else.
7. **Hedging everywhere.** Randomness is mixed with secret key material. Every component signature is checked before
   release, and every KEM rejects invalid ciphertexts implicitly.

---

## 2. Notation and shared building blocks

### 2.1 Encoding

- `u8`, `u16`, `u32`, `u64`: unsigned big-endian integers.
- `bytes(x)` = `u32(len(x)) || x`.
- `||` is concatenation, `⊕` is XOR of equal-length strings, and `x[a:b]` is the byte slice from `a` (inclusive) to `b` (exclusive).
- String literals are ASCII with no terminator. For example, `"U26"` is the three bytes `55 32 36`.
- `I2OSP(n, L)` and `OS2IP(x)` are the big-endian conversions between integers and fixed-length byte strings (RFC 8017).
- `rng(n)` returns `n` bytes from the operating system CSPRNG. Implementations SHOULD also mix in any independent
  entropy source they have, such as RDSEED or a hardware token, with
  `rng(n) = TKDF(os_random(64) || other_sources, "U26-rng-v1", n)`. That way no single entropy source is
  trusted alone.

### 2.2 THash: triple hash (collision-resistance combiner)

```
THash(x) = SHA-512(x) || SHA3-512(x) || BLAKE3(x, out = 64)        -- 192 bytes
```

A collision in THash requires a simultaneous collision in all three functions. The three come from unrelated designs:
Merkle–Damgård (SHA-2), sponge/Keccak (SHA-3) and ChaCha-based tree hashing (BLAKE3). THash is used wherever
**collision resistance** matters: fingerprints, transcripts and message digests.

### 2.3 KMAC256

KMAC256 is used exactly as defined in NIST SP 800-185:

```
KMAC256(K, X, L, S) = cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S)
```

`L` is in bits. Keys of any length are allowed, including the empty key.

### 2.4 TKDF: triple KDF (PRF combiner)

```
TKDF(ikm, label, L):                                  -- 1 ≤ L ≤ 16320
    A = HKDF-SHA-512(salt = "U26-TKDF-v1", ikm = ikm, info = label, length = L)        -- RFC 5869
    B = KMAC256(K = ikm, X = label, L = 8·L, S = "U26-TKDF-v1")
    C = BLAKE3-derive_key(context = "ultimate2026 2026-12-03 TKDF v1",
                          key_material = bytes(label) || ikm, out = L)
    return A ⊕ B ⊕ C
```

TKDF is used wherever **pseudorandomness** matters: combining shared secrets and deriving keys. §10.3 discusses this choice of combiner.

### 2.5 TMAC: triple MAC

```
TMAC(K, x):                       -- K = k_h (64) || k_k (32) || k_b (32), 128 bytes
    return HMAC-SHA-512(k_h, x)[0:32]
        || KMAC256(k_k, x, 256, "U26-TMAC-v1")
        || BLAKE3-keyed(k_b, x, out = 32)                           -- 96-byte tag
```

Verification recomputes all three tags and compares the full 96 bytes in constant time. A forger has to forge all three MACs.

### 2.6 TStream: cascade keystream

```
TStream(K, i, n):       -- K = ka(32) || kc(32) || kx(32) || iva(8) || ivc(8) || nx(16), 128 bytes; i = chunk index
    S1 = AES-256-CTR     (ka, initial counter block = iva || u32(i) || u32(0), n)
    S2 = Camellia-256-CTR(kc, initial counter block = ivc || u32(i) || u32(0), n)
    S3 = XChaCha20       (kx, nonce = nx || u64(i), initial block counter 0, n)
    return S1 ⊕ S2 ⊕ S3
```

The CTR counter blocks increment as 128-bit big-endian integers (the SP 800-38A standard incrementing function).
Camellia-256 follows RFC 3713, and XChaCha20 follows draft-irtf-cfrg-xchacha (HChaCha20 subkey, then ChaCha20 with a
96-bit nonce of `0x00000000 || nonce[16:24]`). The keys are independent, so the XOR is a secure stream cipher if
any one of the three ciphers is. `n` MUST be at most 2^24 bytes per chunk index.

### 2.7 DEM: chunked encrypt-then-MAC

All U26 symmetric payloads use this record layer.

```
DEMKeys(secret, label, binding) = TKDF(secret, label || binding, 256)
    → K_enc = [0:128] (TStream key), K_mac = [128:256] (TMAC key)

DEMSeal(K_enc, K_mac, binding, aad, i, final, p):          -- final ∈ {0, 1}
    c   = p ⊕ TStream(K_enc, i, len(p))
    tag = TMAC(K_mac, "U26-DEM-v1" || binding || THash(aad) || u32(i) || u8(final) || bytes(c))
    return u8(final) || bytes(c) || tag
```

`DEMOpen` rejects a `final` byte other than 0 or 1. It then recomputes the tag over the received fields and compares it in constant time. It MUST NOT release any plaintext
of a chunk before that chunk's tag verifies. A stream that ends without a chunk carrying `final = 1`, or that
continues after one, MUST be rejected. Chunk indices start at 0, increase by 1 and MUST NOT exceed 2^32 − 1. An
empty plaintext is a single final chunk of length 0.

---

## 3. Algorithm registry

All sizes are in bytes. Post-quantum components are defined by the specifications in §3.5. *Code font* gives the parameter-set label used by
liboqs, as a convenient cross-reference.

### 3.1 Signature components (profile `0x0001`, **U26-SIG-MAX**)

| ID | Component | Assumption | Standard | pk | sk | sig |
|---|---|---|---|---|---|---|
| 0x0101 | RSA-4096-PSS (SHA-512, MGF1-SHA-512, salt 64, e = 65537) | Factoring | RFC 8017 | 512 | 512 | 512 |
| 0x0102 | ECDSA P-521 / SHA-512 | ECDLP (NIST) | FIPS 186-5 | 133 | 66 | 132 |
| 0x0103 | ECDSA brainpoolP512r1 / SHA-512 | ECDLP (Brainpool) | RFC 5639 | 129 | 64 | 128 |
| 0x0104 | Ed448 (pure, empty context) | ECDLP (Curve448) | RFC 8032 | 57 | 57 | 114 |
| 0x0105 | Ed25519 (pure) | ECDLP (Curve25519) | RFC 8032 | 32 | 32 | 64 |
| 0x0106 | BIP-340 Schnorr / secp256k1 | ECDLP (SECG Koblitz) | BIP-340 | 32 | 32 | 64 |
| 0x0107 | SM2 / SM3 | ECDLP (SM2 curve) | GB/T 32918.2, ISO/IEC 14888-3 | 65 | 32 | 64 |
| 0x0108 | GOST R 34.10-2012 512, paramSetA / Streebog-512 | ECDLP (TC26 curve) | RFC 7091, RFC 7836 | 128 | 64 | 128 |
| 0x0109 | BLS12-381, min-pk, basic scheme | co-CDH (pairings) | draft-irtf-cfrg-bls-signature-05 | 48 | 32 | 96 |
| 0x0201 | ML-DSA-87 (pure, empty context) | Module-LWE/SIS | FIPS 204 | 2592 | 32 (seed ξ) | 4627 |
| 0x0202 | Falcon-1024, padded (*Falcon-padded-1024*) | NTRU lattices | Falcon r3 spec, pending FIPS 206 | 1793 | 2305 | 1280 |
| 0x0203 | SLH-DSA-SHAKE-256s (pure, empty ctx) (*SLH_DSA_PURE_SHAKE_256S*) | SHA-3/SHAKE | FIPS 205 | 64 | 128 | 29792 |
| 0x0204 | SLH-DSA-SHA2-256s (pure, empty ctx) (*SLH_DSA_PURE_SHA2_256S*) | SHA-2 | FIPS 205 | 64 | 128 | 29792 |
| 0x0205 | FAEST-256s (*FAEST-256S*) | AES-256 as OWF (VOLEitH) | NIST add'l sigs r3 | 48 | 48 | 16626 |
| 0x0206 | FAEST-EM-256s (*FAEST-EM-256S*) | Rijndael-256 Even–Mansour as OWF | NIST add'l sigs r3 | 64 | 64 | 14554 |
| 0x0207 | MAYO-5 (*MAYO-5*) | Whipped UOV | NIST add'l sigs r3 | 5554 | 40 | 964 |
| 0x0208 | UOV OV-V, compressed pk and sk (*OV-V-pkc-skc*) | UOV | NIST add'l sigs r3 | 446992 | 32 | 275 |
| 0x0209 | SNOVA V-K (*SNOVA_V_K*) | Non-commutative-ring UOV | NIST add'l sigs r3 | 1216 | 96 | 896 |
| 0x020A | QR-UOV 5q31L10 (*QRUOV-5q31L10-shake*) | Quotient-ring UOV | NIST add'l sigs r3 | 58516 | 32 | 807 |
| 0x020B | MQOM v3 cat-5 (*mqom3_cat5_gf2_shorter_ct*) | Plain MQ (MPCitH) | NIST add'l sigs r3 | 104 | 144 | 10836 |
| 0x020C | SDitH v3 L5 (*SDitH3-L5-gf2-short*) | Syndrome decoding (MPCitH) | NIST add'l sigs r3 | 132 | 275 | 15147 |
| 0x020D | CROSS-RSDP(G)-256-small (*cross-rsdpg-256-small*) | Restricted syndrome decoding | CROSS v2.2 (NIST r2) | 106 | 64 | 36454 |
| 0x020E | SQIsign level 5 (*SQIsign-p664-17*) | Supersingular isogenies (endomorphism ring) | NIST add'l sigs r3 | 169 | 549 | 406 |

**Composite public key ≈ 518.7 KB (UOV accounts for 86 % of it) · composite signature ≈ 164.2 KB.**

UOV, MAYO, SNOVA and QR-UOV share the oil-and-vinegar trapdoor, but each adds structure of its own. A structural attack
on one does not carry over to the others, while a break of plain UOV would break all four. UOV itself is therefore the
conservative anchor of the family, and the other three are extra coverage.

### 3.2 KEM components (profile `0x0002`, **U26-KEM-MAX**)

| ID | Component | Assumption | Standard | pk | sk | ct | ss |
|---|---|---|---|---|---|---|---|
| 0x1101 | RSA-4096-KEM (e = 65537) | Factoring (RSA) | ISO/IEC 18033-2, RFC 5990 | 512 | 512 | 512 | 512 |
| 0x1102 | DH-KEM ffdhe8192 | Finite-field DLP | RFC 7919 | 1024 | 128 | 1024 | 1024 |
| 0x1103 | DH-KEM P-521 | ECDLP (NIST) | SP 800-56A | 133 | 66 | 133 | 66 |
| 0x1104 | DH-KEM brainpoolP512r1 | ECDLP (Brainpool) | RFC 5639 | 129 | 64 | 129 | 64 |
| 0x1105 | DH-KEM X448 | ECDLP (Curve448) | RFC 7748 | 56 | 56 | 56 | 56 |
| 0x1106 | DH-KEM X25519 | ECDLP (Curve25519) | RFC 7748 | 32 | 32 | 32 | 32 |
| 0x1107 | DH-KEM SM2 curve | ECDLP (SM2) | GB/T 32918 | 65 | 32 | 65 | 32 |
| 0x1108 | DH-KEM GOST 512 paramSetA | ECDLP (TC26) | RFC 7836 | 128 | 64 | 128 | 64 |
| 0x1201 | ML-KEM-1024 | Module-LWE | FIPS 203 | 1568 | 64 (seed d‖z) | 1568 | 32 |
| 0x1202 | FrodoKEM-1344-SHAKE (salted) (*FrodoKEM-1344-SHAKE*) | Plain LWE | ISO 18033-2 proposal 2023 | 21520 | 43088 | 21696 | 32 |
| 0x1203 | NTRU-HPS-4096-821 (*NTRU-HPS-4096-821*) | NTRU | NTRU r3 spec | 1230 | 1590 | 1230 | 32 |
| 0x1204 | sntrup1277 | NTRU Prime | NTRU Prime r3 spec | 2067 | 3059 | 1847 | 32 |
| 0x1205 | HQC level 5 (*HQC-5*, v5.1.0) | Quasi-cyclic codes (Hamming) | NIST (selected 2025) | 7237 | 32 | 14421 | 32 |
| 0x1206 | BIKE-L5 (*BIKE-L5*, v5.1) | QC-MDPC codes | BIKE spec | 5122 | 16494 | 5154 | 32 |
| 0x1207 | Classic McEliece mceliece8192128 (*Classic-McEliece-8192128*) | Binary Goppa codes | Classic McEliece r4 spec | 1357824 | 14120 | 208 | 32 |

**Composite public key ≈ 1.40 MB (Classic McEliece accounts for 97 % of it) · composite ciphertext ≈ 48.3 KB.**

### 3.3 NIKE components (profile `0x0003`, **U26-NIKE-MAX**)

A non-interactive key agreement (NIKE) is a primitive where each party derives the same secret from its own private key
and the peer's public key, with no message exchange. Every classical DH group qualifies. **CSIDH is the only post-quantum
primitive with this property.** It is included at a size chosen for conservative quantum security.

| ID | Component | Assumption | pk | sk | Z |
|---|---|---|---|---|---|
| 0x2101 | ffdhe8192 | Finite-field DLP | 1024 | 128 | 1024 |
| 0x2102 | P-521 ECDH | ECDLP (NIST) | 133 | 66 | 66 |
| 0x2103 | brainpoolP512r1 ECDH | ECDLP (Brainpool) | 129 | 64 | 64 |
| 0x2104 | X448 | ECDLP (Curve448) | 56 | 56 | 56 |
| 0x2105 | X25519 | ECDLP (Curve25519) | 32 | 32 | 32 |
| 0x2106 | SM2-curve ECDH | ECDLP (SM2) | 65 | 32 | 32 |
| 0x2107 | GOST 512 paramSetA ECDH | ECDLP (TC26) | 128 | 64 | 64 |
| 0x2201 | CSIDH-4096 (§3.6) | Commutative isogeny group action | 512 | 53 | 512 |

**Composite NIKE public key ≈ 2.1 KB.**

### 3.4 Ephemeral KEM profile (`0x0004`, **U26-KEM-EPH**)

This profile is used only inside U26-HS. It is U26-KEM-MAX **without** RSA-4096-KEM (0x1101) and Classic McEliece (0x1207),
the two components whose key generation is too slow to run on every handshake: pk ≈ 40.3 KB, ct ≈ 47.5 KB. Both excluded
components still protect every handshake, because U26-HS also encapsulates to the responder's static U26-KEM-MAX key (§7.3).

### 3.5 Normative specifications

Each component is the algorithm defined by the document below, for the parameter set named in §3.1–§3.3. The
document defines the algorithm and its byte encodings: public key, private key, signature, ciphertext and shared
secret. U26 does not follow whatever a particular library happens to do. Where a scheme publishes known-answer tests
(KATs), its encodings are those of the KAT files of that version. U26 always uses the newest version that has
independent conforming implementations. Section 3.7 lists the implementations known to conform.

| ID | Component | Normative specification |
|---|---|---|
| 0x0201 | ML-DSA-87 | FIPS 204 (2024). Private key = the 32-byte seed ξ. |
| 0x0202 | Falcon-1024, padded encoding | Falcon specification v1.2 (2020), fixed-length padded signatures of 1280 bytes. FIPS 206 (FN-DSA) has not been published; when it is, it becomes a new U26 edition. |
| 0x0203, 0x0204 | SLH-DSA-SHAKE-256s, SLH-DSA-SHA2-256s | FIPS 205 (2024), pure variants |
| 0x0205, 0x0206 | FAEST-256s, FAEST-EM-256s | FAEST specification version 3 (NIST additional signatures, round 3) |
| 0x0207 | MAYO-5 | MAYO round 3 specification (NIST additional signatures, round 3). Not wire-compatible with round 2. |
| 0x0208 | UOV OV-V, pkc-skc | UOV round 3 specification |
| 0x0209 | SNOVA V-K | SNOVA specification version 3 (round 3) |
| 0x020A | QR-UOV 5q31L10 (SHAKE) | QR-UOV round 3 specification |
| 0x020B | MQOM cat-5 gf2-shorter (constant-time variant) | MQOM version 3 (round 3) |
| 0x020C | SDitH L5 gf2-short | SDitH version 3 (round 3) |
| 0x020D | CROSS-RSDP(G)-256-small | CROSS specification version 2.2 (round 2, final submission) |
| 0x020E | SQIsign NIST level V | SQIsign round 3 specification (parameter set over the 664-bit prime, labelled `SQIsign-p664-17` in liboqs) |
| 0x1201 | ML-KEM-1024 | FIPS 203 (2024). Private key = the 64-byte seed `d \|\| z`. |
| 0x1202 | FrodoKEM-1344-SHAKE (salted) | FrodoKEM ISO preliminary standardization proposal (2023-03-14) |
| 0x1203 | NTRU-HPS-4096-821 | NTRU NIST round 3 submission |
| 0x1204 | sntrup1277 | NTRU Prime NIST round 3 specification |
| 0x1205 | HQC-5 | HQC specification version 5.1.0 |
| 0x1206 | BIKE-L5 | BIKE specification version 5.1 (2022-10-10): `e = H(m)`. Version 5.2 (`e = H(m, μ)`) has no independent second implementation yet. Adopting it would make a new U26 edition. |
| 0x1207 | Classic McEliece mceliece8192128 | Classic McEliece NIST round 4 specification |
| 0x2201 | CSIDH-4096 | §3.6 of this document |
| classical | RSA, EC, EdDSA, BIP-340, SM2, GOST, BLS, FFDH | the standards cited in §3.1–§3.3, with the conventions of §4.3 and §5.2 |

### 3.7 Conforming implementations (informative)

| Implementation | Covers | Notes |
|---|---|---|
| liboqs, commit `7a3ace82dff5e2f70a70da49fa382eef4106c086` (tag 0.17.0-rc1) | 0x0202–0x020E, 0x1202, 0x1203, 0x1205–0x1207 | Classic McEliece must be enabled at build time |
| libntruprime-20260717 | 0x1204 | |
| purecrypto (Rust), the revision pinned in `rust/Cargo.toml` | all components except CSIDH, which `rust/` implements itself | See `rust/COMPAT.md` for status |
| pyca/cryptography (OpenSSL 3.5), Go standard library, CIRCL | ML-DSA, ML-KEM and the classical components | |

The official test vectors (§12) are the arbiter. An implementation conforms if it passes them.

### 3.6 CSIDH-4096 parameters

U26 uses the CSIDH-4096 prime of SQALE (Chávez-Saab, Chi-Domínguez, Jaques, Rodríguez-Henríquez, 2022). SQALE applies ±1 exponents to only the 221 smallest primes. U26 applies them to all 417, which gives a key space of 2^417, roughly doubles the cost of each group action, and leaves the quantum attack cost unchanged, since that depends on p.

- `L` = (ℓ_1, …, ℓ_417): the first 418 odd primes (3, 5, 7, …, 2897), **excluding 1151**, in ascending order.
- `p = 4 · ∏ ℓ_i − 1`. This is a 4095-bit prime with p ≡ 3 (mod 8).
- Base curve: E_0 : y² = x³ + x, the Montgomery coefficient A = 0.
- Private key: e ∈ {−1, +1}^417, encoded in 53 bytes. Bit `k` of the encoding (`(sk[k >> 3] >> (k & 7)) & 1`)
  is 1 if e_k = +1 and 0 if e_k = −1. Bits 417–423 (the seven high bits of the last byte) MUST be zero.
- Public key and shared value: the Montgomery coefficient A ∈ [0, p) of the resulting curve, encoded as `I2OSP(A, 512)`.
- The group action `[e] ⋆ E_A` is the standard CSIDH action, computed with any correct algorithm. The output is
  canonical. A positive exponent means an isogeny with kernel in E[ℓ_i] ∩ E(F_p), that is, generated by a point with
  x³ + Ax² + x a square. A negative exponent uses the twist.
- **Validation** of a received A: reject unless 0 ≤ A < p and A ≠ ±2. Then reject unless E_A is supersingular, using
  the CSIDH paper's Algorithm 3 order test: find a point whose order has a divisor greater than 4√p. A point
  for which some [ℓ_i]·[(p+1)/ℓ_i]P ≠ O proves that the curve is not supersingular. If 32 random points all end
  inconclusive, reject.
- The shared value of CSIDH has no further output check. A = 0 is a legitimate curve.

---

## 4. Common object format

Every serialized object starts with:

```
Header = "U26!" || u8(version = 0x01) || u8(type)
```

**The version byte is the U26 edition, and there is no negotiation.** U26 is one fixed construction: every component,
parameter set, encoding and combiner is part of the edition. An implementation supports exactly the editions it
implements, and it rejects any object carrying a version byte it does not implement. Changing anything at all
(upgrading a component to a new specification version, adding or removing a component, changing an encoding) defines
a new edition with a new version byte; editions are never mixed inside one object or one handshake. The profiles in
§3 are not options either. Each one is fixed by the object's role: signing, encryption, key agreement, or ephemeral
encryption inside U26-HS.

All drafts before 1.0 use version byte 0x01 and may change incompatibly. Version 1.0 freezes edition 0x01.

| type | Object |
|---|---|
| 0x01 | Signing public key |
| 0x02 | Signing private key |
| 0x03 | KEM public key |
| 0x04 | KEM private key |
| 0x05 | Signature |
| 0x06 | Encrypted message |
| 0x07 | Key bundle |
| 0x08 | Protected (passphrase-encrypted) private key |
| 0x09 | NIKE public key |
| 0x0A | NIKE private key |
| 0x0B | Handshake message |

### 4.1 Composite public key (types 0x01, 0x03, 0x09)

```
PublicKey = Header || u16(profile) || u16(n) || n × ( u16(alg_id) || bytes(pk_i) )
```

- Components MUST appear in strictly ascending `alg_id` order and MUST be exactly the profile's set.
- The object type MUST match the profile's role: SIG profiles use types 0x01/0x02, KEM profiles 0x03/0x04, and NIKE
  profiles 0x09/0x0A.
- Each `pk_i` uses the component's canonical encoding (§3, §4.3), and MUST pass that component's validation on import (§10.6).

**Fingerprint:** `fpr(X) = THash("U26-fpr-v1" || X)` for any serialized object `X`. It is 192 bytes.
**Display key ID** (for humans only, never for security decisions): `hex(SHA3-256(fpr)[0:16])`.

### 4.2 Composite private key (types 0x02, 0x04, 0x0A)

```
PrivateKey = Header || u16(profile) || bytes(PublicKey) || secret(64) || u16(n) || n × ( u16(alg_id) || bytes(sk_i) )
```

- `secret` is `rng(64)`. It hedges signing (§5.2) and keys implicit rejection (§6.3).
- `sk_i` uses the encoding in the §3 tables and §4.3.
- On load, implementations MUST check that the public key's profile matches and that the component lists agree. They
  SHOULD also check that every `sk_i` matches its `pk_i`, for example with a sign-and-verify or encapsulate-and-decapsulate
  round trip.

### 4.3 Canonical classical encodings

| Component | pk | sk | sig / ct / Z |
|---|---|---|---|
| RSA-4096 (sig and KEM) | `I2OSP(n, 512)`. n is exactly 4096 bits; e = 65537 is implied. | `I2OSP(p, 256) \|\| I2OSP(q, 256)` with p > q. d = e⁻¹ mod lcm(p−1, q−1). | `I2OSP(·, 512)` |
| ECDSA and ECDH on P-521, brainpoolP512r1 and SM2 | SEC1 uncompressed `0x04 \|\| X \|\| Y` | `I2OSP(d, field size)` | sig `r \|\| s`, ECDH Z = x-coordinate, each `I2OSP(·, field size)` |
| GOST 512 paramSetA | `I2OSP(X, 64) \|\| I2OSP(Y, 64)` (big-endian: U26's own convention) | `I2OSP(d, 64)` | sig `I2OSP(r, 64) \|\| I2OSP(s, 64)`, Z = `I2OSP(x, 64)` |
| Ed25519, Ed448, X25519, X448 | RFC 8032 / RFC 7748 | RFC 8032 / RFC 7748 private keys | RFC encodings |
| BIP-340 | 32-byte x-only | 32-byte secret | 64-byte signature |
| BLS12-381 | compressed G1 point (48) | `I2OSP(sk, 32)` | compressed G2 point (96) |
| ffdhe8192 | `I2OSP(y, 1024)` | `I2OSP(x, 128)`, 1 ≤ x < 2^1024 | `I2OSP(·, 1024)` |

**Curve parameters:** P-521 (FIPS 186-5), brainpoolP512r1 (RFC 5639), secp256k1 (SEC 2), SM2 (GB/T 32918.5,
"sm2p256v1"), GOST `id-tc26-gost-3410-12-512-paramSetA` (RFC 7836, cofactor 1).

---

## 5. U26-SIG: signatures

### 5.1 Message representative

Signatures are detached and the message can be streamed.

```
μ        = THash( "U26-SIG-v1 msg" || R || m )
M'       = "U26-SIG-v1" || u16(profile) || fpr(PK) || u8(len(ctx)) || ctx || R || μ
input_i  = "U26-SIG-v1/" || u16(alg_id_i) || M'
```

- `ctx` is an application context of 0–255 bytes. It is **not** stored in the signature: the verifier supplies the
  context it expects.
- `R` is a 64-byte per-signature randomizer, which gives randomized hashing (Halevi–Krawczyk).
- `fpr(PK)` binds every component signature to the whole composite key, which blocks stripping and key substitution.

### 5.2 Signing

```
Sign(SK, m, ctx):
    R = TKDF(SK.secret || rng(64), "U26-SIG-v1 randomizer", 64)
    compute μ, M'
    for each component i, in ascending alg_id order:
        σ_i = Sign_i(sk_i, input_i)
        if not Verify_i(pk_i, input_i, σ_i): retry Sign_i up to 3 times, else ABORT
    return Header(0x05) || u16(profile) || fpr(PK) || R || u16(n) || n × ( u16(alg_id_i) || bytes(σ_i) )
```

The sign-then-verify check is mandatory. On ABORT nothing is output.

| Component | How `input_i` is signed |
|---|---|
| RSA-PSS | RSASSA-PSS-SIGN(input_i): EMSA-PSS with SHA-512, MGF1-SHA-512 and a 64-byte random salt |
| ECDSA (P-521, brainpool) | ECDSA over SHA-512(input_i). The nonce is random, deterministic (RFC 6979) or hedged (RFC 6979 §3.6 with fresh additional data); hedged is RECOMMENDED. Verifiers cannot tell these apart, and the per-signature `R` already makes `input_i` unpredictable. |
| Ed448, Ed25519 | RFC 8032 pure mode. Ed448 uses an empty context. |
| BIP-340 | `msg32 = SHA-256(t \|\| t \|\| input_i)` with `t = SHA-256("U26-SIG-v1/BIP340")`. Then BIP-340 `Sign(sk, msg32, aux_rand = rng(32))`. |
| SM2 | GB/T 32918.2 with ID = `"ultimate2026"` (ENTL = 96). `Z_A = SM3(ENTL \|\| ID \|\| a \|\| b \|\| x_G \|\| y_G \|\| x_A \|\| y_A)`, `e = SM3(Z_A \|\| input_i)`. |
| GOST 2012-512 | `h = Streebog-512(input_i)` (§5.4), `e = OS2IP(reverse(h)) mod q`, and `e = 1` if that gives 0. Then the standard GOST signature: `C = kP`, `r = x_C mod q`, `s = (r·d + k·e) mod q`, with k random and r, s ≠ 0. |
| BLS | `CoreSign` with ciphersuite `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_` |
| ML-DSA-87 | FIPS 204 ML-DSA.Sign, pure, ctx = empty, hedged |
| SLH-DSA (both) | FIPS 205 slh_sign, pure, ctx = empty, randomized |
| liboqs components | `OQS_SIG_sign(input_i)` |

### 5.3 Verification

```
Verify(PK, m, ctx, Sig):
    parse Sig canonically; reject on missing or trailing bytes
    reject unless Sig.profile == PK.profile and Sig.fpr == fpr(PK)
    reject unless the component list equals PK's exactly (ids, order, count)
    compute μ, M' from Sig.R and the caller-supplied ctx
    for each i: reject unless Verify_i(pk_i, input_i, σ_i)
    return VALID
```

The rule is strict **AND**. There is no k-of-n mode, and implementations MUST NOT offer one. ECDSA, SM2 and GOST verifiers
MUST reject r or s outside [1, q−1]. Ed25519 and Ed448 verifiers MUST reject non-canonical S.

### 5.4 Streebog byte order

Streebog-512 (RFC 6986) is used with the conventional byte order of hash APIs, as used by gogost, OpenSSL's
gost-engine and gostcrypto: message bytes in order, and the digest as the byte string those APIs return. Check: for the
63-byte message `"012345678901234567890123456789012345678901234567890123456789012"` (M1 of RFC 6986), the digest is
`1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48`.
RFC 6986 prints the same value as the number `0x486f64c1…1a1ad0541b`. In other words, the digest byte string is
little-endian. That is why §5.2 computes `e = OS2IP(reverse(h))`: it gives exactly the GOST R 34.10-2012 integer α.

---

## 6. U26-KEM and U26-ENC: encryption

### 6.1 Component KEMs

**DH-KEM** (0x1102–0x1108):

```
Encap(pk):     (e, E) = KeyGen();  Z = DH(e, pk);  return (ct = E, ss = Z)
Decap(sk, ct): validate ct as a public key of the group; Z = DH(sk, ct); return Z
```

`Z` is fixed-length:

- Weierstrass curves: the x-coordinate.
- X25519 and X448: the RFC 7748 output. An all-zero result is an error.
- FFDH: `I2OSP(y^x mod p, 1024)`. Private exponents are uniform in [1, 2^1024).

Also an error: a Weierstrass result equal to the identity, and an FFDH result in {0, 1, p−1}.

**RSA-KEM** (0x1101):

- `Encap`: draw z uniformly from [2, n−2]. Then `ct = I2OSP(z^65537 mod n, 512)` and `ss = I2OSP(z, 512)`.
- `Decap`: an error if `c ∉ [2, n−2]`. Otherwise `z = c^d mod n`.

RSA-OAEP and PKCS#1 v1.5 encryption MUST NOT be used.

**Post-quantum KEMs** (0x12xx) work as in their pinned implementations. They already apply implicit rejection.

### 6.2 Composite encapsulation

```
Encap(PK):
    for each i (ascending alg_id): (ct_i, ss_i) = Encap_i(pk_i)
    T  = "U26-KEM-v1" || u16(profile) || fpr(PK) || for each i: u16(alg_id_i) || bytes(ct_i) || bytes(ss_i)
    MS = TKDF(T, "U26-KEM-v1 combine", 64)
    CT = u16(n) || n × ( u16(alg_id_i) || bytes(ct_i) )
    return (CT, MS)
```

`MS` depends on every `ss_i`, every `ct_i` and the whole public key. This is the "concatenate everything" combiner of
Giacon–Heuer–Poettering. It is IND-CCA if at least one component is IND-CCA and TKDF is a PRF.

### 6.3 Composite decapsulation with implicit rejection

```
Decap(SK, CT):
    reject explicitly only on structural errors: wrong count, ids, order or lengths (all public information)
    for each i:
        ss_i = Decap_i(sk_i, ct_i)
        if Decap_i signals an error:
            ss_i = TKDF(SK.secret, "U26-KEM-v1 implicit-reject" || u16(alg_id_i) || ct_i, len_ss_i)
    rebuild T as in Encap and return MS = TKDF(T, "U26-KEM-v1 combine", 64)
```

Decapsulation MUST run every component, and MUST NOT branch observably on secret-dependent results. The only failure an
attacker can observe is the TMAC check that follows.

### 6.4 U26-ENC message format (multi-recipient)

```
EncMessage = Header(0x06)
           || u16(kem_profile) || u8(dem_suite = 0x01) || u32(chunk_size) || nonce(32)
           || u16(r) || r × RecipientEntry
           || Chunk*                                    -- DEMSeal records

RecipientEntry = recipient_fpr(192)     -- fpr(recipient KEM PublicKey), or 192 zero bytes (anonymous)
               || CT                     -- §6.2
               || wrapped_cek(64) || wrap_tag(96)
```

- `chunk_size` MUST be a power of two from 2^16 to 2^24. The default is 2^20.
- `r` MUST be at least 1.
- `HeaderBytes` is everything before the first chunk.
- `kem_profile` MUST be U26-KEM-MAX (0x0002). U26-KEM-EPH is not valid here.
- Every non-final chunk MUST hold exactly `chunk_size` plaintext bytes. The final chunk holds 0 to `chunk_size` bytes.
  Decryptors MUST reject any other length.
- An encryptor MUST NOT emit an empty final chunk unless the plaintext is empty. When the plaintext length is a
  positive multiple of `chunk_size`, the last full chunk is the final one. Decryptors MUST nevertheless accept an empty
  final chunk after full chunks, which streaming encryptors that cannot look ahead may produce.

**Encrypt(recipients, m, aad):**

```
nonce = rng(32)
CEK   = TKDF(rng(64) || nonce, "U26-ENC-v1 cek", 64)
for each recipient j = 0 … r−1:
    (CT_j, MS_j)  = Encap(PK_j)
    W             = TKDF(MS_j, "U26-ENC-v1 wrap" || u16(j), 192)
    wrapped_cek_j = CEK ⊕ W[0:64]
    wrap_tag_j    = TMAC(W[64:192], "U26-ENC-v1 wrap" || u16(j) || wrapped_cek_j)
H              = THash(HeaderBytes)
(K_enc, K_mac) = DEMKeys(CEK, "U26-ENC-v1 dem", H)
chunks         = DEMSeal(K_enc, K_mac, H, aad, i, final_i, m_i) for each chunk i
```

**Decrypt(SK, EncMessage, aad):**

1. Candidate entries are every entry whose `recipient_fpr` equals `fpr(PK)`, in order, followed by every anonymous entry, in order.
2. For each candidate: compute `MS = Decap(SK, CT_j)` and `W`, then check `wrap_tag_j`. Stop at the first match.
   If no candidate matches, reject.
3. Compute `CEK = wrapped_cek_j ⊕ W[0:64]`, derive the DEM keys with `H`, and open the chunks in order (§2.7).

**Signed and encrypted messages:**

1. Let `F` be the `recipient_fpr` fields exactly as they will appear in the RecipientEntries. Anonymous entries
   contribute 192 zero bytes, and duplicates are kept.
2. Sort `F` lexicographically and concatenate the fields with no prefixes.
3. Sign `THash(concatenation) || plaintext` with `ctx = "U26-signcrypt-v1"`.
4. Encrypt `bytes(Signature) || plaintext` with U26-ENC.

The recipient recomputes `F` from the decrypted message's header and verifies the signature with the sender's key.

---

## 7. U26-DH: key agreement

### 7.1 U26-NIKE: static non-interactive agreement

```
NIKE(SK_self, PK_peer):
    validate PK_peer completely (§10.6); require the same profile and component list as SK_self
    for each i: Z_i = DH_i(sk_self_i, pk_peer_i)            -- error on the degenerate outputs of §6.1 (none for CSIDH)
    (F_lo, F_hi) = sort(fpr(PK_self), fpr(PK_peer))          -- lexicographic byte order
    T = "U26-NIKE-v1" || u16(profile) || F_lo || F_hi || for each i: u16(alg_id_i) || bytes(Z_i)
    return TKDF(T, "U26-NIKE-v1 combine", 64)
```

A component error aborts the whole NIKE. The inputs are public keys, so there is no secret to hide.

Static-static agreement gives **no forward secrecy**. Its post-quantum protection rests on CSIDH alone.

### 7.2 U26-HS overview

U26-HS is a mutually authenticated three-message handshake, modeled on Noise XK and KEMTLS. It layers:

| Layer | What it provides |
|---|---|
| Ephemeral NIKE (all of U26-NIKE-MAX) | Classical forward secrecy, plus CSIDH-based post-quantum forward secrecy |
| Ephemeral KEM (U26-KEM-EPH) | Post-quantum forward secrecy |
| KEM encapsulation to the responder's static U26-KEM-MAX key | Implicit authentication of R, including Classic McEliece and RSA |
| Static NIKE (es, se, ss) | Implicit authentication of both sides |
| U26-SIG over the transcript | Explicit authentication of both sides |
| TMAC key confirmation | Proof that both sides derived the same keys |

The initiator I must know the responder's key bundle (§8.1) in advance. I's identity travels encrypted.

State: chaining key `ck` (64 bytes) and transcript hash `h` (192 bytes).

```
ck = TKDF("U26-HS-v1", "U26-HS-v1 init", 64)
h  = THash("U26-HS-v1" || bytes(prologue) || fpr(Bundle_R))
MixHash(x):       h  = THash(h || bytes(x))
MixKey(s):        ck = TKDF(ck || s, "U26-HS-v1 mix", 64)
Seal(x, label):   (K_enc, K_mac) = DEMKeys(ck, "U26-HS-v1 " || label, h)
                  return DEMSeal(K_enc, K_mac, h, aad = "", i = 0, final = 1, x)
Confirm(label):   TMAC(TKDF(ck, "U26-HS-v1 confirm " || label, 128), h)
```

`Open` is the inverse of `Seal`. Its keys are derived from the same `ck` and `h`.

### 7.3 Messages

Both sides run every step in the order below. `X.pk` and `X.sk` denote the public and private halves of key pair X.
I's static keys are `SIG_I` (signing) and `DH_I` (NIKE). R's static keys are `SIG_R`, `KEM_R` and `DH_R`.

**Message 1 (I → R):** `Header(0x0B) || u8(1) || bytes(E_I.pk) || bytes(EK_I.pk) || bytes(CT_s)`

```
I:  E_I  ← fresh U26-NIKE-MAX key pair;   EK_I ← fresh U26-KEM-EPH key pair
    (CT_s, MS_s) = Encap(KEM_R.pk)
both: MixHash(E_I.pk); MixHash(EK_I.pk); MixHash(CT_s)
      MixKey(NIKE(E_I.sk, DH_R.pk))   [R computes NIKE(DH_R.sk, E_I.pk)]          -- "es"
      MixKey(MS_s)                    [R: MS_s = Decap(KEM_R.sk, CT_s)]           -- static KEM
```

**Message 2 (R → I):** `Header(0x0B) || u8(2) || bytes(E_R.pk) || bytes(CT_e) || bytes(S2)`

```
R:  E_R ← fresh U26-NIKE-MAX key pair;    (CT_e, MS_e) = Encap(EK_I.pk)
both: MixHash(E_R.pk); MixHash(CT_e)
      MixKey(NIKE(E_R.sk, E_I.pk))    [I computes NIKE(E_I.sk, E_R.pk)]           -- "ee"
      MixKey(MS_e)                    [I: MS_e = Decap(EK_I.sk, CT_e)]            -- ephemeral KEM
R:  S2 = Seal( bytes(Sign(SIG_R, h, ctx = "U26-HS-v1 responder")) || Confirm("R") , "msg2")
I:  open S2; verify the signature against SIG_R.pk from Bundle_R, and the confirmation (in constant time)
both: MixHash(S2)
```

**Message 3 (I → R):** `Header(0x0B) || u8(3) || bytes(S3a) || bytes(S3b)`

```
I:  S3a = Seal( u8(0) || Bundle_I   or   u8(1) || fpr(Bundle_I) , "msg3-id")
R:  open S3a; obtain Bundle_I (directly, or from a cache keyed by the fingerprint); validate it (§8.1)
both: MixHash(S3a)
      MixKey(NIKE(DH_I.sk, E_R.pk))   [R computes NIKE(E_R.sk, DH_I.pk)]          -- "se"
      MixKey(NIKE(DH_I.sk, DH_R.pk))  [R computes NIKE(DH_R.sk, DH_I.pk)]         -- "ss"
I:  S3b = Seal( bytes(Sign(SIG_I, h, ctx = "U26-HS-v1 initiator")) || Confirm("I") , "msg3-auth")
R:  open S3b; verify the signature against SIG_I.pk from Bundle_I, and the confirmation
both: MixHash(S3b)
```

The message bodies are exactly the fields shown. `E_I.pk` and `E_R.pk` MUST be U26-NIKE-MAX keys, and `EK_I.pk` MUST be a
U26-KEM-EPH key. Either party aborts on any failure, before any application data has been sent.

**Traffic keys**

```
session_id = THash("U26-HS-v1 session" || h)
K          = TKDF(ck, "U26-HS-v1 traffic" || h, 512)
K_i2r      = K[0:256]        -- K_enc = K_i2r[0:128], K_mac = K_i2r[128:256]
K_r2i      = K[256:512]
```

Each direction is a DEM stream (§2.7): the record number is the chunk index, `binding = session_id` and `aad = ""`.
`final = 1` closes the direction. A record's payload MUST NOT exceed 2^24 bytes.

**Rekeying is deterministic:** after record index 2^20 − 1 has been sealed (sender) or opened (receiver) in a direction,
that side replaces the direction's key with `K' = TKDF(K_dir, "U26-HS-v1 rekey", 256)`, erases the old key and
restarts the record index at 0. There is no in-band signal and no time-based trigger.

### 7.4 Properties

| Property | Holds if… |
|---|---|
| Confidentiality of traffic | any one of the following stays secure: an ephemeral KEM component; an ephemeral NIKE component; a static KEM component (with R's static key uncompromised); or a static NIKE component (with the static keys uncompromised) |
| Forward secrecy against later static-key compromise | any ephemeral KEM component or ephemeral NIKE component stays secure |
| Authentication of R | any U26-SIG component, any static KEM component, or any static NIKE component stays secure |
| Authentication of I | any U26-SIG component or any static NIKE component stays secure |
| Identity hiding | I's identity is encrypted under keys that depend on R's static keys. R's identity is never transmitted. |

---

## 8. Key bundle, identities and private-key protection

### 8.1 Key bundle (type 0x07)

```
Body   = Header(0x07) || bytes(SigPK) || bytes(KemPK) || bytes(NikePK)
       || u64(created_unix) || u64(expires_unix or 0) || bytes(user_id_utf8)
Bundle = Body || bytes(Sign(SigSK, Body, ctx = "U26-bundle-v1"))
```

The signing key certifies the KEM and NIKE keys. The three keys MUST use the profiles U26-SIG-MAX, U26-KEM-MAX and
U26-NIKE-MAX respectively.

Validation takes the current time `now` as an input; environments without a trustworthy clock, such as WebAssembly, pass it in explicitly.

A bundle MUST be rejected if any of the following holds:

- its signature fails;
- `created_unix > now + 300` (300 s of clock skew is allowed);
- it has expired: `expires_unix ≠ 0` and `expires_unix < now`;
- any component key fails validation;
- `user_id` is not valid UTF-8;
- two component public keys anywhere in the bundle are byte-identical. All component keys must be distinct key material.

### 8.2 Protected private key (type 0x08)

```
salt    = rng(32)
params  = u32(argon2_m_kib) || u32(argon2_t) || u32(argon2_p) || u8(scrypt_log2_N) || u32(scrypt_r) || u32(scrypt_p)
P1      = Argon2id(passphrase, salt, m, t, p, version 0x13, out = 64)       -- RFC 9106
P2      = scrypt  (passphrase, salt, N, r, p, out = 64)                     -- RFC 7914
PW      = TKDF(P1 || P2, "U26-protect-v1", 64)
(K_enc, K_mac) = DEMKeys(PW, "U26-protect-v1 dem", THash(salt || params))
Protected = Header(0x08) || salt || params || DEMSeal(K_enc, K_mac, THash(salt || params), aad = "", i = 0, final = 1, PrivateKey)
```

| Parameter | Minimum | Maximum |
|---|---|---|
| Argon2id m (KiB) | 1048576 (1 GiB) | 4194304 (4 GiB) |
| Argon2id t | 4 | 64 |
| Argon2id p | 4 | 255 |
| scrypt log2 N | 20 | 24 |
| scrypt r | 8 | 32 |
| scrypt p | 1 | 16 |

Each parameter is checked on its own. A file with any parameter above its maximum MUST be refused. A file with any
parameter below its minimum MUST be refused, except under an explicit test-mode flag used to produce test vectors.

---

## 9. Size and cost summary

| Object | Size (bytes, exact unless marked ≈) |
|---|---|
| Signing public key | 518,698 |
| Signature | 164,162 (every component signature is fixed-length) |
| KEM public key | 1,398,747 |
| KEM ciphertext (CT) | 48,295 |
| Encryption overhead per recipient | 48,647 |
| Encryption overhead per chunk | 101 |
| NIKE public key | 2,137 |
| Ephemeral KEM public key / ciphertext | 40,399 / 47,563 |
| Key bundle | 2,083,786 + user-id length |
| Handshake messages 1 / 2 / 3 | 90,850 / 214,082 / ≈ 2,248,300 (164,672 with a cached bundle) |

Cost on a 2026 desktop core with the pinned native libraries, order of magnitude only:

- **Signing** takes about 1–2 s, dominated by SLH-DSA-256s and FAEST. **Verification** takes about 0.3 s.
- **KEM key generation** takes about 1 s (RSA-4096, Classic McEliece). **Encapsulation and decapsulation** take tens of ms.
- **CSIDH-4096** costs about 1 s per group action in optimized code, and considerably more in the reference implementations.

---

## 10. Security considerations

### 10.1 What composition buys

| Scheme or primitive | Secure if… |
|---|---|
| U26-SIG (EUF-CMA) | at least one component is EUF-CMA and THash is collision-resistant; or `R` stays unpredictable and THash is target-collision-resistant |
| U26-KEM (IND-CCA) | at least one component is IND-CCA and TKDF is a PRF (Giacon–Heuer–Poettering) |
| TStream | any one of AES-256, Camellia-256 and XChaCha20 is secure |
| TMAC | any one of HMAC-SHA-512, KMAC256 and keyed BLAKE3 is secure |
| Password protection | either Argon2id or scrypt resists the attacker |

### 10.2 What composition costs

- **Availability:** under the AND rule, a bug in any component that rejects valid input breaks the scheme. Run every
  component's official known-answer tests (KATs) in CI.
- **Side channels:** a leak in any component's private-key operation leaks that component's key. U26 survives this, but loses
  that component's protection. Production implementations MUST use constant-time components. The Python and Go
  implementations are **not** constant time.
- **Parsing:** dozens of parsers mean dozens of places for memory-safety bugs. Reject non-canonical encodings early, and
  fuzz the parsers.
- **Denial of service:** verification and decapsulation are expensive. Check the cheap structural rules first, and
  enforce size budgets on untrusted input.

### 10.3 Hash- and KDF-combiner caveats

THash concatenation preserves collision resistance, but it does not preserve PRF-ness, so it is never used as a KDF.
TKDF's XOR preserves PRF-ness when the functions are keyed independently. Here they share `ikm`. Security then rests on
the standard assumption that HMAC-SHA-512, KMAC256 and BLAKE3, keyed with the same material, have no exploitable
structural relation.

### 10.4 Randomness

Every random value is mixed with long-term secrets or a fresh nonce through TKDF, as in §2.1. A completely compromised
RNG at key-generation time cannot be fixed by any scheme.

### 10.5 Stateful hash-based signatures

XMSS and LMS are excluded. Reusing state after a backup restore or VM snapshot is catastrophic, and SLH-DSA already covers
the hash-only assumption, for both SHA-2 and SHA-3, without state.

### 10.6 Public-key validation (mandatory)

| Key type | Checks |
|---|---|
| RSA | modulus exactly 4096 bits, odd, no prime factor below 2^16 |
| EC (Weierstrass) | on the curve, not the identity, coordinates < p |
| BLS | valid compressed encoding, G1 subgroup membership, not the identity |
| FFDH | 2 ≤ y ≤ p−2 and y^q ≡ 1 (mod p), where q = (p−1)/2 |
| CSIDH | §3.6 |
| ML-KEM | the FIPS 203 encapsulation-key modulus check |
| X25519, X448 | length only. Any 32- or 56-byte string is accepted (RFC 7748). Degenerate keys are caught by the all-zero output rule (§6.1). |
| Ed25519, Ed448 | length only at import. A key that does not decode to a curve point fails every verification. |
| Other post-quantum components | exact length; any decoding checks of the pinned implementation |

**Private-key ranges.** These are checked when a private key is loaded:

| Key | Allowed range |
|---|---|
| ECDSA, ECDH, BIP-340 and GOST scalars | d ∈ [1, n−1] |
| SM2 scalars (signature and ECDH) | d ∈ [1, n−2], as GB/T 32918.1 requires |
| BLS | sk ∈ [1, r−1] |
| RSA | p > q, both prime, n exactly 4096 bits |
| ffdhe8192 | 1 ≤ x < 2^1024 |
| CSIDH | §3.6 |

**Lengths.** Every component public key, ciphertext and signature MUST have exactly the length given in §3. Shorter
signatures are rejected, even where a library reports only a maximum length.

---

## 11. Considered and excluded

| Primitive | Reason |
|---|---|
| SIKE / SIDH | Broken (Castryck–Decru, 2022). This is the clearest argument for composition. |
| Rainbow, GeMSS | Broken or severely weakened (2022) |
| HAWK | Selected for round 3 (NIST IR 8610, May 2026), then reported withdrawn in July 2026 after a key-recovery result. No pinned implementation exists. ID 0x020F is reserved. |
| LESS, Mirath, PERK, RYDE | Did not advance to round 3, and none has a pinned implementation. IDs 0x0210–0x0213 are reserved. (CROSS also did not advance, but it is kept: it is unbroken and implemented, and that is all the any-one-survives rule needs.) |
| DSA | Withdrawn from FIPS 186-5 |
| RSA-OAEP, RSA PKCS#1 v1.5 encryption | RSA-KEM is simpler and has a tighter proof |
| XMSS, LMS | Stateful (§10.5) |
| ECDSA P-256/P-384, ffdhe2048–6144, RSA-2048/3072 | The same assumption and origin as a stronger member already included |
| eFrodoKEM | FrodoKEM's salted variant is used because U26 keys are static |
| SM9, pairing-based IBE | A trusted key-generation centre conflicts with the threat model |

---

## 12. Implementations and test vectors

- `python/`: reference implementation. It is written for readability, not speed or constant-time execution.
- `go/`: second, independent implementation.
- `vectors/`: official test vectors (format described in `vectors/README.md`). Both implementations MUST pass every vector.
  Vectors for randomized operations are checked by verification or decryption with the given keys, not by regenerating them.

Protocols that carry U26 define their own framing, record protection and alerts. `docs/tls.md` describes how
TLS 1.3 uses U26 (informative). `docs/x509.md` defines how U26 keys and signatures appear in X.509 certificates, CSRs and
CRLs, and the PEM labels for U26 objects.

## 13. Open issues before 1.0

1. Move FN-DSA to final FIPS 206 once it is available in the pinned libraries, under a new component ID and profile.
2. Move to liboqs 0.17.0 final, and track round 3 parameter updates.
3. Formal analysis of U26-HS (Tamarin or ProVerif) with per-component compromise oracles.
4. Possibly a compact profile without UOV and McEliece, under its own profile ID.

## 14. References

- **Standards:** FIPS 203, 204 and 205; FIPS 186-5; NIST SP 800-38A, 800-56A and 800-185.
- **RFCs:** 3713, 5639, 5869, 5990, 6979, 6986, 7091, 7748, 7836, 7914, 7919, 8017, 8032 and 9106.
- **Drafts and national standards:** BIP-340; GB/T 32918; ISO/IEC 14888-3 and 18033-2; draft-irtf-cfrg-bls-signature;
  draft-irtf-cfrg-xchacha.
- **Scheme specifications:** BLAKE3; NIST IR 8610; liboqs; libntruprime.
- **Papers:**
  - Giacon, Heuer, Poettering, "KEM Combiners" (PKC 2018).
  - Halevi, Krawczyk, "Strengthening Digital Signatures via Randomized Hashing" (CRYPTO 2006).
  - Joux, "Multicollisions in Iterated Hash Functions" (CRYPTO 2004).
  - Castryck, Lange, Martindale, Panny, Renes, "CSIDH" (ASIACRYPT 2018).
  - Chávez-Saab et al., "The SQALE of CSIDH" (2022).
  - The Noise Protocol Framework.
  - Schwabe, Stebila, Wiggers, "KEMTLS" (CCS 2020).

---

## Appendix C. Changes since 0.1

- **Signatures:**
  - Added SLH-DSA-SHA2-256s, FAEST-EM-256s, UOV, SNOVA, QR-UOV, MQOM and SDitH, under the any-one-survives rule.
  - Removed HAWK (withdrawn, no implementation).
  - Pinned Falcon-padded-1024 in place of a not-yet-final FN-DSA.
  - Corrected sizes: CROSS 36454, FAEST 16626, SQIsign is now the round 3 level-5 parameter set p664.
- **KEMs:**
  - Corrected sizes: FrodoKEM ct 21696 (salted variant), sntrup1277 pk 2067 / ct 1847, HQC-5 pk 7237.
- **Single-point-of-failure fixes:**
  - Implicit rejection now uses TKDF instead of KMAC256 alone.
  - `rng` may mix several entropy sources.
- **Clarified after review by the independent Go implementation:**
  - the Streebog byte order (the §5.4 check value was the RFC's numeric printing);
  - the CSIDH padding bits, retry bound and output rule;
  - the signcryption fingerprint list, the chunking of exact multiples, and the decryption candidate order;
  - the KEM private-key sizes, the X25519/Ed25519 validation rules, the private-key ranges and the exact length rules;
  - deterministic transport rekeying;
  - the bundle profiles, clock skew, expiry and distinctness rules;
  - the protected-key parameter maxima.
- **Newly pinned:**
  - the CSIDH-4096 prime and key format;
  - the RSA private-key encoding;
  - the GOST and Streebog conventions, and the BIP-340 message mapping;
  - the handshake message layouts and every key-schedule step;
  - the protected-key parameters.
