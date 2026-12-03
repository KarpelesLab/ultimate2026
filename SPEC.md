# ultimate2026 — Specification

**Version:** 0.1 (draft) · **Date:** 2026-12-03 · **Status:** experimental, not peer reviewed

ultimate2026 ("U26") is a family of three public-key schemes built on one idea: **combine every serious
public-key primitive available in 2026 so that the result stays secure as long as *any one* of them stays secure.**

| Scheme | Purpose | Composition rule |
|---|---|---|
| **U26-SIG** | Digital signatures | **AND**: a signature is valid only if *every* component signature is valid |
| **U26-ENC** (on top of **U26-KEM**) | Public-key encryption | Shared secret derived from *every* component KEM, so it is secret if *any* component is |
| **U26-DH** | Key agreement: static non-interactive (**U26-NIKE**) and an authenticated handshake (**U26-HS**) | Shared secret derived from *every* component DH/KEM, authenticated with U26-SIG |

Post-quantum public keys are already tens of kilobytes, so U26 does not try to save bytes. It optimizes
for one thing: **not having to guess which assumption survives.**

The key words MUST, MUST NOT, SHOULD and MAY are to be read as in RFC 2119.

---

## 1. Design principles

1. **Assumption diversity.** Each post-quantum hardness family is represented once: module lattices, NTRU lattices,
   unstructured lattices, lattice isomorphism, hash functions, symmetric ciphers (VOLE-in-the-head),
   multivariate, codes, and isogenies. Classical primitives cover factoring, finite-field DL, pairing groups,
   and elliptic-curve DL on curves from **independent origins** (NIST, Brainpool, Bernstein, SECG Koblitz,
   China's SM2 and Russia's GOST). Distrust of who generated a curve is a hedge too.
2. **Symmetric diversity.** No single hash or cipher is a single point of failure. Hashing combines SHA-2,
   SHA-3 and BLAKE3; key derivation XORs HKDF-SHA-512, KMAC256 and BLAKE3; encryption cascades AES-256,
   Camellia-256 and XChaCha20; authentication concatenates three MACs.
3. **No downgrade, no subsets.** A profile fixes the exact component set. Implementations MUST NOT accept,
   produce or negotiate partial component sets. New combinations get new profile IDs.
4. **Key separation.** Signing, KEM and DH keys are distinct key pairs. No component key is used in more than one role,
   including RSA.
5. **Canonical encodings.** Every object has exactly one valid encoding. Parsers MUST reject anything else.
6. **Hedging everywhere.** Randomness is mixed with secret key material. Every component signature is checked
   before release, and every KEM rejects invalid ciphertexts implicitly.

---

## 2. Notation and shared building blocks

### 2.1 Encoding

- `u8`, `u16`, `u32`, `u64`: unsigned big-endian integers.
- `bytes(x)` = `u32(len(x)) || x`.
- `||` concatenation; `⊕` XOR of equal-length strings; `x[a:b]` byte slice.
- String literals are ASCII with no terminator, e.g. `"U26"`.
- `I2OSP(n, L)`: big-endian fixed-length integer encoding (RFC 8017).
- `rng(n)`: `n` bytes from the operating system CSPRNG.

### 2.2 THash: triple hash (collision-resistant combiner)

```
THash(x) = SHA-512(x) || SHA3-512(x) || BLAKE3(x, out=64)        -- 192 bytes
```

A collision in THash requires a simultaneous collision in all three, which come from three unrelated designs:
Merkle–Damgård/SHA-2, sponge/Keccak, and ChaCha-based tree hashing. Joux's multicollision attack bounds the
generic cost below the sum of the three, but not below the hardest one. THash is used wherever **collision
resistance** matters: fingerprints, transcripts, message digests.

### 2.3 TKDF: triple KDF (PRF combiner)

```
TKDF(ikm, label, L):
    A = HKDF-SHA-512(salt = "U26-TKDF-v1", ikm = ikm, info = label, L)
    B = KMAC256(key = ikm, data = label, outbits = 8·L, custom = "U26-TKDF-v1")
    C = BLAKE3-derive_key(context = "ultimate2026 2026-12-03 TKDF v1",
                          material = bytes(label) || ikm, out = L)
    return A ⊕ B ⊕ C
```

`L` ≤ 16320 (the HKDF-SHA-512 limit). TKDF is used wherever **pseudorandomness** matters: combining
shared secrets and deriving keys. See §10.3 for why XOR is the right combiner here and what it does not guarantee.

### 2.4 TMAC: triple MAC

```
TMAC(K, x):                       -- K = k_h (64) || k_k (32) || k_b (32), 128 bytes
    return HMAC-SHA-512(k_h, x)[0:32]
        || KMAC256(k_k, x, outbits = 256, custom = "U26-TMAC-v1")
        || BLAKE3-keyed(k_b, x, out = 32)                           -- 96-byte tag
```

Verification computes all three tags and compares the full 96 bytes in constant time. A forgery has to forge
all three MACs.

### 2.5 TStream: cascade keystream

```
TStream(K, chunk_index i, length n):  -- K = ka(32) || kc(32) || kx(32) || iva(8) || ivc(8) || nx(16), 128 bytes
    S1 = AES-256-CTR     (ka, counter block = iva || u32(i) || u32(0), n)
    S2 = Camellia-256-CTR(kc, counter block = ivc || u32(i) || u32(0), n)
    S3 = XChaCha20       (kx, nonce = nx || u64(i), initial block counter 0, n)
    return S1 ⊕ S2 ⊕ S3
```

The three keys are independent TKDF outputs, so the XOR is a secure stream cipher if any one component is.
`n` MUST be ≤ 2^24 bytes per chunk index.

### 2.6 DEM: chunked encrypt-then-MAC

Every U26 symmetric payload uses this record layer.

```
DEMKeys(secret, label, binding) = TKDF(secret, label || binding, 256)
    → K_enc = [0:128] (for TStream), K_mac = [128:256] (for TMAC)

DEMSeal(K_enc, K_mac, binding, aad, i, final, p):          -- final ∈ {0,1}
    c   = p ⊕ TStream(K_enc, i, len(p))
    tag = TMAC(K_mac, "U26-DEM-v1" || binding || THash(aad) || u32(i) || u8(final) || bytes(c))
    return u8(final) || bytes(c) || tag

DEMOpen: recompute tag over the received fields and compare in constant time. MUST NOT release any
         plaintext of a chunk before its tag verifies. A stream that ends without a chunk carrying
         final = 1, or continues after one, MUST be rejected.
```

The chunk index `i` starts at 0, increments by 1 and MUST NOT exceed 2^32 − 1. An empty plaintext is a single
final chunk of length 0.

---

## 3. Algorithm registry

Sizes in bytes. Entries marked ≈ are for primitives that are still being standardized. The binary format
length-prefixes every component, so sizes are informative and implementations MUST follow the pinned
specification of each primitive (§12).

### 3.1 Signature components (profile `0x0001`, **U26-SIG-MAX**)

| ID | Component | Assumption | Standard | pk | sig |
|---|---|---|---|---|---|
| 0x0101 | RSA-4096-PSS (SHA-512, MGF1-SHA-512, salt 64, e = 65537) | Factoring | RFC 8017 | 512 | 512 |
| 0x0102 | ECDSA P-521 / SHA-512 | ECDLP (NIST) | FIPS 186-5 | 133 | 132 |
| 0x0103 | ECDSA brainpoolP512r1 / SHA-512 | ECDLP (Brainpool) | RFC 5639 | 129 | 128 |
| 0x0104 | Ed448 (pure) | ECDLP (Edwards) | RFC 8032 | 57 | 114 |
| 0x0105 | Ed25519 (pure) | ECDLP (Edwards) | RFC 8032 | 32 | 64 |
| 0x0106 | BIP-340 Schnorr / secp256k1 | ECDLP (Koblitz) | BIP-340 | 32 | 64 |
| 0x0107 | SM2 / SM3 | ECDLP (SM2 curve) | GB/T 32918, ISO/IEC 14888-3 | 65 | 64 |
| 0x0108 | GOST R 34.10-2012 512, paramSetA / Streebog-512 | ECDLP (TC26 curve) | RFC 7091 | 128 | 128 |
| 0x0109 | BLS12-381 min-pk, basic scheme | co-CDH, pairings | draft-irtf-cfrg-bls-signature | 48 | 96 |
| 0x0201 | ML-DSA-87 | Module-LWE/SIS | FIPS 204 | 2592 | 4627 |
| 0x0202 | FN-DSA-1024 (Falcon) | NTRU lattices | FIPS 206 | 1793 | ≈1280 |
| 0x0203 | HAWK-1024 | Lattice isomorphism | NIST add'l sigs | ≈2440 | ≈1221 |
| 0x0204 | SLH-DSA-SHAKE-256s | Hash functions only | FIPS 205 | 64 | 29792 |
| 0x0205 | FAEST-256s | AES as OWF (VOLEitH) | NIST add'l sigs | ≈64 | ≈22000 |
| 0x0206 | MAYO-5 | Multivariate (UOV family) | NIST add'l sigs | ≈5554 | ≈964 |
| 0x0207 | CROSS-RSDP(G)-256-small | Restricted syndrome decoding | NIST add'l sigs | ≈106 | ≈22500 |
| 0x0208 | SQIsign NIST-V | Supersingular isogenies (endomorphism ring) | NIST add'l sigs | ≈129 | ≈292 |

**Composite public key ≈ 13.9 KB · composite signature ≈ 84.5 KB.**

You wrote "P-512": the NIST curve is P-521, and that is what this profile uses.

### 3.2 KEM components (profile `0x0002`, **U26-KEM-MAX**)

| ID | Component | Assumption | Standard | pk | ct | ss |
|---|---|---|---|---|---|---|
| 0x1101 | RSA-4096-KEM (e = 65537) | Factoring (RSA) | ISO/IEC 18033-2, RFC 5990 | 512 | 512 | 512 |
| 0x1102 | DH-KEM ffdhe8192 | Finite-field DLP | RFC 7919 | 1024 | 1024 | 1024 |
| 0x1103 | DH-KEM P-521 | ECDLP (NIST) | SP 800-56A | 133 | 133 | 66 |
| 0x1104 | DH-KEM brainpoolP512r1 | ECDLP (Brainpool) | RFC 5639 | 129 | 129 | 64 |
| 0x1105 | DH-KEM X448 | ECDLP (Curve448) | RFC 7748 | 56 | 56 | 56 |
| 0x1106 | DH-KEM X25519 | ECDLP (Curve25519) | RFC 7748 | 32 | 32 | 32 |
| 0x1107 | DH-KEM SM2 curve | ECDLP (SM2) | GB/T 32918.3 | 65 | 65 | 32 |
| 0x1108 | DH-KEM GOST 512 paramSetA | ECDLP (TC26) | RFC 7836 | 128 | 128 | 64 |
| 0x1201 | ML-KEM-1024 | Module-LWE | FIPS 203 | 1568 | 1568 | 32 |
| 0x1202 | FrodoKEM-1344-SHAKE | Plain LWE (unstructured) | ISO/IEC 18033-2 amd. | 21520 | 21632 | 32 |
| 0x1203 | NTRU-HPS-4096-821 | NTRU | NTRU round-3 spec | 1230 | 1230 | 32 |
| 0x1204 | sntrup1277 | NTRU Prime (large Galois group ring) | NTRU Prime spec | 1847 | 1975 | 32 |
| 0x1205 | HQC-256 | Quasi-cyclic codes (Hamming) | NIST (selected 2025) | ≈7245 | ≈14421 | ≈64 |
| 0x1206 | BIKE-L5 | QC-MDPC codes | BIKE spec | 5122 | 5154 | 32 |
| 0x1207 | Classic McEliece mceliece8192128 | Binary Goppa codes | ISO/IEC 18033-2 amd. | 1357824 | 208 | 32 |

**Composite public key ≈ 1.40 MB (Classic McEliece accounts for 97 % of it) · composite ciphertext ≈ 48.3 KB per recipient.**

### 3.3 DH (NIKE) components (profile `0x0003`, **U26-NIKE-MAX**)

U26-DH needs primitives that support non-interactive key agreement: both parties derive the same secret from
their own private key and the peer's public key. Every classical DH group qualifies. **CSIDH is the only
post-quantum primitive with this property**, so it is included despite its cost and debated parameters.

| ID | Component | Assumption | pk | Z |
|---|---|---|---|---|
| 0x2101 | ffdhe8192 | Finite-field DLP | 1024 | 1024 |
| 0x2102 | P-521 ECDH | ECDLP (NIST) | 133 | 66 |
| 0x2103 | brainpoolP512r1 ECDH | ECDLP (Brainpool) | 129 | 64 |
| 0x2104 | X448 | ECDLP (Curve448) | 56 | 56 |
| 0x2105 | X25519 | ECDLP (Curve25519) | 32 | 32 |
| 0x2106 | SM2-curve ECDH | ECDLP (SM2) | 65 | 32 |
| 0x2107 | GOST 512 paramSetA ECDH (VKO-style) | ECDLP (TC26) | 128 | 64 |
| 0x2201 | CSIDH-4096 | Commutative supersingular isogenies (group action) | 512 | 512 |

**Composite DH public key ≈ 2.1 KB.**

Ephemeral KEM profile `0x0004` (**U26-KEM-EPH**) is used only inside U26-HS. It is U26-KEM-MAX
**without** RSA-4096-KEM and Classic McEliece, the two components whose key generation is too slow to run
per handshake: 0x1102–0x1108 and 0x1201–0x1206.
pk ≈ 40.1 KB, ct ≈ 47.5 KB. Both excluded primitives still protect every handshake, because U26-HS also
encapsulates to the responder's static U26-KEM-MAX key (§7.3).

---

## 4. Common object format

Every serialized object starts with:

```
Header = "U26!" || u8(version = 0x01) || u8(type)
```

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
| 0x09 | DH public key |
| 0x0A | DH private key |
| 0x0B | Handshake message |

### 4.1 Composite public key (types 0x01, 0x03, 0x09)

```
PublicKey = Header || u16(profile) || u16(n) || n × ( u16(alg_id) || bytes(pk_i) )
```

- Components MUST appear in strictly ascending `alg_id` order and MUST be exactly the profile's set.
- Each `pk_i` uses the component's canonical encoding (§4.3) and MUST pass that component's full public-key
  validation on import (§10.6).

**Fingerprint:** `fpr(PK) = THash("U26-fpr-v1" || PublicKey)`, 192 bytes.
**Display key ID** (for humans only, never for security decisions): `hex(SHA3-256(fpr)[0:16])`.

### 4.2 Composite private key (types 0x02, 0x04, 0x0A)

```
PrivateKey = Header || u16(profile) || bytes(PublicKey) || secret(64) || u16(n) || n × ( u16(alg_id) || bytes(sk_i) )
```

- `secret` is 64 bytes from `rng(64)`. Signing keys use it for hedging (§5.2), KEM keys for implicit rejection (§6.3),
  DH keys for hedging ephemeral generation.
- `sk_i` uses the seed form where the standard defines one (ML-KEM `d||z`, ML-DSA `ξ`, Ed25519/Ed448 seed,
  X25519/X448 scalar, SLH-DSA `SK.seed||SK.prf||PK.seed||PK.root`). Otherwise it uses the primitive's
  reference private-key encoding (RSA: DER `RSAPrivateKey` with CRT parameters; ECC: fixed-length big-endian scalar).
- Including the full public key costs space but spares recomputation. Classic McEliece key generation takes
  seconds and SLH-DSA public-key derivation is expensive. On load, implementations MUST check
  that every `sk_i` matches its `pk_i`.

### 4.3 Canonical component encodings (classical)

| Component | pk | sig / ct |
|---|---|---|
| RSA-4096 | `I2OSP(n, 512)`, top bit set; `e` is fixed at 65537 and not encoded | `I2OSP(s, 512)` |
| ECDSA / ECDH NIST, Brainpool, SM2 | SEC1 uncompressed `0x04 \|\| X \|\| Y` | ECDSA: `r \|\| s`, each fixed-length big-endian |
| GOST 512 | `X \|\| Y`, each 64-byte **big-endian** (U26's own convention; reverse bytes when talking to GOST-native little-endian APIs) | `r \|\| s`, each 64-byte big-endian |
| Ed25519/Ed448, X25519/X448, BIP-340 | as in their RFC/BIP | as in their RFC/BIP |
| BLS12-381 | compressed G1 point (48) | compressed G2 point (96) |
| ffdhe8192 | `I2OSP(y, 1024)` | `I2OSP(y_eph, 1024)` |
| CSIDH-4096 | Montgomery coefficient `A`, `I2OSP(A, 512)` | — |

Post-quantum components use the byte encodings defined in their own specifications.

---

## 5. U26-SIG — signatures

### 5.1 Message representative

Signatures are detached and support streaming. Signer and verifier both compute:

```
μ  = THash( "U26-SIG-v1 msg" || R || m )                       -- one pass over m feeds all 3 hashes
M' = "U26-SIG-v1" || u16(profile) || fpr(PK) || u8(len(ctx)) || ctx || R || μ
input_i = "U26-SIG-v1/" || u16(alg_id_i) || M'
```

- `ctx` is an application context string of 0–255 bytes. It is **not** stored in the signature: the
  verifier supplies the context it expects. This prevents signatures from being moved across protocols.
- `R` is a 64-byte per-signature randomizer. Randomized hashing (Halevi–Krawczyk) means an attacker who can
  find hash collisions still cannot get a chosen pair signed, because `R` is unpredictable to them.
- Binding `fpr(PK)` into `M'` binds every component signature to the whole composite key. A valid
  component signature cannot be lifted into another composite key, and the composite cannot be stripped
  down to fewer components.
- The per-component prefix separates domains between components.

### 5.2 Signing

```
Sign(SK, m, ctx):
    R = TKDF(SK.secret || rng(64), "U26-SIG-v1 randomizer", 64)
    compute μ, M'
    for each component i in ascending alg_id:
        σ_i = Sign_i(sk_i, input_i)          -- per-component rules below
        if Verify_i(pk_i, input_i, σ_i) fails: retry Sign_i (randomized components) up to 3 times, else ABORT
    return Header(0x05) || u16(profile) || fpr(PK) || R || u16(n) || n × ( u16(alg_id_i) || bytes(σ_i) )
```

The sign-then-verify check is **mandatory**. It is the defense against fault attacks on RSA-CRT, ECDSA,
ML-DSA and FN-DSA, where a single faulty signature can leak the key. On ABORT, nothing is output, partial
signatures included.

Per-component rules:

| Component | How `input_i` is signed |
|---|---|
| RSA-PSS | EMSA-PSS with SHA-512, MGF1-SHA-512, 64-byte salt; RSA-CRT with blinding |
| ECDSA (P-521, Brainpool) | SHA-512; nonce derived as in RFC 6979 **plus** 32 bytes of `rng` mixed in (hedged) |
| Ed448 / Ed25519 | pure mode, empty context |
| BIP-340 | message = `SHA-256("U26-SIG-v1/BIP340" tagged-hash of input_i)`; `aux_rand` = `rng(32)` |
| SM2 | SM3 with `Z_A` computed using ID = `"ultimate2026"`; hedged nonce |
| GOST 2012-512 | Streebog-512; hedged nonce |
| BLS | basic scheme, ciphersuite `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_` |
| ML-DSA-87, SLH-DSA, FN-DSA | pure (non-prehash) mode, empty context, hedged/randomized variant |
| HAWK, FAEST, MAYO, CROSS, SQIsign | as specified by the pinned submission, message = `input_i` |

### 5.3 Verification

```
Verify(PK, m, ctx, Sig):
    parse Sig canonically; reject on any trailing or missing bytes
    reject unless Sig.profile == PK.profile and Sig.fpr == fpr(PK)
    reject unless the component list equals PK's exact list (ids, order, count)
    compute μ, M' with Sig.R and the caller-supplied ctx
    for each i: reject unless Verify_i(pk_i, input_i, σ_i)
    return VALID
```

Validity is a strict **AND**: all components must verify. There is no "k-of-n" mode, and implementations MUST NOT
provide one.

---

## 6. U26-KEM and U26-ENC — encryption

### 6.1 Component KEMs

**DH-KEM** (0x1102–0x1108), for a group with generator-based keygen `KG` and shared-value function `DH`:

```
Encap(pk):  (e, E) = KG();  Z = DH(e, pk);  return (ct = E, ss = Z)
Decap(sk, ct): validate ct as a public key of the group; Z = DH(sk, ct); return Z
```

`Z` is the fixed-length encoding: the x-coordinate for Weierstrass curves, the RFC 7748 output for X25519/X448,
`I2OSP(·, 1024)` for FFDH. Validation (§10.6) covers on-curve and subgroup checks, the
`2 ≤ y ≤ p−2 ∧ y^q ≡ 1` check for ffdhe8192, and rejecting an all-zero X25519/X448 output and identity
results. FFDH exponents are 1024 bits, uniform and nonzero.

**RSA-KEM** (0x1101): `Encap`: `z` uniform in `[2, n−2]`, `ct = I2OSP(z^65537 mod n, 512)`,
`ss = I2OSP(z, 512)`. `Decap`: reject unless `2 ≤ c ≤ n−2`, then `z = c^d mod n` (CRT, blinded, result checked).
RSA-OAEP and PKCS#1 v1.5 encryption MUST NOT be used.

**Post-quantum KEMs** (0x12xx): as in their standards. All of them already apply implicit rejection.

### 6.2 Composite encapsulation

```
Encap(PK):
    for each i (ascending alg_id): (ct_i, ss_i) = Encap_i(pk_i)
    T  = "U26-KEM-v1" || u16(profile) || fpr(PK)
         || for each i: u16(alg_id_i) || bytes(ct_i) || bytes(ss_i)
    MS = TKDF(T, "U26-KEM-v1 combine", 64)
    CT = u16(n) || n × ( u16(alg_id_i) || bytes(ct_i) )
    return (CT, MS)
```

`MS` depends on every `ss_i`, every `ct_i` and the full public key. It stays pseudorandom as long as at least one
component is IND-CCA secure and TKDF is a PRF in its input. Binding ciphertexts and the key
fingerprint stops mix-and-match attacks across components.

### 6.3 Composite decapsulation with implicit rejection

```
Decap(SK, CT):
    reject explicitly only on structural errors (wrong count, ids, order or lengths: public information)
    for each i:
        ss_i = Decap_i(sk_i, ct_i)
        if Decap_i signals an error (invalid point, out-of-range RSA value, …):
            ss_i = KMAC256(SK.secret, u16(alg_id_i) || ct_i, outbits = 8·len_ss_i, custom = "U26 implicit reject")
    rebuild T exactly as in Encap; return MS = TKDF(T, "U26-KEM-v1 combine", 64)
```

Errors are absorbed so that the only observable failure is the TMAC check downstream. Decapsulation MUST run every
component whatever happened earlier, and MUST NOT branch observably on secret-dependent results.

### 6.4 U26-ENC message format (multi-recipient)

```
EncMessage = Header(0x06)
           || u16(kem_profile) || u8(dem_suite = 0x01) || u32(chunk_size) || nonce(32)
           || u16(r) || r × RecipientEntry
           || Chunk*                                    -- DEMSeal records

RecipientEntry = recipient_fpr(192)        -- fpr of recipient KEM key, or 192 zero bytes (anonymous)
               || CT                         -- composite KEM ciphertext (§6.2)
               || wrapped_cek(64) || wrap_tag(96)
```

`chunk_size` MUST be a power of two between 2^16 and 2^24. The default is 2^20.
`HeaderBytes` is everything before the first chunk.

**Encrypt(recipients, m, aad):**

```
CEK = TKDF(rng(64) || nonce, "U26-ENC-v1 cek", 64)              -- nonce = rng(32)
for each recipient j (index j = 0 … r−1):
    (CT_j, MS_j) = Encap(PK_j)
    W  = TKDF(MS_j, "U26-ENC-v1 wrap" || u16(j), 64 + 128)
    wrapped_cek_j = CEK ⊕ W[0:64]
    wrap_tag_j    = TMAC(W[64:192], "U26-ENC-v1 wrap" || u16(j) || wrapped_cek_j)
H  = THash(HeaderBytes)
(K_enc, K_mac) = DEMKeys(CEK, "U26-ENC-v1 dem", H)
split m into chunk_size chunks; emit DEMSeal(K_enc, K_mac, H, aad, i, final, chunk_i)
```

Each `MS_j` is used once, so a one-time pad plus a one-time TMAC is a sound wrap. Header integrity
comes from `H`: changing any header byte (recipient list, chunk size, nonce) changes the DEM keys, so every
chunk tag fails.

**Decrypt(SK, EncMessage, aad):**

1. Find the entry whose `recipient_fpr == fpr(PK)`. If there is none, try the anonymous entries in order.
2. `MS = Decap(SK, CT_j)`, then derive `W`. Check `wrap_tag_j`. On failure, try the next candidate or reject.
3. `CEK = wrapped_cek_j ⊕ W[0:64]`, derive the DEM keys from `H`, then open the chunks in order (§2.6).

**Signed and encrypted messages:** sign the plaintext with U26-SIG, using `ctx = "U26-signcrypt"` and with
`m = THash of the sorted recipient fingerprints || plaintext`. Encrypt the plaintext and the signature together
with U26-ENC. Binding the recipients stops surreptitious forwarding.

---

## 7. U26-DH — key agreement

### 7.1 U26-NIKE: static non-interactive agreement

Two parties with U26-NIKE-MAX key pairs `(skA, PKA)` and `(skB, PKB)` both compute:

```
NIKE(sk_self, PK_peer):
    validate PK_peer (every component, §10.6)
    for each i: Z_i = DH_i(sk_self_i, pk_peer_i)              -- reject if identity / all-zero
    (F_lo, F_hi) = sort(fpr(PK_self), fpr(PK_peer))            -- lexicographic, both sides get the same order
    T = "U26-NIKE-v1" || u16(profile) || F_lo || F_hi || for each i: u16(alg_id_i) || bytes(Z_i)
    return TKDF(T, "U26-NIKE-v1 combine", 64)
```

Use it for zero-round-trip shared keys between known parties, such as pre-shared-key bootstrapping or
deniable authentication. Static-static agreement gives **no forward secrecy**, and its only post-quantum
protection is CSIDH-4096. For anything interactive, use U26-HS.

### 7.2 U26-HS overview

U26-HS is a three-message mutually authenticated handshake. It is modeled on Noise XK and KEMTLS, and
it uses every mechanism together:

- **Ephemeral NIKE** (all of U26-NIKE-MAX, CSIDH included) gives classical forward secrecy, plus CSIDH's
  post-quantum forward secrecy.
- An **ephemeral KEM** (U26-KEM-EPH) gives post-quantum forward secrecy.
- **KEM encapsulation to the responder's static U26-KEM-MAX key** gives implicit post-quantum authentication
  of R, including Classic McEliece and RSA.
- **Static NIKE** (es, se, ss) gives implicit authentication of both sides.
- **U26-SIG over the transcript** gives explicit authentication of both sides.
- **Key confirmation** uses TMAC.

The initiator I must know the responder's key bundle (§8) in advance. I's identity is sent encrypted
(identity hiding for I against passive and active attackers, as in Noise XK).

State: chaining key `ck` (64 bytes) and transcript hash `h` (192 bytes).

```
ck = TKDF("U26-HS-v1", "init", 64)
h  = THash("U26-HS-v1" || bytes(prologue) || THash(Bundle_R))
MixHash(x): h = THash(h || bytes(x))
MixKey(s):  ck = TKDF(ck || s, "U26-HS-v1 mix", 64)
Seal(x, label): (K_enc, K_mac) = DEMKeys(ck, "U26-HS-v1 " || label, h); return DEMSeal(…, aad = "", i = 0, final = 1, x)
```

Every message is `Header(0x0B) || u8(msg_no)` followed by the fields below, and each field is fed to
`MixHash` in the order it is sent.

### 7.3 Messages

**Message 1 (I → R)**

```
I: E_I  = fresh U26-NIKE-MAX key pair; EK_I = fresh U26-KEM-EPH key pair
   (CT_s, MS_s) = Encap(KEM_R)                       -- R's static U26-KEM-MAX key (incl. McEliece, RSA)
send: bytes(E_I.pk) || bytes(EK_I.pk) || bytes(CT_s)
MixKey(NIKE(E_I.sk, DH_R))                           -- "es"
MixKey(MS_s)                                         -- static KEM: only the real R can follow from here
```

**Message 2 (R → I)**

```
R: validate E_I, EK_I; Decap(CT_s) as in §6.3; replay the MixKey steps
   E_R = fresh U26-NIKE-MAX key pair
   (CT_e, MS_e) = Encap(EK_I.pk)
send: bytes(E_R.pk) || bytes(CT_e)
MixKey(NIKE(E_R.sk, E_I.pk))                         -- "ee"
MixKey(MS_e)                                         -- ephemeral KEM: PQ forward secrecy
send: Seal( Sign(SIG_R, h, ctx = "U26-HS-v1 responder") || TMAC-confirm_R , "msg2")
       where TMAC-confirm_R = TMAC(TKDF(ck, "U26-HS-v1 confirm R", 128), h)
```

**Message 3 (I → R)**

```
I: open and verify R's signature over h (h as it stood before the Seal) and confirm_R
send: Seal( Bundle_I or u8(0xFF) || fpr(Bundle_I) , "msg3-id")     -- full bundle, or its fingerprint if R is known to cache it
MixKey(NIKE(DH_I.sk, E_R.pk))                        -- "se"
MixKey(NIKE(DH_I.sk, DH_R.pk))                       -- "ss"
send: Seal( Sign(SIG_I, h, ctx = "U26-HS-v1 initiator") || TMAC-confirm_I , "msg3-auth")
```

R opens the identity, validates Bundle_I (self-signature, policy), performs the matching MixKeys, and verifies the
signature and confirmation. Either party aborts on any failure. Aborting is safe because no application data
has been sent yet.

**Traffic keys**

```
(K_i2r, K_r2i) = split TKDF(ck, "U26-HS-v1 traffic" || h, 512) into two 256-byte DEM key sets
session_id     = THash("U26-HS-v1 session" || h)
```

Each direction is a DEM stream (§2.6): the record number is the chunk index, `final = 1` closes the direction,
and the binding is `session_id`. Rekeying happens every 2^20 records or once an hour, whichever comes first:
`K' = TKDF(K, "U26-HS-v1 rekey", 256)`, after which the old key is erased.

### 7.4 Properties

| Property | Holds if… |
|---|---|
| Confidentiality of traffic | any one of: an ephemeral KEM component, an ephemeral NIKE component (incl. CSIDH), a static KEM component (with R's static key not compromised), or a static NIKE pair stays secure |
| Forward secrecy (later static key compromise) | any ephemeral KEM component or ephemeral NIKE component stays secure |
| Authentication of R | any U26-SIG component **or** any static KEM component **or** any static NIKE component stays secure |
| Authentication of I | any U26-SIG component or any static NIKE component stays secure |
| Identity hiding | I's identity is sent only under keys an active attacker cannot derive without R's static keys. R's identity is never sent; it is only implied by the ciphertexts (as in Noise XK) |

Message sizes: msg1 ≈ 90 KB, msg2 ≈ 133 KB, msg3 ≈ 1.6 MB with the full bundle (≈ 85 KB with the fingerprint form).

---

## 8. Key bundle, identities and private-key protection

### 8.1 Key bundle (type 0x07)

```
Bundle = Header(0x07) || bytes(SigPK) || bytes(KemPK) || bytes(DhPK)
       || u64(created_unix) || u64(expires_unix or 0) || bytes(user_id_utf8)
       || bytes(Sign(SigSK, everything above, ctx = "U26-bundle-v1"))
```

The signing key certifies the KEM and DH keys. Every component key in the bundle MUST be distinct key material.
A bundle MUST be rejected if its signature fails, if it has expired, or if any component key fails validation.

### 8.2 Protected private key (type 0x08)

```
salt = rng(32)
P1 = Argon2id(passphrase, salt, m = 1 GiB, t = 4, p = 4, out = 64)        -- RFC 9106
P2 = scrypt  (passphrase, salt, N = 2^20, r = 8, p = 1, out = 64)        -- RFC 7914
PK_key = TKDF(P1 || P2, "U26-protect-v1", 64)
Protected = Header(0x08) || salt || u32 params… || DEM stream of the PrivateKey under DEMKeys(PK_key, "U26-protect-v1 dem", THash(salt || params))
```

Attackers must defeat both memory-hard functions. The parameter fields are encoded in the object, may be raised,
and MUST NOT be accepted below the values shown above.

---

## 9. Size and cost summary

| Object | Size |
|---|---|
| Signing public key | ≈ 13.9 KB |
| Signature | ≈ 84.5 KB |
| KEM public key | ≈ 1.40 MB |
| Encryption overhead per recipient | ≈ 48.6 KB |
| Encryption overhead per 1 MiB chunk | 101 B |
| DH public key | ≈ 2.1 KB |
| Key bundle | ≈ 1.50 MB |
| Handshake, total | ≈ 1.8 MB (≈ 310 KB with a cached bundle) |

Rough costs on a 2026 desktop core, order of magnitude only:

- **Signing** takes about a second. The slowest components are SLH-DSA-256s, SQIsign-V and FAEST.
- **Verification** takes tens of milliseconds.
- **KEM key generation** takes seconds (Classic McEliece, RSA-4096). **Encapsulation and decapsulation** take tens of milliseconds.
- **NIKE** takes hundreds of milliseconds to seconds, dominated by CSIDH-4096. U26-HS uses one ephemeral
  key pair per side and up to four group-action evaluations per side.

---

## 10. Security considerations

### 10.1 What composition buys

- **U26-SIG** is EUF-CMA if at least one component is EUF-CMA and THash is collision-resistant, or if `R`
  stays unpredictable and THash is at least target-collision-resistant. A forger must break *every* component.
- **U26-KEM** is IND-CCA if at least one component is IND-CCA and TKDF behaves as a PRF/random oracle over `T`.
  This is the "concatenate everything" combiner of Giacon–Heuer–Poettering (PKC 2018) and the generalized X-Wing/hybrid-TLS approach.
- **TStream/TMAC** are secure if any one cipher (respectively any one MAC) is secure, because their keys are independent.

### 10.2 What composition costs

- **Availability.** Under AND, any component bug that rejects valid input breaks the whole scheme.
  Implementations should use well-tested libraries and run the official KATs for every component.
- **Attack surface for side channels.** A side-channel leak in *any* component's private-key operation leaks
  that component's key. That alone does not break U26, but it removes that component's protection.
  Every component MUST be implemented in constant time. Hedged nonces and sign-then-verify are mandatory for this reason.
- **Parsing.** Thirty-two parsers mean thirty-two chances for memory-safety bugs. Use memory-safe languages or
  fuzzed libraries, and reject non-canonical encodings early.
- **Denial of service.** Verification and decapsulation are expensive. Rate-limit untrusted input, check the
  cheap structural rules (sizes, fingerprints, profile) before any cryptography, and never accept a 1.4 MB
  public key from an unauthenticated peer without a size budget.

### 10.3 Hash- and KDF-combiner caveats

THash concatenation preserves collision resistance but not PRF-ness, so it is never used as a KDF. TKDF XOR
preserves PRF-ness when the three functions are keyed independently. Here they share the input `ikm`, so
security relies on the standard assumption that no structural relation exists between HMAC-SHA-512, KMAC256
and BLAKE3 keyed on the same material. This is weaker than a formal combiner proof, and it is the accepted
practice in dual-PRF hybrid literature.

### 10.4 Randomness

Every random value (`R`, CEK, ephemeral keys, nonces) is mixed with long-term secrets or with a
fresh nonce through TKDF. A weak RNG therefore degrades the scheme gracefully rather than catastrophically. A
**completely** compromised RNG at key generation time cannot be fixed by any scheme.

### 10.5 Stateful hash-based signatures

XMSS and LMS are deliberately excluded (§11). Reusing a state after a backup restore or VM snapshot is catastrophic,
and SLH-DSA already covers the hash-only assumption without state.

### 10.6 Public-key validation (mandatory)

- **RSA:** modulus exactly 4096 bits; odd; not divisible by any prime below 2^16.
- **EC:** on-curve, not the identity, prime-order subgroup (cofactor-1 curves need no extra subgroup check).
- **BLS:** G1 subgroup check, not the identity.
- **FFDH:** `2 ≤ y ≤ p−2` and `y^q ≡ 1 (mod p)`.
- **CSIDH:** supersingularity check of `A`.
- **ML-KEM:** the FIPS 203 encapsulation-key modulus check.
- **Other PQ components:** the checks defined in their own specifications.

---

## 11. Considered and excluded

| Primitive | Reason |
|---|---|
| SIKE / SIDH | Broken (Castryck–Decru, 2022). It is the clearest argument for composition. |
| Rainbow, GeMSS | Broken or severely weakened (2022) |
| DSA | Withdrawn from FIPS 186-5 |
| RSA PKCS#1 v1.5 encryption, RSA-OAEP | RSA-KEM is simpler, has a tighter proof, and is not exposed to Bleichenbacher/Manger-style oracles |
| XMSS, LMS, HSS | Stateful (§10.5) |
| UOV, SNOVA, QR-UOV | Same multivariate family as MAYO; one representative per family. UOV-V's ~1.2 MB public key adds little. |
| LESS, SDitH, RYDE, PERK, Mirath, MQOM | Code-equivalence and MPCitH candidates, deferred until NIST's additional-signature process narrows. Their IDs are reserved (0x0209–0x020F). |
| ECDSA P-256 / P-384, ffdhe2048–6144, RSA-2048/3072 | Same assumption and origin as a stronger member already included |
| Kyber round-3, Dilithium round-3 | Superseded by FIPS 203/204, and the encodings differ |
| SM9, pairing-based IBE | Identity-based. A trusted key-generation centre conflicts with the threat model. |
| CSIDH-512 / 1024 as KEM | Too small against quantum attacks (Peikert, Bonnetain–Schrottenloher). CSIDH appears only in U26-DH, at 4096 bits. |

---

## 12. Open issues before 1.0

1. Pin exact parameter documents, then add one OID or registry entry per component:
   - final FIPS 206 (FN-DSA) and the HQC standard;
   - the round of NIST additional signatures used for HAWK, FAEST, MAYO, CROSS and SQIsign;
   - the CSIDH-4096 prime (SQALE-style, or dCTIDH-based).
2. Publish test vectors for every object type, plus negative vectors: non-canonical encodings, single-component
   corruption, wrong `ctx`, truncated DEM streams, and invalid points for every curve.
3. Write a reference implementation and a fuzzing harness.
4. Write a formal analysis of U26-HS, for example in Tamarin or ProVerif, with per-component compromise oracles.
5. Decide whether to define a compact profile, such as one without McEliece or with SLH-DSA-128s. Under rule 1.3, it would be a separate profile ID.

## 13. References

FIPS 203, 204, 205, 206, 186-5; SP 800-56A, 800-185 (KMAC); RFC 5639, 5990, 6979, 7091, 7748, 7836, 7914, 7919,
8017, 8032, 9106; BIP-340; GB/T 32918; ISO/IEC 14888-3, 18033-2; draft-irtf-cfrg-bls-signature; BLAKE3 spec;
NIST PQC round-4 (HQC, BIKE, Classic McEliece) and additional-signature round-2 submissions; NTRU and NTRU Prime
specs; FrodoKEM ISO proposal; Giacon–Heuer–Poettering, "KEM Combiners" (PKC 2018); Halevi–Krawczyk,
"Strengthening Digital Signatures via Randomized Hashing" (CRYPTO 2006); Joux, "Multicollisions in Iterated
Hash Functions" (CRYPTO 2004); Noise Protocol Framework; KEMTLS (Schwabe–Stebila–Wiggers, CCS 2020).
