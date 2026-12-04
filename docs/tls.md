# Using U26 in TLS 1.3

U26 defines primitives: composite signatures, a composite KEM, and NIKE. It does not define a transport. Framing,
negotiation of features other than U26 itself, record protection, resumption and alerts belong to the protocol that
carries U26. This note shows how TLS 1.3 (RFC 8446) would use U26, using only mechanisms TLS already has. U26's own
handshake, U26-HS (SPEC §7), is the native alternative for applications that don't need TLS.

**Status:** informative. The codepoints below are in TLS's private-use ranges and are placeholders until registered.

## What fits where

TLS 1.3 length fields decide most of the design:

| TLS field | Limit | U26 object | Size | Fits? |
|---|---|---|---|---|
| `KeyShareEntry.key_exchange` | 2^16 − 1 | U26-KEM-EPH public key | 40,399 | yes |
| | | U26-KEM-EPH ciphertext | 47,563 | yes |
| | | U26-KEM-MAX public key | 1,398,747 | no |
| `CertificateVerify.signature` | 2^16 − 1 | U26-SIG signature | 164,162 | **no** |
| `CertificateEntry.cert_data` | 2^24 − 1 | an X.509 certificate carrying a U26 key and signed with U26-SIG | ≈ 0.7–1.6 MB | yes |
| Handshake message | 2^24 − 1 | a Certificate message with a two-certificate chain | ≈ 2–3 MB | yes |

Records carry at most 2^14 bytes of plaintext. Handshake messages are already fragmented across records, so the large
messages need nothing new.

Two consequences follow:

1. The key exchange uses U26-KEM-EPH. That profile is U26-KEM-MAX without RSA-4096-KEM and Classic McEliece.
2. A U26 signature cannot appear in `CertificateVerify`, so server authentication uses a KEM instead of a signature
   (AuthKEM, below). U26-SIG still signs the certificates themselves.

## Key exchange: the `u26_kem_eph` group

- **NamedGroup:** `u26_kem_eph` = 0xFE26 (private use).
- **Client key share:** the encoded U26-KEM-EPH PublicKey object (SPEC §4.1), from a fresh key pair per connection.
- **Server key share:** the composite ciphertext `CT` from `Encap(client key share)` (SPEC §6.2).
- **Shared secret:** `MS`, the 64-byte U26-KEM master secret, used as the (EC)DHE input to the TLS 1.3 key schedule.

The server MUST fully validate the client's key share (SPEC §10.6) and abort with `illegal_parameter` on failure.
The client decapsulates with implicit rejection (SPEC §6.3). A tampered share therefore shows up as a Finished failure,
not as a separate error.

This is the same shape as the hybrid groups in draft-ietf-tls-hybrid-design and draft-ietf-tls-ecdhe-mlkem. Their
concatenation combiner is replaced by U26's, which already binds every component ciphertext and the public key.

**Practical notes:**
- A ClientHello carrying a 40 KB share exceeds a typical TCP initial congestion window, which costs about one extra
  round trip. Over QUIC, the server's anti-amplification limit (three times the bytes received) is easily met, because
  the server's 47 KB reply is close to the client's 40 KB.
- Clients SHOULD send this share in their first flight rather than wait for HelloRetryRequest. Generating a
  U26-KEM-EPH key takes milliseconds natively.

## Server authentication: AuthKEM with U26-KEM-MAX

A U26 signature does not fit in `CertificateVerify`, so the server authenticates by proving that it can decapsulate
to the KEM key in its certificate. This follows KEM-based authentication for TLS 1.3 (draft-celi-wiggers-tls-authkem,
which grew out of KEMTLS):

1. The server's end-entity certificate carries a U26-KEM-MAX public key, Classic McEliece included.
2. After receiving `Certificate`, the client encapsulates to that key, sends the ciphertext in a `KEMEncapsulation`
   message, and mixes the resulting `MS` into the handshake secret as AuthKEM specifies.
3. The server's Finished message, keyed with that secret, proves possession of the private key.

This restores the two key exchange components that U26-KEM-EPH drops, RSA-KEM and Classic McEliece, as in U26-HS. The
traffic secrets then depend on every U26 KEM component.

Client authentication works the same way in reverse, with a client certificate holding a U26-KEM-MAX key.

## Certificates: U26-SIG for the chain

X.509 signatures and keys have no practical size limit, so certificate chains use U26 directly:

- **`SubjectPublicKeyInfo`:** AlgorithmIdentifier `id-u26-kem-max` (no parameters). The subjectPublicKey BIT STRING
  holds the encoded U26 PublicKey object.
- **`signatureAlgorithm`:** `id-u26-sig-max`. The signature BIT STRING holds the encoded U26 Signature object,
  computed over the DER `TBSCertificate` with `ctx = "U26-X509-v1 certificate"`.
- **OIDs:** `id-u26-kem-max` is 1.3.6.1.4.1.67969.5.2.2 and `id-u26-sig-max` is 1.3.6.1.4.1.67969.5.2.1, under
  PEN 67969. [x509.md](x509.md) has the full profile.

A root or intermediate key is a U26-SIG-MAX key, 518,698 bytes. A chain of two certificates is therefore roughly
`kem_pk + sig_pk + 2 × signature` ≈ 1.4 MB + 0.5 MB + 2 × 164 KB ≈ 2.2 MB. That is large, but within
`Certificate`'s 16 MB limit. TLS certificate compression (RFC 8879) does not help much: keys and signatures are
essentially random.

## Signatures where they fit: `CertificateVerify` is not used

U26 deliberately defines no `SignatureScheme` for `CertificateVerify`. Fitting a 164 KB signature into a field of
2^16 − 1 bytes would need a TLS protocol change, and AuthKEM already provides server authentication.

Deployments that must keep signature-based authentication, for example with signed OCSP staples or because AuthKEM
isn't implemented, can authenticate with an existing TLS signature scheme in `CertificateVerify` and use U26 only for
key exchange. They lose U26's "any one survives" property for authentication.

## Record protection

TLS 1.3 cipher suites are AEADs keyed from the key schedule, so the U26 DEM (the AES-256 + Camellia-256 + XChaCha20
cascade with TMAC) is not available inside TLS. Connections get U26's assumption diversity for key establishment and
authentication. Record protection keeps a single AEAD, for which `TLS_AES_256_GCM_SHA384` is RECOMMENDED. An
application that needs the symmetric layer diversified too should use U26-HS and its transport records, or encrypt its
payloads with U26-ENC above TLS.

## Summary

| TLS function | U26 mechanism |
|---|---|
| Key exchange | NamedGroup `u26_kem_eph` (0xFE26): U26-KEM-EPH, with `MS` as the (EC)DHE secret |
| Server authentication | AuthKEM with a U26-KEM-MAX key in the certificate |
| Client authentication | AuthKEM with a U26-KEM-MAX client certificate |
| Certificate signatures | U26-SIG-MAX, `ctx = "U26-X509-v1 certificate"` ([x509.md](x509.md)) |
| `CertificateVerify` | not used |
| Record protection | a single TLS 1.3 AEAD, outside U26 |
