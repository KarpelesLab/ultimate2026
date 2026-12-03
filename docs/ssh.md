# Using U26 in SSH

This note defines how SSH (RFC 4251–4254) carries U26: a key exchange method in which the server authenticates with a
U26 host identity, a user authentication method, and the `authorized_keys` and `known_hosts` formats they use. Speed
is not a goal. The goal is that logging in, and the session that follows, stay secure as long as any one U26
component in each role stays secure.

**Status:** draft. The names below use the `@karpeleslab.github.io` suffix that RFC 4250 §4.6.1 requires for
locally defined names. Message numbers are in the method-specific ranges (30–49 for key exchange, 60–79 for user
authentication), so they cannot collide with other methods.

## Why both a key exchange and an authentication method

A U26 signature on the session identifier proves who logged in, but not who the session belongs to afterwards. If an
attacker can break the key exchange, they can relay it unchanged between client and server and still compute the
session keys. Client and server then share one session identifier, the client's U26 signature verifies, and the
attacker can read and inject traffic in the authenticated session. So the user authentication method below is only
offered on connections whose key exchange is `u26-kex-v1@karpeleslab.github.io`.

## Identities

| Party | Identity | Pinned by |
|---|---|---|
| User | a U26-SIG-MAX key | `authorized_keys`: `fpr(SigPK)` |
| Host | a U26 key bundle (SPEC §8.1): a U26-SIG-MAX key certifying a U26-KEM-MAX key | `known_hosts`: `host_pin = fpr(SigPK) ‖ fpr(KemPK)` |

`fpr(X) = THash("U26-fpr-v1" || X)` over an encoded PublicKey object (SPEC §4.1) is 192 bytes, so `host_pin` is 384
bytes.

The host proves its identity twice in every connection: it decapsulates a ciphertext made for its KEM key, and it
signs the exchange hash with its SIG key. Impersonating the host needs both private keys, or a break of all 23
signature components and all 15 KEM components.

The pin covers the two keys, not the bundle bytes. The host can therefore renew its bundle (new `created` and
`expires`, new signature) with the same keys, and clients need no new pin. A bundle carrying any other SIG or KEM key
doesn't match the pin. SPEC §8.1 also makes the bundle carry a U26-NIKE-MAX key. The host generates one once, and
this protocol doesn't use it. The bundle's `user_id` SHOULD be the host's name. Clients display it but MUST NOT base
decisions on it.

## What fits where

| Object | Size | SSH limit | Approach |
|---|---|---|---|
| U26-KEM-EPH public key | 40,399 | one packet | sent whole |
| U26-KEM-EPH ciphertext | 47,563 | one packet | sent whole |
| U26-KEM-MAX ciphertext | ≈ 48.3 KB | one packet | sent whole |
| U26-SIG signature | 164,162 | one packet | whole in the key exchange (with a ciphertext: ≈ 212 KB); chunked in user authentication |
| Host bundle | ≈ 2.08 MB | one packet | chunked, sent only when the client lacks it |
| U26-SIG-MAX public key (user key) | 518,698 | one packet | chunked, sent only when the server lacks it |

RFC 4253 §6.1 only guarantees packets of 35,000 bytes, but lets implementations accept more. OpenSSH and puressh
accept 256 KiB. Implementations of the methods below MUST accept packets of up to 256 KiB.

**Chunks.** A large object is sent as a sequence of messages carrying `uint32 total`, `uint32 offset` and
`string data`. The data in one message is 1 to 32,768 bytes. The first chunk has offset 0, each chunk starts where
the previous one ended, and the object is complete when `offset + len(data) = total`. The receiver rejects a chunk
that breaks these rules, and a `total` above the limit given for that object, before allocating anything.

## Key files

A key file is never trusted on its own: whoever loads it recomputes the fingerprints and compares them with the pin
in `authorized_keys` or `known_hosts`. A substituted or corrupted file can only cause a refusal. So key files don't
need protecting; only the lines that pin them do.

The file name used for caching is the display key ID of SPEC §4.1, `hex(SHA3-256(fpr)[0:16])`, of the user key or of
the host's SIG key. Two keys with the same display ID would only share a cache slot, and the fingerprint check
catches the wrong one.

| File | Contents |
|---|---|
| `~/.ssh/id_u26` | the user's U26-SIG-MAX private key, normally a protected key object (SPEC §8.2) |
| `~/.ssh/id_u26.pub` | the user's `authorized_keys` line (below) |
| `~/.ssh/u26/<display id>.pub` | cached user public keys (encoded PublicKey objects) |
| `~/.ssh/u26/<display id>.bundle` | cached host bundles |
| `/etc/ssh/ssh_host_u26_sig_key`, `ssh_host_u26_kem_key`, `ssh_host_u26_nike_key` | the host's private keys |
| `/etc/ssh/ssh_host_u26.bundle` | the host's current bundle |

### `authorized_keys` lines

```
[options] u26-sig-max@karpeleslab.github.io <base64(fpr)> [comment]
```

The base64 field holds the 192-byte fingerprint, not the key. The line otherwise has the usual shape, so tools that
split or copy `authorized_keys` lines handle it. An sshd that doesn't know the key type skips the line.

One option is defined:

- `u26-key-file="path"`: where the full public key is. A relative path is resolved against `~/.ssh/`.

All the usual options (`restrict`, `from=`, `command=`, `expiry-time=` and so on) apply unchanged.

To find the public key for a matching line, the server tries, in order:

1. the `u26-key-file` file, if the option is present;
2. `~/.ssh/u26/<display id>.pub`;
3. a server-wide cache of keys received earlier, if the server keeps one;
4. the client, which uploads the key during authentication (below).

The first candidate whose fingerprint matches is used. The server MUST read files 1 and 2 with the privileges of the
target user, MUST require a regular file of at most 1 MiB, and MUST compute and compare the fingerprint before
parsing the file. A key received from the client MAY be cached (step 3), since the fingerprint check also applies on
every later use.

### `known_hosts` lines

```
[marker] hostnames u26-host-v1@karpeleslab.github.io <base64(host_pin)> [comment]
```

The base64 field holds the 384-byte `host_pin`. The `@revoked` marker and hashed host names work as usual. The bundle
comes from `~/.ssh/u26/<display id>.bundle` when it is there and still valid, and otherwise from the server during
the key exchange.

## Key exchange: `u26-kex-v1@karpeleslab.github.io`

The host key algorithm is `u26-host-v1@karpeleslab.github.io`. It is both encryption-capable and signature-capable in
the sense of RFC 4253 §7.1, and its key is the host bundle.

### Messages

```
byte    SSH_MSG_KEX_U26_INIT       = 30    -- client
string  Q_C          -- encoded U26-KEM-EPH PublicKey from a fresh key pair
string  host_pin     -- the pinned host_pin (384 bytes), or empty when the client has no bundle for this host

byte    SSH_MSG_KEX_U26_HOSTKEY    = 31    -- server, only when host_pin does not match its bundle
uint32  total        -- at most 4 MiB
uint32  offset
string  data         -- a chunk of the host's encoded bundle

byte    SSH_MSG_KEX_U26_ENCAP      = 32    -- client
string  host_pin     -- the host_pin of the bundle CT_S was made for
string  CT_S         -- Encap(bundle's KemPK): composite ciphertext (SPEC §6.2)

byte    SSH_MSG_KEX_U26_REPLY      = 33    -- server
string  CT_E         -- Encap(Q_C): composite ciphertext
string  confirm      -- 96 bytes, see below
string  host_sig     -- U26 Signature over H; empty in every exchange but the first of the connection
```

### Flow

1. The client generates a U26-KEM-EPH key pair and sends `INIT`.
2. The server MUST fully validate `Q_C` (SPEC §10.6). If validation fails, it disconnects with
   `SSH_DISCONNECT_KEY_EXCHANGE_FAILED`.
3. If `host_pin` matches the keys of the server's bundle, the server waits for `ENCAP`. Otherwise it sends its
   bundle in `HOSTKEY` chunks, then waits for `ENCAP`. A server that has just renewed its bundle MAY also send it when
   the pin matches, so clients refresh their cache.
4. If the client received `HOSTKEY` chunks, it validates the assembled bundle (SPEC §8.1, with its own clock: signature,
   validity period, every component key). It then computes `host_pin` from the bundle's SIG and KEM keys and checks it
   against `known_hosts`:
   - **Pinned under another `host_pin`:** the host identity has changed. The client MUST disconnect.
   - **Unknown host:** the client applies its first-contact policy, for example showing the bundle's `user_id` and the
     SIG key's display ID and asking, as OpenSSH does. On acceptance it appends the `known_hosts` line.
   - **Matching pin:** nothing more to check.

   It then caches the bundle.
5. The client encapsulates to the bundle's KEM key, `(CT_S, MS_S) = Encap(KemPK)`, and sends `ENCAP`. A client that
   sent a non-empty `host_pin` and holds a valid cached bundle for it MAY send `ENCAP` right after `INIT`, saving a
   round trip.
6. The server checks that `ENCAP.host_pin` matches its bundle. It decapsulates `MS_S = Decap(KEM sk, CT_S)` with implicit
   rejection, and encapsulates `(CT_E, MS_E) = Encap(Q_C)`.
7. Both sides compute:

   ```
   K       = TKDF(MS_E || MS_S, "U26-SSH-v1 K", 64)
   H       = THash( "U26-SSH-v1 H" || string(V_C) || string(V_S) || string(I_C) || string(I_S)
                    || string(host_pin) || string(Q_C) || string(CT_S) || string(CT_E) || string(K) )
   confirm = TMAC( TKDF(K, "U26-SSH-v1 confirm" || H, 128), "U26-SSH-v1 host" || H )
   ```

   `V_C`, `V_S`, `I_C` and `I_S` are the version strings and `KEXINIT` payloads as in RFC 4253 §8. In the first
   exchange of the connection, the server also computes `host_sig = Sign(SIG sk, H, ctx = "U26-SSH-host-v1")`. It then
   sends `REPLY`.
8. The client decapsulates `MS_E = Decap(ephemeral sk, CT_E)` and computes `K`, `H` and the expected `confirm`. It
   then checks two things:
   - **`confirm`:** the 96 bytes are compared in constant time. This proves the server holds the KEM private key.
   - **`host_sig`:** in the first exchange it MUST verify under the bundle's SigPK, which proves the server holds the
     SIG private key. In later exchanges it MUST be empty.

   If either check fails, the client MUST disconnect with `SSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE`. Both sides then send
   `SSH_MSG_NEWKEYS`.

Tampering with `CT_S` makes implicit rejection yield an unrelated `MS_S`, so it ends with a `confirm` mismatch and
needs no separate error.

Later exchanges on a connection skip the signature for two reasons. The host was authenticated by both keys in the
first exchange, and `confirm` proves in every exchange that the same KEM key is still in use. Signing also takes the
server seconds, mostly SQIsign and SLH-DSA-256s.

### Session identifier and keys

The session identifier is the `H` of the first key exchange, 192 bytes. Later key exchanges on the connection MUST use
this method too, with the same `host_pin`.

This method replaces the key derivation of RFC 4253 §7.2. A key that SSH derives as `HASH(K || H || X || session_id)`
is instead:

```
key_X = TKDF(K, "U26-SSH-v1 key" || X || H || session_id, L)
```

`X` is the letter `"A"` to `"F"` from RFC 4253 §7.2, and `L` is the length the negotiated algorithm needs. The RFC
derivation would cut a 32-byte cipher key out of a single hash, while TKDF keeps every key dependent on all three of
its PRFs.

### Algorithm negotiation

A client or server that wants U26's guarantee MUST offer `u26-kex-v1@karpeleslab.github.io` as its only key exchange
method, and `u26-host-v1@karpeleslab.github.io` as its only host key algorithm, for every host it has a U26 pin for.
Offering a fallback lets an active attacker force it. `KEXINIT` is covered by `H`, but `H` only helps if the
negotiated method is the strong one.

Ciphers and MACs are negotiated as usual. Use an AEAD: `aes256-gcm@openssh.com` or `chacha20-poly1305@openssh.com`.
As in TLS (`docs/tls.md`), the record layer is a single cipher, not the U26 DEM cascade.

### Server load

Each new connection makes the server validate a 40 KB key, decapsulate, encapsulate, and sign once. The signature
costs seconds of CPU, while the client's part costs milliseconds. Before any authentication, that is an easy
denial of service. Servers MUST bound concurrent unauthenticated key exchanges, as OpenSSH's `MaxStartups` does, and
SHOULD rate-limit them per source address. The server signs only after receiving `ENCAP`, so a client must at least
build a valid ciphertext first.

## User authentication: `u26-publickey@karpeleslab.github.io`

A server MUST NOT offer or accept this method unless every key exchange on the connection used
`u26-kex-v1@karpeleslab.github.io`.

### Messages

```
byte    SSH_MSG_USERAUTH_REQUEST   = 50    -- client
string  user name
string  service name
string  "u26-publickey@karpeleslab.github.io"
string  user_fpr     -- 192 bytes

byte    SSH_MSG_USERAUTH_U26_READY = 60    -- server
boolean need_public_key

byte    SSH_MSG_USERAUTH_U26_CHUNK = 61    -- client
byte    part         -- 1: public key (at most 1 MiB), 2: signature (at most 512 KiB)
uint32  total
uint32  offset
string  data
```

### Flow

1. The client sends the request with the fingerprint of its key.
2. The server looks for a matching `authorized_keys` line for that user. If none matches, or if its options rule out
   this connection (for example `from=` or `expiry-time=`), the server answers `SSH_MSG_USERAUTH_FAILURE`. Otherwise
   it answers `READY`, with `need_public_key` true when none of the files and caches above held the key.
3. Only after `READY` does the client sign. Signing takes seconds, because of SQIsign and SLH-DSA, and this order
   means it only signs for a server that will accept the key.
4. If `need_public_key` is true, the client sends its PublicKey as `part = 1` chunks. The server recomputes `fpr`, and
   answers `SSH_MSG_USERAUTH_FAILURE` if it differs from `user_fpr`. It then validates the key (SPEC §10.6) and checks
   that its profile is U26-SIG-MAX.
5. The client sends its signature as `part = 2` chunks.
6. The server verifies it as described below and answers `SSH_MSG_USERAUTH_SUCCESS`, or `SSH_MSG_USERAUTH_FAILURE`
   with partial success as RFC 4252 §5.1 describes.

The client MUST send all `part = 1` chunks before any `part = 2` chunk, and only after `READY`. The server MUST NOT
accept chunks it did not ask for.

### What is signed

```
sig = Sign(user sk,
           string(session_id) || string(user name) || string(service name)
           || string("u26-publickey@karpeleslab.github.io") || string(user_fpr) || string(host_pin),
           ctx = "U26-SSH-userauth-v1")
```

`host_pin` binds the signature to one host identity, as OpenSSH's `publickey-hostbound-v00@openssh.com` binds it to
one host key. The signature verifies only if every U26-SIG component verifies (SPEC §5.3).

## Security properties

Each guarantee below holds as long as at least one item in its row stays secure. Each also needs TKDF to stay a PRF
and THash to stay collision resistant, both combiners of three functions (SPEC §2).

| Property | Holds while any one of these holds |
|---|---|
| Server authentication | a U26-SIG component with the host's SIG key uncompromised, or a U26-KEM-MAX component with the host's KEM key uncompromised; plus the client's pin |
| Confidentiality and integrity of the session | a U26-KEM-EPH component, or a U26-KEM-MAX component with the host's KEM key uncompromised; plus the negotiated SSH cipher |
| Forward secrecy | a U26-KEM-EPH component (the ephemeral key pair is discarded after the exchange) |
| Client authentication | a U26-SIG component with the user key uncompromised; plus the server's pin and server authentication |

What this design does not cover:

- **First contact.** Accepting an unknown host is trust on first use, as in OpenSSH. Distributing the `host_pin` out
  of band (configuration management, a DNS record, or a website) removes this.
- **Host key rotation.** A new SIG or KEM key means a new `host_pin`, and clients must be told out of band. An
  equivalent of OpenSSH's `hostkeys-00@openssh.com`, in which the old identity signs the new one, is future work.
  Renewing the bundle with the same keys needs nothing.
- **The record cipher** is a single SSH cipher.
- **Agents.** OpenSSH caps agent messages at 256 KiB. That fits a signature, but not a request to list full keys. An
  agent extension that lists fingerprints and returns signatures in chunks is future work.

## Costs

- **First key exchange with a pinned host:** `INIT` ≈ 40.8 KB, `ENCAP` ≈ 48.7 KB, `REPLY` ≈ 212 KB, so about 301 KB
  in one round trip. Later exchanges send an empty `host_sig`, about 137 KB in total. First contact adds the 2.08 MB
  bundle and a round trip.
- **Login:** 164 KB of signature, plus 519 KB of public key when the server doesn't have it. Signing takes a few
  seconds on each side: the host signs `H` and the user signs the authentication request.

## Summary

| SSH function | U26 mechanism |
|---|---|
| Key exchange | `u26-kex-v1@karpeleslab.github.io`: U26-KEM-EPH plus encapsulation to the host's U26-KEM-MAX key |
| Host key algorithm | `u26-host-v1@karpeleslab.github.io`: a U26 key bundle, pinned by its SIG and KEM key fingerprints |
| Server authentication | both key confirmation (`confirm`, a TMAC) and a U26-SIG signature on `H` |
| Key derivation | TKDF instead of RFC 4253 §7.2 |
| User authentication | `u26-publickey@karpeleslab.github.io`: U26-SIG-MAX over the session identifier and `host_pin` |
| `authorized_keys` | `u26-sig-max@karpeleslab.github.io <base64(fpr)>`, optional `u26-key-file="path"` |
| `known_hosts` | `u26-host-v1@karpeleslab.github.io <base64(host_pin)>` |
| Record protection | a single SSH AEAD, outside U26 |
