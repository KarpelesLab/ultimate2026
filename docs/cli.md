# The `u26` command-line interface (interop contract)

Every implementation ships a `u26` command with exactly this interface. The interop harness (`interop/run.py`) drives
the implementations through it. Every file argument holds a raw U26 wire-format object (SPEC §4), unless stated
otherwise.

Conventions:

- **Hex arguments** (`--ctx`, `--aad`, `--pass`, `--prologue`) are lowercase hex. They default to empty.
- **Exit codes:** `0` success; `1` a cryptographic check failed (invalid signature, decryption failure, rejected
  bundle, failed handshake); `2` usage error or malformed input. `3`: this implementation does not support a
  component the operation needs (for example, a primitive missing from its crypto library). The harness counts exit 3 as a skip, not a failure. A check-type command that exits `1` prints a
  one-line reason on stderr.
- **Output:** commands that print a value print lowercase hex followed by one newline, and nothing else on stdout.
  Diagnostics go to stderr.
- **Times:** Unix seconds.
- **Exit 1 or 2:** a check-type command (`verify`, `decrypt`, `decrypt-verify`, `bundle-verify`, `unprotect`,
  `hs-*`) exits **1** when the object it checks (a signature, ciphertext, bundle or protected file) is malformed or
  fails its check. It exits **2** when a file can't be read, a key file is malformed, or an argument is bad.
  `kem-decaps` exits 2 on a structurally invalid CT, since only structural errors are explicit (SPEC §6.3).
  `nike` exits 2 if the peer key can't be parsed or validated, and exits 1 if a component reports an error.
- **Options** may appear anywhere among the arguments, as `--opt value` or `--opt=value`. An unknown option exits 2.

## Keys

| Command | Effect |
|---|---|
| `u26 keygen <sig\|kem\|nike\|kem-eph> <out.key>` | Generates a key pair for profile SIG-MAX, KEM-MAX, NIKE-MAX or KEM-EPH and writes the private key object (it embeds the public key). |
| `u26 pubkey <in.key> <out.pub>` | Writes the public key object. |
| `u26 fingerprint <file>` | Prints `fpr(file contents)` (192 bytes, hex). Works for any object. |

## Signatures

| Command | Effect |
|---|---|
| `u26 sign <key> <msg> <out.sig> [--ctx HEX]` | Signs the contents of file `msg`. |
| `u26 verify <pub> <msg> <sig> [--ctx HEX]` | Exit 0 if the signature is valid, exit 1 if not. |

## KEM and encryption

| Command | Effect |
|---|---|
| `u26 kem-encaps <pub> <out.ct>` | Writes the composite CT (SPEC §6.2) and prints MS. |
| `u26 kem-decaps <key> <ct>` | Prints MS. |
| `u26 encrypt <out> <msg> <pub>... [--aad HEX] [--anon I,J,...] [--chunk N]` | Encrypts to every listed public key, in order. `--anon` lists zero-based recipient indices to make anonymous. `--chunk` sets the chunk size (default 2^20). |
| `u26 decrypt <key> <in> <out> [--aad HEX]` | Writes the plaintext. Exit 1 on failure. |
| `u26 signcrypt <sender.key> <out> <msg> <pub>... [--aad HEX] [--anon I,J,...] [--chunk N]` | Signs, then encrypts (SPEC §6.4). |
| `u26 decrypt-verify <key> <sender.pub> <in> <out> [--aad HEX]` | Decrypts, checks the sender's signature, writes the plaintext. Exit 1 on any failure. |

## Key agreement

`u26 nike <key> <peer.pub>` prints the U26-NIKE shared secret (64 bytes).

## Bundles and protected keys

| Command | Effect |
|---|---|
| `u26 bundle-create <sig.key> <kem.pub> <nike.pub> <user-id> <out> [--created T] [--expires T]` | `created` defaults to now and `expires` to 0. |
| `u26 bundle-verify <bundle> [--now T]` | Prints `fpr(bundle)`. Exit 1 if the bundle is invalid. |
| `u26 protect <in> <out> --pass HEX [--test-params]` | `--test-params` uses Argon2id m=1024 KiB, t=1, p=1 and scrypt log2N=10, r=8, p=1, in test mode. |
| `u26 unprotect <in> <out> --pass HEX [--test-mode]` | Exit 1 on a wrong passphrase or refused parameters. |

## Handshake (U26-HS over stdio)

| Command | Effect |
|---|---|
| `u26 hs-initiate --bundle <own.bundle> --sig-key <k> --nike-key <k> --peer-bundle <peer.bundle> [--prologue HEX] [--cached] [--now T] --report <out.json>` | Runs the initiator. `--cached` sends the bundle fingerprint form in msg3. |
| `u26 hs-respond --bundle <own.bundle> --sig-key <k> --kem-key <k> --nike-key <k> [--known-bundle <b>]... [--prologue HEX] [--now T] --report <out.json>` | Runs the responder. `--known-bundle` adds bundles to the cache that the fingerprint form looks up. |

Both commands exchange handshake messages over **stdin and stdout**. Each message is framed as `u32(len) || message`
(big-endian). A frame larger than 64 MiB is an error. Each side validates its own bundle and the peer's at `--now` (default: the current time). The initiator writes msg1, reads msg2 and writes msg3. The responder reads msg1, writes msg2 and reads
msg3.

After the handshake, each side exchanges transport records. Records use the same `u32(len)` framing and are DEMSeal
records as in SPEC §7.3:

1. The initiator sends one record carrying `"ping from <impl>"` with `final = 0`.
2. The responder opens it and replies with one record carrying `"pong from <impl>"` with `final = 1`.
3. The initiator opens that reply, then sends an empty record with `final = 1`.
4. The responder opens the empty record.

A side fails the handshake if the ping record is final, if the pong record is not final, or if the closing record is
not both empty and final.

`<impl>` is the implementation name: `python`, `go`, `rust` or `wasm`.

Each side then writes its report and exits 0. `h` is the final transcript hash after msg3, the one the traffic keys
are derived from. The initiator's report has no `peer_user_id` key.

```json
{"session_id": "<hex>", "h": "<hex>", "received": "<utf-8 payload of the first record received>",
 "peer_user_id": "<responder only: the initiator's bundle user id>"}
```

On any failure, a side exits 1 and writes nothing to stdout after the failure.
