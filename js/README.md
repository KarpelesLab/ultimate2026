# ultimate2026: U26 in WebAssembly

This is an ESM package for modern browsers and Node ≥ 20. It wraps the Rust implementation (`../rust`, built on
purecrypto) compiled to WebAssembly. The format is SPEC.md v0.2.

**Same status as the Rust build (see `../rust/COMPAT.md`):** all 46 components are implemented. One limit remains:

- BIKE-L5 KEM ciphertexts do not interoperate with the liboqs-based Python and Go implementations. They do
  interoperate with the native Rust build.

## Build

```sh
cd js
npm run build        # cargo build (wasm32, feature wasm) + wasm-bindgen --target web → dist/
npm test             # node --test (U26_SLOW=1 adds the CSIDH tests, ~3 min)
npm run vectors      # node bin/u26.mjs vectors ../vectors
```

You need `rustup target add wasm32-unknown-unknown` and `cargo install wasm-bindgen-cli --version 0.2.121`.
`dist/` is generated and git-ignored, but it is listed in `files`, so it ships in the npm package.

The build contains:

| File | Size |
|---|---|
| `dist/ultimate2026_bg.wasm` | 5.76 MB (2.17 MB gzip -9, no wasm-opt) |
| `dist/ultimate2026.js` (wasm-bindgen glue) | 47 KB |
| `src/index.js` (the API) | 15 KB |

## Loading it

```js
import { U26 } from "ultimate2026";          // or "./node_modules/ultimate2026/src/index.js"
const u26 = await U26.init();
```

- **Browser:** `init()` fetches `new URL("../dist/ultimate2026_bg.wasm", import.meta.url)` with
  `WebAssembly.instantiateStreaming`. Serve the package directory as-is: `src/`, `dist/` and `dist/snippets/` must
  keep their relative layout, and the server should send `.wasm` as `application/wasm`.
  - Bundlers: Vite and webpack 5 understand the `new URL(…, import.meta.url)` pattern and emit the `.wasm` asset.
    If yours does not, copy `dist/ultimate2026_bg.wasm` somewhere and pass its URL:
    `U26.init({ wasm: "/assets/ultimate2026_bg.wasm" })`.
  - `wasm` also accepts a `Response`, an `ArrayBuffer`/`Uint8Array` or a compiled `WebAssembly.Module`.
- **Node:** `init()` reads the same file from disk. There are no native dependencies.
- **Randomness:** randomness comes from `crypto.getRandomValues` (globalThis.crypto, which exists in browsers and
  Node ≥ 20). The build script patches the glue so the module needs no other host import.
- **Memory and stack:** the module uses a 16 MiB stack and grows to a few hundred MB for KEM-MAX keygen (Classic
  McEliece). Default Argon2id protection needs 1 GiB.
- **Time:** the module reads no clock. Bundle and handshake calls take `now` (Unix seconds), defaulting to
  `Date.now()`.

### Heavy calls belong in a worker

CSIDH-4096 runs about 50 s per group action in wasm. That covers `nike()`, `keygen("nike")`, the handshake
ephemerals and `keyInfo()` on a NIKE public key (validation takes about 5 s). Do not run these on a UI thread:

```js
import { U26Worker } from "ultimate2026/worker";
const w = await U26Worker.create();             // module Worker (browser) / worker_threads (Node)
const shared = await w.nike(mySk, peerPk);      // every stateless U26 method, returning promises
w.terminate();
```

`U26Worker.create({ url })` overrides the location of `src/worker.js`. Byte results are transferred, not copied.
The handshake objects are stateful and stay in the realm that created them. To run a handshake off the main
thread, write your own module worker that imports `U26` and drives it there.

## API

Byte inputs are `Uint8Array` (Node `Buffer` included), `ArrayBuffer`, typed-array views, or strings (encoded as
UTF-8). Every result is a `Uint8Array`. Errors are `U26Error` with a `code` that is one of `unsupported`, `crypto`
(failed check), `component`, `decode` (malformed or non-canonical input) or `param`. Full types are in
`src/index.d.ts`.

| Method | |
|---|---|
| `U26.init({wasm?})` | load once; returns the handle |
| `components()` | `[{id, hex, name, role, supported}]`, 46 entries |
| `keygen("sig"\|"kem"\|"nike"\|"kem-eph")` | private key object (embeds its public key) |
| `publicKey(sk)`, `fingerprint(obj)`, `displayId(obj)`, `keyInfo(key)` | `keyInfo` validates public keys fully |
| `sign(sk, msg, {ctx})`, `verify(pk, msg, sig, {ctx})` → boolean | strict AND |
| `kemEncaps(pk)` → `{ct, ms}`, `kemDecaps(sk, ct)` | implicit rejection |
| `encrypt(recipients, msg, {aad, anonymous, chunkSize})` | `recipients`: public keys or `{publicKey, anonymous}`; `anonymous`: indices or booleans |
| `decrypt(sk, data, {aad})` | |
| `signcrypt(senderSk, recipients, msg, {aad, anonymous})`, `decryptVerify(sk, senderPk, data, {aad})` | |
| `nike(sk, peerPk, {validatePeer = true})` | 64-byte U26-NIKE secret |
| `bundleCreate({sigKey, kemPublicKey, nikePublicKey, userId, created?, expires?})` | |
| `bundleVerify(bundle, {now})` → fingerprint | |
| `bundleDecode(bundle, {now, validate = true})` | `{userId, created, expires, fingerprint, sigPublicKey, kemPublicKey, nikePublicKey, validated}`; `validate: false` only checks the structure |
| `protect(sk, pass, {testParams})`, `unprotect(blob, pass, {testMode})` | Argon2id + scrypt |
| `initiator({ownBundle, sigKey, nikeKey, peerBundle, prologue?, now?})` | returns a `HandshakeInitiator`: `writeMsg1()`, `readMsg2(m)`, `writeMsg3({cached})`, `seal(p, {final})`, `open(rec)` → `{payload, final}`, `sessionId`, `transcriptHash`, `free()` |
| `responder({ownBundle, sigKey, kemKey, nikeKey, prologue?, now?, knownBundles?})` | returns a `HandshakeResponder`: `readMsg1(m)`, `writeMsg2()`, `readMsg3(m)` → peer user id, `seal`, `open`, `peerUserId`, `sessionId`, `transcriptHash` |
| `x509SelfSigned({sigKey, subject, days, isCA, now})` | self-signed U26 certificate (DER); `subject` is RFC 4514 |
| `x509Issue({caKey, caCert, subjectPublicKey, subject, days, isCA, san, now})` | certificate for a U26 SIG/KEM/NIKE key, keyUsage per docs/x509.md |
| `csrCreate({key, signingKey?, subject})`, `x509IssueFromCsr({caKey, caCert, csr, days, now})` | CSRs; KEM/NIKE keys need `signingKey` |
| `x509Parse(derOrPem)` | JSON-able description of any certificate / CSR / CRL (U26 or not) |
| `x509Verify(obj, issuer?, {now})` → `{valid, reason}` | U26 via U26-SIG; others via purecrypto |
| `pemEncode(label, der)`, `pemDecode(text)` → `[{label, der}]`, `toPem(obj)`, `readObject(pemOrBinary)` | PEM (labels per docs/x509.md); every API also accepts PEM keys/certs |
| `runVectors(read, {parts, line, log})` | the official vector checker (shared Rust code) |
| `toHex(b)`, `fromHex(s)` | helpers |

## The `u26` CLI (`bin/u26.mjs`)

`node js/bin/u26.mjs …` implements `docs/cli.md` exactly, with impl name `wasm`:

- **Exit codes:** 0, 1 (a check failed), 2 (usage or malformed input), 3 (unsupported component).
- **Handshake:** `hs-initiate` and `hs-respond` speak the stdio framing.
- **Vectors:** `node js/bin/u26.mjs vectors ../vectors [parts]` runs the same checker code as the Rust
  `u26 vectors`, compiled to wasm, so its PASS/FAIL/SKIP output is identical.
