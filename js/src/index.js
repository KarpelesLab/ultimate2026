// ultimate2026 (U26): composite public-key schemes (SPEC.md v0.2) in WebAssembly.
//
//   import { U26 } from "ultimate2026";
//   const u26 = await U26.init();            // browser: fetches dist/ultimate2026_bg.wasm
//   const sk = u26.keygen("kem");             // Node: reads it from disk
//
// Every byte argument accepts a Uint8Array (Node Buffers included), an ArrayBuffer
// or a string (encoded as UTF-8). Every byte result is a Uint8Array. Failures throw
// a `U26Error` whose `code` is "unsupported" | "crypto" | "component" | "decode" | "param".

import initWasm, * as w from "../dist/ultimate2026.js";

/** Error thrown by every U26 operation. */
export class U26Error extends Error {
  /**
   * @param {"unsupported"|"crypto"|"component"|"decode"|"param"} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = "U26Error";
    /** @type {"unsupported"|"crypto"|"component"|"decode"|"param"} */
    this.code = code;
  }
}

function convertError(e) {
  if (e instanceof U26Error) return e;
  const msg = String(e && e.message !== undefined ? e.message : e);
  const m = /^\[(unsupported|crypto|component|decode|param)\] ([\s\S]*)$/.exec(msg);
  return m ? new U26Error(m[1], m[2]) : e;
}

function call(f) {
  try {
    return f();
  } catch (e) {
    throw convertError(e);
  }
}

const enc = new TextEncoder();
/** @param {Uint8Array|ArrayBuffer|ArrayBufferView|string} x */
function bytes(x, name = "argument") {
  if (x instanceof Uint8Array) return x;
  if (typeof x === "string") return enc.encode(x);
  if (x instanceof ArrayBuffer) return new Uint8Array(x);
  if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
  if (x === undefined || x === null) return new Uint8Array();
  throw new U26Error("param", `${name}: expected bytes or a string`);
}

const nowSeconds = () => Math.floor(Date.now() / 1000);
const isNode = typeof process !== "undefined" && !!(process.versions && process.versions.node);

let initPromise = null;

/** Profiles accepted by `keygen`. */
export const KINDS = Object.freeze(["sig", "kem", "nike", "kem-eph"]);

/** The library handle. Create it with `await U26.init()`. */
export class U26 {
  /**
   * Loads and instantiates the WebAssembly module (once per realm).
   * @param {{wasm?: URL|string|Response|BufferSource|WebAssembly.Module}} [options]
   *   `wasm` overrides where the module comes from. Default: in browsers,
   *   `new URL("../dist/ultimate2026_bg.wasm", import.meta.url)` (fetched); in Node, that file read from disk.
   * @returns {Promise<U26>}
   */
  static async init(options = {}) {
    if (!initPromise) {
      initPromise = (async () => {
        let src = options.wasm;
        if (src === undefined) {
          const url = new URL("../dist/ultimate2026_bg.wasm", import.meta.url);
          if (isNode && url.protocol === "file:") {
            const { readFile } = await import(/* webpackIgnore: true */ /* @vite-ignore */ "node:fs/promises");
            src = await readFile(url);
          } else {
            src = url;
          }
        }
        await initWasm({ module_or_path: src });
      })();
      initPromise.catch(() => { initPromise = null; });
    }
    await initPromise;
    return new U26();
  }

  // ------------------------------------------------------------------ registry & keys

  /**
   * Every registered component and whether this build supports it.
   * @returns {{id: number, hex: string, name: string, role: "sig"|"kem"|"nike", supported: boolean}[]}
   */
  components() {
    return JSON.parse(w.components());
  }

  /**
   * Generates a composite private key (it embeds its public key).
   * `sig` = U26-SIG-MAX, `kem` = U26-KEM-MAX, `nike` = U26-NIKE-MAX (CSIDH: slow, use a worker),
   * `kem-eph` = U26-KEM-EPH.
   * @param {"sig"|"kem"|"nike"|"kem-eph"} kind
   * @returns {Uint8Array}
   */
  keygen(kind) {
    return call(() => w.keygen(kind));
  }

  /** The public key object of a private key. */
  publicKey(privateKey) {
    return call(() => w.pubkey(bytes(privateKey, "privateKey")));
  }

  /** `fpr(object)`, 192 bytes, for any U26 object. */
  fingerprint(object) {
    return w.fingerprint(bytes(object, "object"));
  }

  /** Display key id `hex(SHA3-256(fpr)[0:16])` (for humans only, never for security decisions). */
  displayId(object) {
    return w.display_id(bytes(object, "object"));
  }

  /**
   * Decodes a key object; public keys are fully validated (CSIDH: ~1 s natively, several seconds in wasm).
   * @returns {{object: "public"|"private", kind: "sig"|"kem"|"nike", profile: number, profileName: string}}
   */
  keyInfo(key) {
    return JSON.parse(call(() => w.key_info(bytes(key, "key"))));
  }

  // ------------------------------------------------------------------ signatures

  /**
   * U26-SIG signature over `msg`.
   * @param {{ctx?: Uint8Array|string}} [opts] application context (0–255 bytes, not stored in the signature)
   */
  sign(privateKey, msg, opts = {}) {
    return call(() => w.sign(bytes(privateKey, "privateKey"), bytes(msg, "msg"), bytes(opts.ctx, "ctx")));
  }

  /**
   * Strict AND verification. Returns false for an invalid signature; throws
   * `U26Error("unsupported")` when this build cannot verify the profile.
   * @param {{ctx?: Uint8Array|string}} [opts]
   * @returns {boolean}
   */
  verify(publicKey, msg, signature, opts = {}) {
    return call(() =>
      w.verify(bytes(publicKey, "publicKey"), bytes(msg, "msg"), bytes(signature, "signature"), bytes(opts.ctx, "ctx")));
  }

  // ------------------------------------------------------------------ KEM & encryption

  /** @returns {{ct: Uint8Array, ms: Uint8Array}} composite CT and 64-byte master secret */
  kemEncaps(publicKey) {
    return call(() => {
      const r = w.kem_encaps(bytes(publicKey, "publicKey"));
      try {
        return { ct: r.ct, ms: r.ms };
      } finally {
        r.free();
      }
    });
  }

  /** Master secret (implicit rejection: a corrupted CT yields an unrelated secret, not an error). */
  kemDecaps(privateKey, ct) {
    return call(() => w.kem_decaps(bytes(privateKey, "privateKey"), bytes(ct, "ct")));
  }

  #recipients(recipients, anonymous) {
    if (!Array.isArray(recipients) || recipients.length === 0) {
      throw new U26Error("param", "recipients must be a non-empty array");
    }
    const anon = new Set();
    if (Array.isArray(anonymous)) {
      anonymous.forEach((v, i) => {
        if (typeof v === "number") anon.add(v);
        else if (v) anon.add(i);
      });
    }
    const r = new w.Recipients();
    recipients.forEach((rc, i) => {
      const isObj = rc && !(rc instanceof Uint8Array) && !(rc instanceof ArrayBuffer) && typeof rc === "object" && "publicKey" in rc;
      const pk = isObj ? rc.publicKey : rc;
      const a = (isObj && !!rc.anonymous) || anon.has(i);
      call(() => r.add(bytes(pk, `recipients[${i}]`), a));
    });
    return r;
  }

  /**
   * U26-ENC encryption to one or more U26-KEM-MAX public keys.
   * @param {(Uint8Array|{publicKey: Uint8Array, anonymous?: boolean})[]} recipients
   * @param {{aad?: Uint8Array|string, anonymous?: (number|boolean)[], chunkSize?: number}} [opts]
   *   `anonymous`: indices (or a boolean per recipient) whose fingerprint is hidden.
   *   `chunkSize`: power of two in [2^16, 2^24], default 2^20.
   */
  encrypt(recipients, msg, opts = {}) {
    const r = this.#recipients(recipients, opts.anonymous);
    try {
      return call(() => w.encrypt(r, bytes(msg, "msg"), bytes(opts.aad, "aad"), opts.chunkSize ?? 0));
    } finally {
      r.free();
    }
  }

  /** @param {{aad?: Uint8Array|string}} [opts] */
  decrypt(privateKey, data, opts = {}) {
    return call(() => w.decrypt(bytes(privateKey, "privateKey"), bytes(data, "data"), bytes(opts.aad, "aad")));
  }

  /**
   * Sign-then-encrypt (SPEC §6.4).
   * @param {{aad?: Uint8Array|string, anonymous?: (number|boolean)[]}} [opts]
   */
  signcrypt(senderPrivateKey, recipients, msg, opts = {}) {
    const r = this.#recipients(recipients, opts.anonymous);
    try {
      return call(() => w.signcrypt(bytes(senderPrivateKey, "senderPrivateKey"), r, bytes(msg, "msg"), bytes(opts.aad, "aad")));
    } finally {
      r.free();
    }
  }

  /** Decrypts and checks the sender's signature. @param {{aad?: Uint8Array|string}} [opts] */
  decryptVerify(privateKey, senderPublicKey, data, opts = {}) {
    return call(() =>
      w.decrypt_verify(bytes(privateKey, "privateKey"), bytes(senderPublicKey, "senderPublicKey"), bytes(data, "data"), bytes(opts.aad, "aad")));
  }

  // ------------------------------------------------------------------ NIKE

  /**
   * U26-NIKE shared secret (64 bytes). CSIDH-heavy: ~15 s natively, ~100 s in wasm — use a worker.
   * @param {{validatePeer?: boolean}} [opts] set `validatePeer: false` only for a key already
   *   validated with `keyInfo` (saves the CSIDH supersingularity test).
   */
  nike(privateKey, peerPublicKey, opts = {}) {
    return call(() => w.nike_agree(bytes(privateKey, "privateKey"), bytes(peerPublicKey, "peerPublicKey"), opts.validatePeer !== false));
  }

  // ------------------------------------------------------------------ bundles

  /**
   * Creates a self-signed key bundle (SPEC §8.1).
   * @param {{sigKey: Uint8Array, kemPublicKey: Uint8Array, nikePublicKey: Uint8Array, userId: string, created?: number, expires?: number}} p
   */
  bundleCreate(p) {
    return call(() =>
      w.bundle_create(bytes(p.sigKey, "sigKey"), bytes(p.kemPublicKey, "kemPublicKey"), bytes(p.nikePublicKey, "nikePublicKey"),
        String(p.userId), p.created ?? nowSeconds(), p.expires ?? 0));
  }

  /**
   * Validates a bundle at `now` (default: the current time); returns its fingerprint.
   * @param {{now?: number}} [opts]
   */
  bundleVerify(bundle, opts = {}) {
    return call(() => w.bundle_verify(bytes(bundle, "bundle"), opts.now ?? nowSeconds()));
  }

  /**
   * Decodes a bundle. With `validate: true` (default) it is validated at `now` first.
   * @param {{now?: number, validate?: boolean}} [opts]
   * @returns {{userId: string, created: number, expires: number, fingerprint: Uint8Array, sigPublicKey: Uint8Array, kemPublicKey: Uint8Array, nikePublicKey: Uint8Array, validated: boolean}}
   */
  bundleDecode(bundle, opts = {}) {
    const validate = opts.validate !== false;
    return call(() => {
      const b = w.bundle_decode(bytes(bundle, "bundle"), validate ? (opts.now ?? nowSeconds()) : undefined);
      try {
        return {
          userId: b.userId, created: b.created, expires: b.expires, fingerprint: b.fingerprint,
          sigPublicKey: b.sigPublicKey, kemPublicKey: b.kemPublicKey, nikePublicKey: b.nikePublicKey, validated: validate,
        };
      } finally {
        b.free();
      }
    });
  }

  // ------------------------------------------------------------------ protected keys

  /**
   * Passphrase-protects a private key (Argon2id 1 GiB + scrypt 2^20 by default: slow and memory hungry).
   * @param {{testParams?: boolean}} [opts] tiny test-mode parameters (never for real keys)
   */
  protect(privateKey, passphrase, opts = {}) {
    return call(() => w.protect_key(bytes(privateKey, "privateKey"), bytes(passphrase, "passphrase"), !!opts.testParams));
  }

  /** @param {{testMode?: boolean}} [opts] accept below-minimum (test) parameters */
  unprotect(blob, passphrase, opts = {}) {
    return call(() => w.unprotect_key(bytes(blob, "blob"), bytes(passphrase, "passphrase"), !!opts.testMode));
  }

  // ------------------------------------------------------------------ handshake

  /**
   * Starts a U26-HS initiator. Generates ephemeral NIKE-MAX (CSIDH) and KEM-EPH keys: slow.
   * @param {{ownBundle: Uint8Array, sigKey: Uint8Array, nikeKey: Uint8Array, peerBundle: Uint8Array, prologue?: Uint8Array|string, now?: number}} p
   * @returns {HandshakeInitiator}
   */
  initiator(p) {
    return new HandshakeInitiator(call(() =>
      new w.HsInitiator(bytes(p.ownBundle, "ownBundle"), bytes(p.sigKey, "sigKey"), bytes(p.nikeKey, "nikeKey"),
        bytes(p.peerBundle, "peerBundle"), bytes(p.prologue, "prologue"), p.now ?? nowSeconds())));
  }

  /**
   * Starts a U26-HS responder.
   * @param {{ownBundle: Uint8Array, sigKey: Uint8Array, kemKey: Uint8Array, nikeKey: Uint8Array, prologue?: Uint8Array|string, now?: number, knownBundles?: Uint8Array[]}} p
   * @returns {HandshakeResponder}
   */
  responder(p) {
    const r = call(() =>
      new w.HsResponder(bytes(p.ownBundle, "ownBundle"), bytes(p.sigKey, "sigKey"), bytes(p.kemKey, "kemKey"),
        bytes(p.nikeKey, "nikeKey"), bytes(p.prologue, "prologue"), p.now ?? nowSeconds()));
    for (const b of p.knownBundles || []) call(() => r.addKnownBundle(bytes(b, "knownBundles[]")));
    return new HandshakeResponder(r);
  }

  // ------------------------------------------------------------------ X.509 and PEM (docs/x509.md)

  /**
   * Self-signed certificate (DER) for a U26-SIG-MAX key: a root CA with `isCA: true`.
   * @param {{sigKey: BytesLike, subject: string, days?: number, isCA?: boolean, now?: number}} p
   *   `subject` is an RFC 4514 string, e.g. `"CN=Example Root,O=Example,C=FR"`.
   */
  x509SelfSigned(p) {
    return call(() => w.x509_self_signed(bytes(p.sigKey, "sigKey"), String(p.subject), p.days ?? 365, !!p.isCA, p.now ?? nowSeconds()));
  }

  /**
   * Issues a certificate (DER) for a U26 SIG/KEM/NIKE public key, signed by a U26 CA.
   * keyUsage follows the key type (docs/x509.md); `san` entries become DNS / email / URI / IP names.
   * @param {{caKey: BytesLike, caCert: BytesLike, subjectPublicKey: BytesLike, subject: string, days?: number, isCA?: boolean, san?: string[], now?: number}} p
   */
  x509Issue(p) {
    return call(() =>
      w.x509_issue(bytes(p.caKey, "caKey"), bytes(p.caCert, "caCert"), bytes(p.subjectPublicKey, "subjectPublicKey"),
        String(p.subject), p.days ?? 365, !!p.isCA, (p.san || []).join("\n"), p.now ?? nowSeconds()));
  }

  /**
   * Certificate signing request (DER). A SIG key signs its own CSR; a KEM or NIKE key needs
   * `signingKey` (U26-SIG-MAX), carried in the `id-u26-at-signing-key` attribute.
   * @param {{key: BytesLike, signingKey?: BytesLike, subject: string}} p
   */
  csrCreate(p) {
    return call(() => w.csr_create(bytes(p.key, "key"), p.signingKey ? bytes(p.signingKey, "signingKey") : undefined, String(p.subject)));
  }

  /**
   * Verifies a CSR, then issues a certificate (DER) for its key and subject.
   * @param {{caKey: BytesLike, caCert: BytesLike, csr: BytesLike, days?: number, now?: number}} p
   */
  x509IssueFromCsr(p) {
    return call(() => w.x509_issue_from_csr(bytes(p.caKey, "caKey"), bytes(p.caCert, "caCert"), bytes(p.csr, "csr"), p.days ?? 365, p.now ?? nowSeconds()));
  }

  /**
   * Describes any certificate, CSR or CRL (DER bytes or PEM text), U26 or not.
   * @returns {object} kind, version, serial, subject, issuer, validity, publicKey, signatureAlgorithm,
   *   extensions, attributes (CSR), sizes, fingerprints
   */
  x509Parse(derOrPem) {
    return JSON.parse(call(() => w.x509_parse(bytes(derOrPem, "derOrPem"))));
  }

  /**
   * Verifies a certificate (against `issuer`, or itself when null), a CSR (issuer null) or a CRL.
   * U26 signatures use U26-SIG with the per-structure context; others go through purecrypto.
   * @param {{now?: number}} [opts]
   * @returns {{valid: boolean, reason: string}}
   */
  x509Verify(certOrCsr, issuer = null, opts = {}) {
    return JSON.parse(call(() =>
      w.x509_verify(bytes(certOrCsr, "certOrCsr"), issuer == null ? undefined : bytes(issuer, "issuer"), opts.now ?? nowSeconds())));
  }

  /** PEM text (64-column base64) with the given label. */
  pemEncode(label, der) {
    return w.pem_encode(String(label), bytes(der, "der"));
  }

  /**
   * Every PEM block in `text`; U26 labels are checked against the object header.
   * @returns {{label: string, der: Uint8Array}[]}
   */
  pemDecode(text) {
    const f = call(() => w.pem_decode_framed(typeof text === "string" ? text : new TextDecoder().decode(bytes(text))));
    const dv = new DataView(f.buffer, f.byteOffset, f.byteLength);
    const out = [];
    for (let o = 0; o < f.length;) {
      const ll = dv.getUint32(o); o += 4;
      const label = new TextDecoder().decode(f.subarray(o, o + ll)); o += ll;
      const dl = dv.getUint32(o); o += 4;
      out.push({ label, der: f.slice(o, o + dl) }); o += dl;
    }
    return out;
  }

  /** PEM text of any U26 object or X.509 structure, label chosen from its type. */
  toPem(object) {
    return call(() => w.to_pem(bytes(object, "object")));
  }

  /** Binary form of an object given as PEM (first block) or binary. */
  readObject(pemOrBinary) {
    return call(() => w.read_object(bytes(pemOrBinary, "pemOrBinary")));
  }

  // ------------------------------------------------------------------ vectors

  /**
   * Runs the official vector checker (same code and output as the Rust `u26 vectors`).
   * @param {(path: string) => Uint8Array} read reads a file relative to the vectors directory
   * @param {{line?: (s: string) => void, log?: (s: string) => void, parts?: string}} [opts]
   * @returns {number} exit code (0 iff nothing failed)
   */
  runVectors(read, opts = {}) {
    const files = { read: (p) => bytes(read(p)) };
    const sink = { line: opts.line || ((s) => console.log(s)), log: opts.log || (() => {}) };
    return w.run_vectors(files, sink, opts.parts);
  }
}

class Transport {
  constructor(h) {
    this._h = h;
  }
  /** Seals one transport record. @param {{final?: boolean}} [opts] */
  seal(payload, opts = {}) {
    return call(() => this._h.seal(bytes(payload, "payload"), !!opts.final));
  }
  /** Opens the next record. @returns {{payload: Uint8Array, final: boolean}} */
  open(record) {
    return call(() => {
      const payload = this._h.open(bytes(record, "record"));
      return { payload, final: this._h.lastFinal };
    });
  }
  /** THash("U26-HS-v1 session" || h), available after the handshake. */
  get sessionId() {
    return this._h.sessionId;
  }
  /** The transcript hash `h`. */
  get transcriptHash() {
    return this._h.transcriptHash;
  }
  /** Frees the WebAssembly-side state. */
  free() {
    this._h.free();
  }
}

/** Step-wise U26-HS initiator: `writeMsg1()`, `readMsg2(m)`, `writeMsg3()`, then `seal`/`open`. */
export class HandshakeInitiator extends Transport {
  writeMsg1() {
    return call(() => this._h.writeMsg1());
  }
  readMsg2(msg) {
    call(() => this._h.readMsg2(bytes(msg, "msg")));
  }
  /** @param {{cached?: boolean}} [opts] `cached`: send the bundle fingerprint instead of the bundle */
  writeMsg3(opts = {}) {
    return call(() => this._h.writeMsg3(!!opts.cached));
  }
}

/** Step-wise U26-HS responder: `readMsg1(m)`, `writeMsg2()`, `readMsg3(m)`, then `seal`/`open`. */
export class HandshakeResponder extends Transport {
  readMsg1(msg) {
    call(() => this._h.readMsg1(bytes(msg, "msg")));
  }
  writeMsg2() {
    return call(() => this._h.writeMsg2());
  }
  /** @returns {string} the initiator's user id (its bundle was validated) */
  readMsg3(msg) {
    return call(() => this._h.readMsg3(bytes(msg, "msg")));
  }
  get peerUserId() {
    return this._h.peerUserId;
  }
}

/** Lowercase hex of bytes. */
export function toHex(b) {
  return Array.from(bytes(b), (x) => x.toString(16).padStart(2, "0")).join("");
}

/** Bytes from (lowercase or uppercase) hex. */
export function fromHex(s) {
  if (s.length % 2 || /[^0-9a-fA-F]/.test(s)) throw new U26Error("param", "bad hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(2 * i, 2), 16);
  return out;
}

export default U26;
