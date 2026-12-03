/** Anything accepted as bytes: Uint8Array (incl. Node Buffer), ArrayBuffer, typed-array view, or a UTF-8 string. */
export type BytesLike = Uint8Array | ArrayBuffer | ArrayBufferView | string;
export type Kind = "sig" | "kem" | "nike" | "kem-eph";
export type ErrorCode = "unsupported" | "crypto" | "component" | "decode" | "param";

/** Thrown by every operation. `unsupported`: the profile needs a component this build lacks. */
export class U26Error extends Error {
  constructor(code: ErrorCode, message: string);
  readonly code: ErrorCode;
}

export interface ComponentInfo {
  id: number;
  hex: string;
  name: string;
  role: "sig" | "kem" | "nike";
  supported: boolean;
}

export interface KeyInfo {
  object: "public" | "private";
  kind: "sig" | "kem" | "nike";
  profile: number;
  profileName: string;
}

export type Recipient = BytesLike | { publicKey: BytesLike; anonymous?: boolean };

export interface BundleInfo {
  userId: string;
  created: number;
  expires: number;
  fingerprint: Uint8Array;
  sigPublicKey: Uint8Array;
  kemPublicKey: Uint8Array;
  nikePublicKey: Uint8Array;
  validated: boolean;
}

export interface X509Extension {
  name: string;
  oid: string;
  critical: boolean;
  /** Decoded for basicConstraints ({cA, pathLen}), keyUsage / extKeyUsage / subjectAltName (string[]),
   *  subjectKeyIdentifier (hex), authorityKeyIdentifier ({keyIdentifier}); hex (≤ 64 bytes) otherwise. */
  value: unknown;
}

export interface X509PublicKeyInfo {
  algorithm: { name: string; oid: string };
  keyBytes: number;
  u26?: { kind: "sig" | "kem" | "nike"; profile: number; profileName: string; displayId: string; components: number };
  rsaBits?: number;
  curve?: string;
}

export interface X509Info {
  kind: "certificate" | "csr" | "crl";
  version: number;
  serial?: string;
  subject: string | null;
  issuer: string | null;
  validity?: Record<string, string | number | null>;
  publicKey?: X509PublicKeyInfo;
  signatureAlgorithm: { name: string; oid: string };
  extensions: X509Extension[];
  attributes?: { name: string; oid: string; publicKey?: X509PublicKeyInfo }[];
  revokedCount?: number;
  sizes: { total: number; tbs: number; publicKeyInfo: number; signature: number };
  fingerprints: { sha256: string; publicKeySha256?: string };
}

export const KINDS: readonly Kind[];

export class U26 {
  /** Loads the WebAssembly module (once). Browser default: fetch `dist/ultimate2026_bg.wasm` next to the package; Node: read it from disk. */
  static init(options?: { wasm?: URL | string | Response | BufferSource | WebAssembly.Module }): Promise<U26>;

  components(): ComponentInfo[];
  keygen(kind: Kind): Uint8Array;
  publicKey(privateKey: BytesLike): Uint8Array;
  fingerprint(object: BytesLike): Uint8Array;
  displayId(object: BytesLike): string;
  keyInfo(key: BytesLike): KeyInfo;

  sign(privateKey: BytesLike, msg: BytesLike, opts?: { ctx?: BytesLike }): Uint8Array;
  verify(publicKey: BytesLike, msg: BytesLike, signature: BytesLike, opts?: { ctx?: BytesLike }): boolean;

  kemEncaps(publicKey: BytesLike): { ct: Uint8Array; ms: Uint8Array };
  kemDecaps(privateKey: BytesLike, ct: BytesLike): Uint8Array;

  encrypt(
    recipients: Recipient[],
    msg: BytesLike,
    opts?: { aad?: BytesLike; anonymous?: (number | boolean)[]; chunkSize?: number },
  ): Uint8Array;
  decrypt(privateKey: BytesLike, data: BytesLike, opts?: { aad?: BytesLike }): Uint8Array;
  signcrypt(
    senderPrivateKey: BytesLike,
    recipients: Recipient[],
    msg: BytesLike,
    opts?: { aad?: BytesLike; anonymous?: (number | boolean)[] },
  ): Uint8Array;
  decryptVerify(privateKey: BytesLike, senderPublicKey: BytesLike, data: BytesLike, opts?: { aad?: BytesLike }): Uint8Array;

  /** CSIDH-heavy: run in a worker (see `ultimate2026/worker`). */
  nike(privateKey: BytesLike, peerPublicKey: BytesLike, opts?: { validatePeer?: boolean }): Uint8Array;

  bundleCreate(p: {
    sigKey: BytesLike;
    kemPublicKey: BytesLike;
    nikePublicKey: BytesLike;
    userId: string;
    created?: number;
    expires?: number;
  }): Uint8Array;
  bundleVerify(bundle: BytesLike, opts?: { now?: number }): Uint8Array;
  bundleDecode(bundle: BytesLike, opts?: { now?: number; validate?: boolean }): BundleInfo;

  protect(privateKey: BytesLike, passphrase: BytesLike, opts?: { testParams?: boolean }): Uint8Array;
  unprotect(blob: BytesLike, passphrase: BytesLike, opts?: { testMode?: boolean }): Uint8Array;

  initiator(p: {
    ownBundle: BytesLike;
    sigKey: BytesLike;
    nikeKey: BytesLike;
    peerBundle: BytesLike;
    prologue?: BytesLike;
    now?: number;
  }): HandshakeInitiator;
  responder(p: {
    ownBundle: BytesLike;
    sigKey: BytesLike;
    kemKey: BytesLike;
    nikeKey: BytesLike;
    prologue?: BytesLike;
    now?: number;
    knownBundles?: BytesLike[];
  }): HandshakeResponder;

  x509SelfSigned(p: { sigKey: BytesLike; subject: string; days?: number; isCA?: boolean; now?: number }): Uint8Array;
  x509Issue(p: {
    caKey: BytesLike;
    caCert: BytesLike;
    subjectPublicKey: BytesLike;
    subject: string;
    days?: number;
    isCA?: boolean;
    san?: string[];
    now?: number;
  }): Uint8Array;
  csrCreate(p: { key: BytesLike; signingKey?: BytesLike; subject: string }): Uint8Array;
  x509IssueFromCsr(p: { caKey: BytesLike; caCert: BytesLike; csr: BytesLike; days?: number; now?: number }): Uint8Array;
  x509Parse(derOrPem: BytesLike): X509Info;
  x509Verify(certOrCsr: BytesLike, issuer?: BytesLike | null, opts?: { now?: number }): { valid: boolean; reason: string };
  pemEncode(label: string, der: BytesLike): string;
  pemDecode(text: string | BytesLike): { label: string; der: Uint8Array }[];
  toPem(object: BytesLike): string;
  readObject(pemOrBinary: BytesLike): Uint8Array;

  runVectors(
    read: (path: string) => BytesLike,
    opts?: { line?: (s: string) => void; log?: (s: string) => void; parts?: string },
  ): number;
}

declare class Transport {
  seal(payload: BytesLike, opts?: { final?: boolean }): Uint8Array;
  open(record: BytesLike): { payload: Uint8Array; final: boolean };
  readonly sessionId: Uint8Array;
  readonly transcriptHash: Uint8Array;
  free(): void;
}

export class HandshakeInitiator extends Transport {
  writeMsg1(): Uint8Array;
  readMsg2(msg: BytesLike): void;
  writeMsg3(opts?: { cached?: boolean }): Uint8Array;
}

export class HandshakeResponder extends Transport {
  readMsg1(msg: BytesLike): void;
  writeMsg2(): Uint8Array;
  readMsg3(msg: BytesLike): string;
  readonly peerUserId: string;
}

export function toHex(b: BytesLike): string;
export function fromHex(s: string): Uint8Array;
export default U26;
