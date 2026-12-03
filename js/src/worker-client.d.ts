import type { U26 } from "./index.js";

type Async<T> = { [K in keyof T]: T[K] extends (...a: infer A) => infer R ? (...a: A) => Promise<R> : never };
type Stateless = Pick<U26,
  "components" | "keygen" | "publicKey" | "fingerprint" | "displayId" | "keyInfo" | "sign" | "verify" | "kemEncaps" |
  "kemDecaps" | "encrypt" | "decrypt" | "signcrypt" | "decryptVerify" | "nike" | "bundleCreate" | "bundleVerify" |
  "bundleDecode" | "protect" | "unprotect" | "x509SelfSigned" | "x509Issue" | "csrCreate" | "x509IssueFromCsr" |
  "x509Parse" | "x509Verify" | "pemEncode" | "pemDecode" | "toPem" | "readObject">;

/** Runs the stateless U26 methods in a module worker (browser) or worker thread (Node). */
export class U26Worker {
  static create(opts?: { url?: URL | string }): Promise<U26Worker & Async<Stateless>>;
  call(method: string, ...args: unknown[]): Promise<unknown>;
  terminate(): void;
}
