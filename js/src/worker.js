// Module worker running U26 off the main thread (browsers: `new Worker(url, {type: "module"})`;
// Node: `new worker_threads.Worker(url)`). Protocol: {id, method, args} → {id, result} | {id, error: {code, message}}.
// Only the stateless U26 methods are callable (not the handshake objects); results are transferred.
import { U26, U26Error } from "./index.js";

const ready = U26.init();
let port = globalThis.self && typeof globalThis.self.postMessage === "function" && typeof WorkerGlobalScope !== "undefined"
  ? globalThis.self : null;
if (!port) {
  const { parentPort } = await import(/* webpackIgnore: true */ /* @vite-ignore */ "node:worker_threads");
  port = { postMessage: (m, t) => parentPort.postMessage(m, t), set onmessage(f) { parentPort.on("message", (data) => f({ data })); } };
}

const ALLOWED = new Set([
  "components", "keygen", "publicKey", "fingerprint", "displayId", "keyInfo", "sign", "verify", "kemEncaps", "kemDecaps",
  "encrypt", "decrypt", "signcrypt", "decryptVerify", "nike", "bundleCreate", "bundleVerify", "bundleDecode", "protect", "unprotect",
  "x509SelfSigned", "x509Issue", "csrCreate", "x509IssueFromCsr", "x509Parse", "x509Verify", "pemEncode", "pemDecode", "toPem", "readObject",
]);

port.onmessage = async ({ data }) => {
  const { id, method, args } = data;
  try {
    if (!ALLOWED.has(method)) throw new U26Error("param", `method ${method} is not available in the worker`);
    const u26 = await ready;
    const result = u26[method](...(args || []));
    const transfer = result instanceof Uint8Array ? [result.buffer] : [];
    port.postMessage({ id, result }, transfer);
  } catch (e) {
    port.postMessage({ id, error: { code: e.code || "param", message: String(e.message || e) } });
  }
};
