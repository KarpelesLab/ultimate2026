// Promise-based client for ./worker.js: every stateless U26 method, off the main thread.
//
//   import { U26Worker } from "ultimate2026/worker";
//   const u = await U26Worker.create();          // browser: module worker from this package
//   const k = await u.nike(sk, peerPk);          // CSIDH runs in the worker
//   u.terminate();
import { U26Error } from "./index.js";

export class U26Worker {
  /**
   * @param {{url?: URL|string}} [opts] location of worker.js (default: next to this file)
   * @returns {Promise<U26Worker & Record<string, (...args: any[]) => Promise<any>>>}
   */
  static async create(opts = {}) {
    const url = opts.url || new URL("./worker.js", import.meta.url);
    let worker, on;
    if (typeof Worker === "function" && typeof window !== "undefined") {
      worker = new Worker(url, { type: "module" });
      on = (f) => { worker.onmessage = (ev) => f(ev.data); };
    } else {
      const { Worker: NodeWorker } = await import(/* webpackIgnore: true */ /* @vite-ignore */ "node:worker_threads");
      worker = new NodeWorker(url);
      on = (f) => worker.on("message", f);
    }
    const self = new U26Worker(worker, on);
    return new Proxy(self, {
      get(t, prop) {
        if (prop in t || typeof prop !== "string" || prop === "then") return t[prop];
        return (...args) => t.call(prop, ...args);
      },
    });
  }

  constructor(worker, on) {
    this._worker = worker;
    this._next = 1;
    this._pending = new Map();
    on((m) => {
      const p = this._pending.get(m.id);
      if (!p) return;
      this._pending.delete(m.id);
      if (m.error) p.reject(new U26Error(m.error.code, m.error.message));
      else p.resolve(m.result);
    });
  }

  /** Calls a U26 method by name in the worker. */
  call(method, ...args) {
    const id = this._next++;
    return new Promise((resolve, reject) => {
      this._pending.set(id, { resolve, reject });
      this._worker.postMessage({ id, method, args });
    });
  }

  /** Stops the worker (pending calls never settle). */
  terminate() {
    this._worker.terminate();
  }
}
