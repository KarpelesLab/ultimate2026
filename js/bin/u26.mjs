#!/usr/bin/env node
// The `u26` command (docs/cli.md interop contract) on the WebAssembly build. Impl name: "wasm".
// Exit codes: 0 ok, 1 a cryptographic check failed, 2 usage / malformed input, 3 unsupported component.
import { readFileSync, writeFileSync, writeSync } from "node:fs";
import path from "node:path";
import { U26, toHex, fromHex } from "../src/index.js";

const IMPL = "wasm";
const FLAGS = new Set(["--test-params", "--test-mode", "--cached"]);
const OPTIONS = {
  sign: ["--ctx"], verify: ["--ctx"],
  encrypt: ["--aad", "--anon", "--chunk"], signcrypt: ["--aad", "--anon"],
  decrypt: ["--aad"], "decrypt-verify": ["--aad"],
  "bundle-create": ["--created", "--expires"], "bundle-verify": ["--now"],
  protect: ["--pass", "--test-params"], unprotect: ["--pass", "--test-mode"],
  "hs-initiate": ["--bundle", "--sig-key", "--nike-key", "--peer-bundle", "--prologue", "--cached", "--now", "--report"],
  "hs-respond": ["--bundle", "--sig-key", "--kem-key", "--nike-key", "--known-bundle", "--prologue", "--now", "--report"],
};

class Exit extends Error {
  constructor(code, message) {
    super(message);
    this.exit = code;
  }
}
const usage = (m) => new Exit(2, m);

function parseArgs(raw) {
  const a = { pos: [], opts: new Map(), flags: new Set() };
  for (let i = 0; i < raw.length; i++) {
    const s = raw[i];
    if (s.startsWith("--")) {
      if (FLAGS.has(s)) { a.flags.add(s); continue; }
      const eq = s.indexOf("=");
      let k = s, v;
      if (eq > 0) { k = s.slice(0, eq); v = s.slice(eq + 1); }
      else { if (i + 1 >= raw.length) throw usage(`${s} needs a value`); v = raw[++i]; }
      if (!a.opts.has(k)) a.opts.set(k, []);
      a.opts.get(k).push(v);
    } else a.pos.push(s);
  }
  return a;
}

const opt = (a, k) => { const v = a.opts.get(k); return v ? v[v.length - 1] : undefined; };
const req = (a, k) => { const v = opt(a, k); if (v === undefined) throw usage(`missing ${k}`); return v; };
const hexOpt = (a, k) => {
  const v = opt(a, k);
  if (v === undefined) return new Uint8Array();
  try { return fromHex(v); } catch { throw usage(`${k}: bad hex`); }
};
const intOpt = (a, k) => {
  const v = opt(a, k);
  if (v === undefined) return undefined;
  if (!/^\d+$/.test(v)) throw usage(`${k}: not an integer`);
  return Number(v);
};
const npos = (a, n) => { if (a.pos.length !== n) throw usage(`expected ${n} arguments, got ${a.pos.length}`); };
const minpos = (a, n) => { if (a.pos.length < n) throw usage(`expected at least ${n} arguments`); };
const now = () => Math.floor(Date.now() / 1000);

function read(p) {
  try { return readFileSync(p); } catch (e) { throw usage(`${p}: ${e.message}`); }
}
function write(p, d) {
  try { writeFileSync(p, d); } catch (e) { throw usage(`${p}: ${e.message}`); }
}
const outHex = (b) => writeSync(1, toHex(b) + "\n");

/** Non-check operation: crypto/component → 1, decode/param → 2, unsupported → 3. */
function op(f) {
  try { return f(); } catch (e) {
    if (e instanceof Exit) throw e;
    if (e.code === "unsupported") throw new Exit(3, e.message);
    if (e.code === "crypto" || e.code === "component") throw new Exit(1, e.message);
    throw new Exit(2, e.message || String(e));
  }
}
/** Check-type operation: any failure of the checked object → 1 (param → 2, unsupported → 3). */
function check(f) {
  try { return f(); } catch (e) {
    if (e instanceof Exit) throw e;
    if (e.code === "unsupported") throw new Exit(3, e.message);
    if (e.code === "param") throw new Exit(2, e.message);
    throw new Exit(1, e.message || String(e));
  }
}
/** Key files: malformed → 2, unsupported → 3. */
function loadKey(u26, p, want) {
  const b = read(p);
  try {
    const info = u26.keyInfo(b);
    if (info.object !== want) throw usage(`${p}: not a ${want} key`);
    return b;
  } catch (e) {
    if (e instanceof Exit) throw e;
    if (e.code === "unsupported") throw new Exit(3, `${p}: ${e.message}`);
    throw usage(`${p}: ${e.message}`);
  }
}
const priv = (u, p) => loadKey(u, p, "private");
const pub = (u, p) => loadKey(u, p, "public");

function anonFlags(spec, n) {
  const flags = new Array(n).fill(false);
  if (spec) for (const x of spec.split(",").filter(Boolean)) {
    if (!/^\d+$/.test(x.trim())) throw usage("--anon: bad index");
    const i = Number(x);
    if (i >= n) throw usage("--anon index out of range");
    flags[i] = true;
  }
  return flags;
}

// ------------------------------------------------------------------ stdio framing

const MAX_FRAME = 64 << 20;
class FrameReader {
  constructor() {
    this.buf = Buffer.alloc(0);
    this.waiters = [];
    this.ended = false;
    process.stdin.on("data", (d) => { this.buf = Buffer.concat([this.buf, d]); this.wake(); });
    process.stdin.on("end", () => { this.ended = true; this.wake(); });
    process.stdin.on("error", () => { this.ended = true; this.wake(); });
  }
  wake() { const w = this.waiters; this.waiters = []; w.forEach((f) => f()); }
  async take(n) {
    while (this.buf.length < n) {
      if (this.ended) throw new Exit(1, "peer closed the connection");
      await new Promise((r) => this.waiters.push(r));
    }
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }
  async frame() {
    const n = (await this.take(4)).readUInt32BE(0);
    if (n > MAX_FRAME) throw new Exit(1, "frame too large");
    return new Uint8Array(await this.take(n));
  }
}
function send(frame) {
  const h = Buffer.alloc(4);
  h.writeUInt32BE(frame.length, 0);
  writeSync(1, Buffer.concat([h, Buffer.from(frame)]));
}
function report(p, sid, h, received, peerUserId) {
  const r = { session_id: toHex(sid), h: toHex(h), received: new TextDecoder().decode(received) };
  if (peerUserId !== undefined) r.peer_user_id = peerUserId;
  write(p, JSON.stringify(r));
}

// ------------------------------------------------------------------ commands

async function run(u26, cmd, a) {
  switch (cmd) {
    case "keygen": {
      npos(a, 2);
      if (!["sig", "kem", "nike", "kem-eph"].includes(a.pos[0])) throw usage("keygen kind must be sig, kem, nike or kem-eph");
      return write(a.pos[1], op(() => u26.keygen(a.pos[0])));
    }
    case "pubkey":
      npos(a, 2);
      return write(a.pos[1], op(() => u26.publicKey(priv(u26, a.pos[0]))));
    case "fingerprint":
      npos(a, 1);
      return outHex(u26.fingerprint(read(a.pos[0])));
    case "sign": {
      npos(a, 3);
      const sk = priv(u26, a.pos[0]);
      return write(a.pos[2], op(() => u26.sign(sk, read(a.pos[1]), { ctx: hexOpt(a, "--ctx") })));
    }
    case "verify": {
      npos(a, 3);
      const pk = pub(u26, a.pos[0]);
      const ok = check(() => u26.verify(pk, read(a.pos[1]), read(a.pos[2]), { ctx: hexOpt(a, "--ctx") }));
      if (!ok) throw new Exit(1, "invalid signature");
      return;
    }
    case "kem-encaps": {
      npos(a, 2);
      const { ct, ms } = op(() => u26.kemEncaps(pub(u26, a.pos[0])));
      write(a.pos[1], ct);
      return outHex(ms);
    }
    case "kem-decaps": {
      npos(a, 2);
      const sk = priv(u26, a.pos[0]);
      return outHex(op(() => u26.kemDecaps(sk, read(a.pos[1]))));
    }
    case "encrypt": {
      minpos(a, 3);
      const pubs = a.pos.slice(2).map((p) => pub(u26, p));
      const chunkSize = intOpt(a, "--chunk") ?? (1 << 20);
      const anonymous = anonFlags(opt(a, "--anon"), pubs.length);
      return write(a.pos[0], op(() => u26.encrypt(pubs, read(a.pos[1]), { aad: hexOpt(a, "--aad"), anonymous, chunkSize })));
    }
    case "decrypt": {
      npos(a, 3);
      const sk = priv(u26, a.pos[0]);
      return write(a.pos[2], check(() => u26.decrypt(sk, read(a.pos[1]), { aad: hexOpt(a, "--aad") })));
    }
    case "signcrypt": {
      minpos(a, 4);
      const sender = priv(u26, a.pos[0]);
      const pubs = a.pos.slice(3).map((p) => pub(u26, p));
      const anonymous = anonFlags(opt(a, "--anon"), pubs.length);
      return write(a.pos[1], op(() => u26.signcrypt(sender, pubs, read(a.pos[2]), { aad: hexOpt(a, "--aad"), anonymous })));
    }
    case "decrypt-verify": {
      npos(a, 4);
      const sk = priv(u26, a.pos[0]);
      const sender = pub(u26, a.pos[1]);
      return write(a.pos[3], check(() => u26.decryptVerify(sk, sender, read(a.pos[2]), { aad: hexOpt(a, "--aad") })));
    }
    case "nike": {
      npos(a, 2);
      const sk = priv(u26, a.pos[0]);
      const peer = pub(u26, a.pos[1]); // validates the peer key (exit 2 if invalid)
      return outHex(op(() => u26.nike(sk, peer, { validatePeer: false })));
    }
    case "bundle-create": {
      npos(a, 5);
      const sigKey = priv(u26, a.pos[0]);
      const kemPublicKey = pub(u26, a.pos[1]);
      const nikePublicKey = pub(u26, a.pos[2]);
      const b = op(() => u26.bundleCreate({
        sigKey, kemPublicKey, nikePublicKey, userId: a.pos[3],
        created: intOpt(a, "--created") ?? now(), expires: intOpt(a, "--expires") ?? 0,
      }));
      return write(a.pos[4], b);
    }
    case "bundle-verify": {
      npos(a, 1);
      const t = intOpt(a, "--now") ?? now();
      return outHex(check(() => u26.bundleVerify(read(a.pos[0]), { now: t })));
    }
    case "protect": {
      npos(a, 2);
      req(a, "--pass");
      const testParams = a.flags.has("--test-params");
      return write(a.pos[1], op(() => u26.protect(read(a.pos[0]), hexOpt(a, "--pass"), { testParams })));
    }
    case "unprotect": {
      npos(a, 2);
      req(a, "--pass");
      return write(a.pos[1], check(() => u26.unprotect(read(a.pos[0]), hexOpt(a, "--pass"), { testMode: a.flags.has("--test-mode") })));
    }
    case "hs-initiate": {
      npos(a, 0);
      const t = intOpt(a, "--now") ?? now();
      const reportPath = req(a, "--report");
      const ownBundle = read(req(a, "--bundle")), peerBundle = read(req(a, "--peer-bundle"));
      const sigKey = priv(u26, req(a, "--sig-key")), nikeKey = priv(u26, req(a, "--nike-key"));
      const prologue = hexOpt(a, "--prologue");
      const rd = new FrameReader();
      const i = check(() => u26.initiator({ ownBundle, sigKey, nikeKey, peerBundle, prologue, now: t }));
      send(check(() => i.writeMsg1()));
      const m2 = await rd.frame();
      check(() => i.readMsg2(m2));
      send(check(() => i.writeMsg3({ cached: a.flags.has("--cached") })));
      send(check(() => i.seal(`ping from ${IMPL}`)));
      const rec = await rd.frame();
      const reply = check(() => i.open(rec));
      if (!reply.final) throw new Exit(1, "expected a final reply record");
      send(check(() => i.seal(new Uint8Array(), { final: true })));
      report(reportPath, i.sessionId, i.transcriptHash, reply.payload);
      process.stdin.destroy();
      return;
    }
    case "hs-respond": {
      npos(a, 0);
      const t = intOpt(a, "--now") ?? now();
      const reportPath = req(a, "--report");
      const ownBundle = read(req(a, "--bundle"));
      const knownBundles = (a.opts.get("--known-bundle") || []).map(read);
      const sigKey = priv(u26, req(a, "--sig-key")), kemKey = priv(u26, req(a, "--kem-key"));
      const nikeKey = priv(u26, req(a, "--nike-key"));
      const prologue = hexOpt(a, "--prologue");
      const rd = new FrameReader();
      const r = check(() => u26.responder({ ownBundle, sigKey, kemKey, nikeKey, prologue, now: t, knownBundles }));
      const m1 = await rd.frame();
      check(() => r.readMsg1(m1));
      send(check(() => r.writeMsg2()));
      const m3 = await rd.frame();
      const peerUserId = check(() => r.readMsg3(m3));
      const rec1 = await rd.frame();
      const ping = check(() => r.open(rec1));
      if (ping.final) throw new Exit(1, "ping must not be final");
      send(check(() => r.seal(`pong from ${IMPL}`, { final: true })));
      const rec2 = await rd.frame();
      const last = check(() => r.open(rec2));
      if (!last.final || last.payload.length !== 0) throw new Exit(1, "expected the initiator's empty final record");
      report(reportPath, r.sessionId, r.transcriptHash, ping.payload, peerUserId);
      process.stdin.destroy();
      return;
    }
    case "components":
      for (const c of u26.components()) {
        writeSync(1, `${c.hex} ${c.name.padEnd(30)} ${c.supported ? "supported" : "UNSUPPORTED"}\n`);
      }
      return;
    default:
      throw usage(`unknown command ${cmd}`);
  }
}

const HELP = `usage: u26 <command> ... (docs/cli.md; WebAssembly build, impl "wasm")
  keygen <sig|kem|nike|kem-eph> <out.key>   pubkey <in.key> <out.pub>   fingerprint <file>
  sign <key> <msg> <out.sig> [--ctx HEX]    verify <pub> <msg> <sig> [--ctx HEX]
  kem-encaps <pub> <out.ct>                  kem-decaps <key> <ct>
  encrypt <out> <msg> <pub>... [--aad HEX] [--anon I,J] [--chunk N]   decrypt <key> <in> <out> [--aad HEX]
  signcrypt <sender.key> <out> <msg> <pub>... [--aad HEX] [--anon I,J]
  decrypt-verify <key> <sender.pub> <in> <out> [--aad HEX]           nike <key> <peer.pub>
  bundle-create <sig.key> <kem.pub> <nike.pub> <user-id> <out> [--created T] [--expires T]
  bundle-verify <bundle> [--now T]
  protect <in> <out> --pass HEX [--test-params]    unprotect <in> <out> --pass HEX [--test-mode]
  hs-initiate --bundle B --sig-key K --nike-key K --peer-bundle B [--prologue HEX] [--cached] [--now T] --report OUT
  hs-respond --bundle B --sig-key K --kem-key K --nike-key K [--known-bundle B]... [--prologue HEX] [--now T] --report OUT
  vectors <dir> [part,part,...]              components`;

async function main(argv) {
  const cmd = argv[0];
  if (!cmd) { process.stderr.write(HELP + "\n"); return 2; }
  if (["-h", "--help", "help"].includes(cmd)) { writeSync(1, HELP + "\n"); return 0; }
  const u26 = await U26.init();
  if (cmd === "vectors") {
    const dir = argv[1];
    if (!dir) { process.stderr.write("usage: u26 vectors <dir> [parts]\n"); return 2; }
    const t0 = Date.now();
    return u26.runVectors((p) => readFileSync(path.join(dir, p)), {
      parts: argv[2],
      line: (s) => writeSync(1, s + "\n"),
      log: (s) => process.stderr.write(`${s} (${((Date.now() - t0) / 1000).toFixed(1)} s)\n`),
    });
  }
  try {
    const a = parseArgs(argv.slice(1));
    const allowed = OPTIONS[cmd] || [];
    for (const k of [...a.opts.keys(), ...a.flags]) if (!allowed.includes(k)) throw usage(`unknown option ${k} for ${cmd}`);
    await run(u26, cmd, a);
    return 0;
  } catch (e) {
    const code = e instanceof Exit ? e.exit : 2;
    process.stderr.write(`u26: ${e.message || e}\n`);
    return code;
  }
}

process.exitCode = await main(process.argv.slice(2));
