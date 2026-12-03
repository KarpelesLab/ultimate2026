// node --test test/            (U26_SLOW=1 also runs the CSIDH-heavy tests)
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { U26, U26Error, toHex, fromHex, KINDS } from "../src/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const vec = path.resolve(here, "../../vectors");
const rd = (p) => readFileSync(path.join(vec, p));
const slow = !!process.env.U26_SLOW;
const u26 = await U26.init();

test("components() lists all 46 with supported flags", () => {
  const c = u26.components();
  assert.equal(c.length, 46);
  assert.deepEqual(c.filter((x) => !x.supported), []);
  assert.equal(c.filter((x) => x.role === "kem").length, 15);
  assert.deepEqual([...KINDS], ["sig", "kem", "nike", "kem-eph"]);
});

test("hex helpers, fingerprint and displayId", () => {
  assert.equal(toHex(fromHex("00ff10")), "00ff10");
  const b = rd("keys/alice.bundle");
  assert.equal(u26.fingerprint(b).length, 192);
  assert.match(u26.displayId(b), /^[0-9a-f]{32}$/);
});

test("KEM-EPH key generation, key info and composite KEM", () => {
  const sk = u26.keygen("kem-eph");
  const pk = u26.publicKey(sk);
  assert.deepEqual(u26.keyInfo(pk), { object: "public", kind: "kem", profile: 4, profileName: "U26-KEM-EPH" });
  assert.equal(u26.keyInfo(sk).object, "private");
  const { ct, ms } = u26.kemEncaps(pk);
  assert.equal(ms.length, 64);
  assert.deepEqual(u26.kemDecaps(sk, ct), ms);
  const bad = ct.slice();
  bad[Math.floor(bad.length / 3)] ^= 0x40;
  assert.notDeepEqual(u26.kemDecaps(sk, bad), ms); // implicit rejection
  assert.throws(() => u26.kemDecaps(sk, ct.subarray(1)), (e) => e instanceof U26Error && e.code === "decode");
});

test("encrypt / decrypt: two recipients, anonymous, chunked, aad", () => {
  const sk = rd("keys/alice.kem.key");
  const pk = u26.publicKey(sk);
  const msg = new Uint8Array(150000).map((_, i) => i % 251);
  const c = u26.encrypt([pk, { publicKey: pk, anonymous: true }], msg, { aad: "ctx", chunkSize: 65536 });
  assert.deepEqual(u26.decrypt(sk, c, { aad: "ctx" }), msg);
  assert.throws(() => u26.decrypt(sk, c, { aad: "other" }), (e) => e.code === "crypto");
  assert.deepEqual(u26.decrypt(sk, u26.encrypt([pk], "", {}), {}), new Uint8Array());
  assert.throws(() => u26.encrypt([pk], "x", { chunkSize: 1000 }), (e) => e.code === "param");
  const eph = u26.publicKey(u26.keygen("kem-eph"));
  assert.throws(() => u26.encrypt([eph], "x"), (e) => e.code === "param");
});

test("composite signatures, bundles and signcrypt", () => {
  const sk = u26.keygen("sig");
  const pk = u26.publicKey(sk);
  const s = u26.sign(sk, "message", { ctx: "ctx" });
  assert.equal(s.length, 164162);
  assert.equal(u26.verify(pk, "message", s, { ctx: "ctx" }), true);
  assert.equal(u26.verify(pk, "message", s, { ctx: "ctX" }), false);
  assert.equal(u26.verify(pk, "messagE", s, { ctx: "ctx" }), false);
  // The official vectors verify too.
  assert.equal(u26.verify(u26.publicKey(rd("keys/alice.sig.key")), "", rd("data/sig-empty.sig")), true);
  // Official bundles validate at the vector time.
  assert.deepEqual(u26.bundleVerify(rd("keys/alice.bundle"), { now: 1796256000 }), u26.fingerprint(rd("keys/alice.bundle")));
  const b = u26.bundleDecode(rd("keys/alice.bundle"), { now: 1796256000 });
  assert.equal(b.userId, "alice@example.invalid");
  assert.equal(b.validated, true);
  assert.throws(() => u26.bundleVerify(rd("keys/alice.bundle"), { now: 4e9 }), (e) => e.code === "crypto");
  // Bundle creation + signcrypt with our own signing key.
  const kemSk = rd("keys/alice.kem.key"), kemPk = u26.publicKey(kemSk);
  const nikePk = u26.publicKey(rd("keys/alice.nike.key"));
  const nb = u26.bundleCreate({ sigKey: sk, kemPublicKey: kemPk, nikePublicKey: nikePk, userId: "me", created: 1000 });
  assert.equal(u26.bundleDecode(nb, { validate: false }).userId, "me");
  const c = u26.signcrypt(sk, [kemPk], "secret", { aad: "a" });
  assert.deepEqual(new TextDecoder().decode(u26.decryptVerify(kemSk, pk, c, { aad: "a" })), "secret");
  const other = u26.publicKey(rd("keys/bob.sig.key"));
  assert.throws(() => u26.decryptVerify(kemSk, other, c, { aad: "a" }), (e) => e.code === "crypto");
});

test("protect / unprotect (test parameters) and the official vector", () => {
  const key = rd("keys/alice.nike.key");
  const p = u26.protect(key, "pw", { testParams: true });
  assert.deepEqual(u26.unprotect(p, "pw", { testMode: true }), new Uint8Array(key));
  assert.throws(() => u26.unprotect(p, "pX", { testMode: true }), (e) => e.code === "crypto");
  assert.throws(() => u26.unprotect(p, "pw"), (e) => e.code === "crypto");
  const pass = fromHex(JSON.parse(rd("protect.json")).cases[0].passphrase);
  assert.deepEqual(u26.unprotect(rd("data/protected-alice-nike.u26"), pass, { testMode: true }), new Uint8Array(key));
});

test("vector checker in wasm: primitives without CSIDH, protect, keys", () => {
  const lines = [];
  const code = u26.runVectors((p) => rd(p), { parts: "manifest,protect", line: (s) => lines.push(s) });
  assert.equal(code, 0);
  assert.ok(lines.at(-1).endsWith("0 failed, 0 skipped"), lines.at(-1));
});

test("CLI: exit codes per docs/cli.md", () => {
  const cli = path.resolve(here, "../bin/u26.mjs");
  const run = (...a) => spawnSync(process.execPath, [cli, ...a], { encoding: "utf8" });
  assert.equal(run("verify", path.join(vec, "keys/alice.bundle"), "/dev/null", "/dev/null").status, 2);
  assert.equal(run("sign", "a", "b", "c", "--bogus", "1").status, 2);
  assert.equal(run("fingerprint", path.join(vec, "keys/alice.bundle")).stdout, toHex(u26.fingerprint(rd("keys/alice.bundle"))) + "\n");
  assert.equal(run("bundle-verify", path.join(vec, "keys/alice.bundle"), "--now=4000000000").status, 1);
  assert.equal(run("nosuch").status, 2);
});

test("worker helper runs stateless calls off the main thread", async () => {
  const { U26Worker } = await import("../src/worker-client.js");
  const w = await U26Worker.create();
  try {
    const sk = await w.keygen("kem-eph");
    const { ct, ms } = await w.kemEncaps(await w.publicKey(sk));
    assert.deepEqual(await w.kemDecaps(sk, ct), ms);
    await assert.rejects(w.keygen("nope"), (e) => e.code === "param");
  } finally {
    w.terminate();
  }
});

test("NIKE with CSIDH-4096 matches nike.json (slow)", { skip: !slow && "set U26_SLOW=1" }, () => {
  const want = JSON.parse(rd("nike.json")).cases[0].shared;
  assert.equal(toHex(u26.nike(rd("keys/alice.nike.key"), u26.publicKey(rd("keys/bob.nike.key")))), want);
});

test("NIKE-MAX keygen and agreement round trip (slow)", { skip: !slow && "set U26_SLOW=1" }, () => {
  const a = u26.keygen("nike"), b = u26.keygen("nike");
  const pa = u26.publicKey(a), pb = u26.publicKey(b);
  assert.deepEqual(u26.nike(a, pb, { validatePeer: false }), u26.nike(b, pa, { validatePeer: false }));
});

void execFileSync;
