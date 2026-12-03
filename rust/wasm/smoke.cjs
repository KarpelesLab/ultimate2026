// Node smoke test of the wasm package: node wasm/smoke.cjs [pkg-dir] [vectors-dir]
const path = require("path"), fs = require("fs");
const pkg = require(path.resolve(process.argv[2] || "target/pkg-nodejs", "ultimate2026.js"));
const vec = path.resolve(process.argv[3] || "../vectors");
const t = (label, f) => { const t0 = Date.now(); const r = f(); console.log(`${label}: ok (${((Date.now() - t0) / 1000).toFixed(2)} s)`); return r; };
const eq = (a, b) => Buffer.from(a).equals(Buffer.from(b));
const comps = JSON.parse(pkg.components());
console.log("components:", comps.length, "unsupported:", comps.filter(c => !c.supported).map(c => c.name).join(", "));
const ek = t("keygen kem-eph", () => pkg.keygen("kem-eph"));
const epk = pkg.pubkey(ek);
const e = t("kem encaps", () => pkg.kem_encaps(epk));
if (!eq(t("kem decaps", () => pkg.kem_decaps(ek, e.ct)), e.ms)) throw new Error("KEM mismatch");
const aliceKem = fs.readFileSync(path.join(vec, "keys/alice.kem.key"));
const r = new pkg.Recipients(); r.add(pkg.pubkey(aliceKem), false); r.add(pkg.pubkey(aliceKem), true);
const msg = Buffer.from("hello from wasm");
const c = t("encrypt (2 recipients, KEM-MAX incl. RSA + McEliece)", () => pkg.encrypt(r, msg, Buffer.from("aad"), 65536));
if (!eq(t("decrypt", () => pkg.decrypt(aliceKem, c, Buffer.from("aad"))), msg)) throw new Error("decrypt mismatch");
try { pkg.decrypt(aliceKem, c, Buffer.from("bad")); throw new Error("wrong aad accepted"); } catch (x) { if (/accepted/.test(x.message)) throw x; }
const blob = t("protect (test params)", () => pkg.protect_key(aliceKem.subarray(0, 100), Buffer.from("pw"), true));
if (!eq(pkg.unprotect_key(blob, Buffer.from("pw"), true), aliceKem.subarray(0, 100))) throw new Error("unprotect");
const aliceSig = fs.readFileSync(path.join(vec, "keys/alice.sig.key"));
try { pkg.sign(aliceSig, msg, new Uint8Array()); throw new Error("sign should be unsupported"); }
catch (x) { if (!/unsupported component/.test(x.message)) throw x; console.log("sign: unsupported as expected:", x.message); }
if (process.env.U26_SMOKE_CSIDH) {
  const an = fs.readFileSync(path.join(vec, "keys/alice.nike.key")), bn = fs.readFileSync(path.join(vec, "keys/bob.nike.key"));
  const want = JSON.parse(fs.readFileSync(path.join(vec, "nike.json"))).cases[0].shared;
  const k = t("nike (incl. CSIDH-4096 validation + group action)", () => pkg.nike_agree(an, pkg.pubkey(bn)));
  if (Buffer.from(k).toString("hex") !== want) throw new Error("NIKE vector mismatch");
}
console.log("wasm smoke test passed");
