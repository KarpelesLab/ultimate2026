// X.509 / PEM (docs/x509.md) through the wasm API.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { U26 } from "../src/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const rd = (p) => readFileSync(path.resolve(here, "../../vectors/keys", p));
const u26 = await U26.init();
const NOW = 1796256000;

test("U26 CA → CSR for a KEM key → certificate → verify; tampering is rejected", () => {
  const caKey = rd("alice.sig.key");
  const ca = u26.x509SelfSigned({ sigKey: caKey, subject: "CN=U26 Root,O=Example", days: 3650, isCA: true, now: NOW });
  assert.deepEqual(u26.x509Verify(ca, null, { now: NOW }), { valid: true, reason: "ok" });
  const info = u26.x509Parse(ca);
  assert.equal(info.kind, "certificate");
  assert.equal(info.subject, "CN=U26 Root,O=Example");
  assert.equal(info.publicKey.u26.profileName, "U26-SIG-MAX");
  assert.equal(info.signatureAlgorithm.name, "id-u26-sig-max");
  assert.deepEqual(info.extensions.find((e) => e.name === "basicConstraints").value, { cA: true, pathLen: null });

  const csr = u26.csrCreate({ key: rd("bob.kem.key"), signingKey: rd("bob.sig.key"), subject: "CN=bob" });
  assert.equal(u26.x509Verify(csr).valid, true);
  assert.equal(u26.x509Parse(csr).attributes[0].name, "id-u26-at-signing-key");
  const leaf = u26.x509IssueFromCsr({ caKey, caCert: ca, csr, days: 30, now: NOW });
  assert.deepEqual(u26.x509Verify(leaf, ca, { now: NOW + 60 }), { valid: true, reason: "ok" });
  const li = u26.x509Parse(leaf);
  assert.deepEqual(li.extensions.find((e) => e.name === "keyUsage").value, ["keyEncipherment"]);
  assert.equal(li.publicKey.u26.kind, "kem");
  assert.equal(u26.x509Verify(leaf, ca, { now: NOW + 31 * 86400 }).reason, "expired");

  const bad = leaf.slice();
  const i = Buffer.from(bad).indexOf("bob");
  bad[i] = 0x42;
  const v = u26.x509Verify(bad, ca, { now: NOW + 60 });
  assert.equal(v.valid, false);
  assert.match(v.reason, /^signature invalid/);
});

test("direct issue with SAN, PEM round trips and label checks", () => {
  const caKey = rd("alice.sig.key");
  const ca = u26.x509SelfSigned({ sigKey: caKey, subject: "CN=Root", isCA: true, now: NOW });
  const nikePub = u26.publicKey(rd("bob.nike.key"));
  const cert = u26.x509Issue({ caKey, caCert: u26.toPem(ca), subjectPublicKey: u26.toPem(nikePub), subject: "CN=n", san: ["n.example", "10.0.0.1"], now: NOW });
  const san = u26.x509Parse(u26.toPem(cert)).extensions.find((e) => e.name === "subjectAltName").value;
  assert.deepEqual(san, ["DNS:n.example", "IP:10.0.0.1"]);
  const pem = u26.toPem(cert);
  assert.ok(pem.startsWith("-----BEGIN CERTIFICATE-----\n"));
  assert.ok(u26.toPem(nikePub).startsWith("-----BEGIN U26 PUBLIC KEY-----"));
  const blocks = u26.pemDecode(pem + u26.toPem(nikePub));
  assert.deepEqual(blocks.map((b) => b.label), ["CERTIFICATE", "U26 PUBLIC KEY"]);
  assert.deepEqual(blocks[1].der, nikePub);
  assert.deepEqual(u26.readObject(u26.toPem(nikePub)), nikePub);
  assert.throws(() => u26.pemDecode(u26.pemEncode("U26 PRIVATE KEY", nikePub)), (e) => e.code === "decode");
});

test("ordinary certificates (made with purecrypto, ECDSA P-256) parse and verify", () => {
  const pem = `-----BEGIN CERTIFICATE-----
MIIBdTCCARqgAwIBAgIBKjAKBggqhkjOPQQDAjAsMRAwDgYDVQQKDAdFeGFtcGxl
MRgwFgYDVQQDDA9wdXJlY3J5cHRvIHRlc3QwIBcNMjMxMTE0MjIxMzIwWhgPMjA5
NjEwMDIwNzA2NDBaMCwxEDAOBgNVBAoMB0V4YW1wbGUxGDAWBgNVBAMMD3B1cmVj
cnlwdG8gdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHAp80FENbAAWcbO
e8+10DotiMvGkVfL9PrNhrKMommi7KLAXP50yf61bva2bVpBHap89z/MLt3O+QSS
z1ER4w6jKzApMA8GA1UdEwEB/wQFMAMBAf8wFgYDVR0RBA8wDYILZXhhbXBsZS5j
b20wCgYIKoZIzj0EAwIDSQAwRgIhAMPFeGYKdwFlbJXeuFxvAMtJVTLbTZc1Gfuj
z9TSDeiuAiEAtuGJkxvCsyj6HsKbYZwiwbj9SIU3PPdzAVAtmei2qy0=
-----END CERTIFICATE-----`;
  const i = u26.x509Parse(pem);
  assert.equal(i.kind, "certificate");
  assert.equal(i.subject, "CN=purecrypto test,O=Example");
  assert.equal(i.publicKey.algorithm.name, "ecPublicKey");
  assert.equal(i.publicKey.curve, "prime256v1");
  assert.equal(i.signatureAlgorithm.name, "ecdsa-with-SHA256");
  assert.equal(i.fingerprints.sha256.length, 64);
  assert.deepEqual(u26.x509Verify(pem, null, { now: NOW }), { valid: true, reason: "ok" });
  assert.equal(u26.x509Verify(pem, null, { now: 4100000000 }).reason, "expired");
});
