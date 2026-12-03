"""Official test vectors: generation and checking (format: vectors/README.md).

    python -m u26.vectors generate <dir>     # (re)generate the official vectors
    python -m u26.vectors check <dir>        # check every vector, exit 1 on any failure
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path

from . import bundle as u26bundle, csidh, enc, hs, kem, nike, protect, sig, sym
from . import components as comps
from .encoding import DecodeError, Reader, lbytes
from .keys import PrivateKey, PublicKey, fpr, generate

FORMAT_VERSION = 1
NOW = 1796256000  # 2026-12-03T00:00:00Z — the "current time" for bundle/handshake vectors
CREATED = 1796169600  # 2026-12-02T00:00:00Z
EXPIRES = 1891123200  # 2029-12-04T00:00:00Z


# ------------------------------------------------------------------------------ helpers

def h(b: bytes) -> str:
    return b.hex()


def uh(s: str) -> bytes:
    return bytes.fromhex(s)


def pattern(length: int) -> bytes:
    """The "mod251" message pattern: byte i = i mod 251."""
    return bytes(i % 251 for i in range(length))


def msg_spec(m: bytes) -> dict:
    if len(m) > 256 and m == pattern(len(m)):
        return {"pattern": "mod251", "length": len(m)}
    return {"hex": h(m)}


def msg_from_spec(spec: dict) -> bytes:
    if "hex" in spec:
        return uh(spec["hex"])
    if spec.get("pattern") == "mod251":
        return pattern(spec["length"])
    raise ValueError(f"unknown message spec {spec}")


def mutate(data: bytes, mutations: list[dict]) -> bytes:
    b = bytearray(data)
    for m in mutations:
        if m["op"] == "flip":
            b[m["offset"]] ^= m["mask"]
        elif m["op"] == "truncate":
            del b[m["length"]:]
        else:
            raise ValueError(f"unknown mutation {m}")
    return bytes(b)


def component_offset(obj: bytes, start: int, profile: int, alg: int) -> int:
    """Offset of the first value byte of component `alg` in a component list starting at `start`."""
    r = Reader(obj[start:])
    n = r.u16()
    for _ in range(n):
        a = r.u16()
        ln = r.u32()
        if a == alg:
            return start + r.pos
        r.take(ln)
    raise KeyError(alg)


class Out:
    def __init__(self, root: Path):
        self.root = root
        (root / "keys").mkdir(parents=True, exist_ok=True)
        (root / "data").mkdir(parents=True, exist_ok=True)
        self.files: dict[str, str] = {}

    def file(self, rel: str, data: bytes) -> str:
        (self.root / rel).write_bytes(data)
        self.files[rel] = hashlib.sha256(data).hexdigest()
        return rel

    def json(self, name: str, obj: dict) -> None:
        obj = {"format": FORMAT_VERSION, "spec": "ultimate2026 SPEC.md v0.2", **obj}
        (self.root / name).write_text(json.dumps(obj, indent=1) + "\n")


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# ------------------------------------------------------------------------------ generation

def gen_primitives(out: Out, alice_nike: PrivateKey, sqale: dict | None) -> None:
    rnd = secrets.token_bytes
    v: dict = {}
    v["thash"] = [{"input": h(x), "output": h(sym.thash(x))} for x in (b"", b"abc", pattern(1000))]
    v["kmac256"] = [
        {"key": h(bytes(range(0x40, 0x60))), "data": "00010203", "outbits": 512,
         "custom": h(b"My Tagged Application"),
         "output": h(sym.kmac256(bytes(range(0x40, 0x60)), bytes([0, 1, 2, 3]), 512, b"My Tagged Application"))},
        {"key": "", "data": h(b"empty key"), "outbits": 256, "custom": "",
         "output": h(sym.kmac256(b"", b"empty key", 256, b""))},
        {"key": h(b"k"), "data": h(pattern(300)), "outbits": 1024, "custom": h(b"U26-TKDF-v1"),
         "output": h(sym.kmac256(b"k", pattern(300), 1024, b"U26-TKDF-v1"))},
    ]
    v["tkdf"] = []
    for ikm, label, ln in [(b"", b"", 1), (b"U26-HS-v1", b"U26-HS-v1 init", 64), (rnd(64), b"label", 256),
                           (pattern(5000), b"x" * 300, 16320)]:
        v["tkdf"].append({"ikm": h(ikm), "label": h(label), "length": ln, "output": h(sym.tkdf(ikm, label, ln))})
    v["tmac"] = []
    for x in (b"", b"abc", pattern(2000)):
        k = rnd(128)
        v["tmac"].append({"key": h(k), "input": h(x), "tag": h(sym.tmac(k, x))})
    v["tstream"] = []
    for i, n in [(0, 1), (0, 1000), (7, 4096), (0xFFFFFFFF, 33)]:
        k = rnd(128)
        v["tstream"].append({"key": h(k), "index": i, "length": n, "output": h(sym.tstream(k, i, n))})
    v["dem_seal"] = []
    for i, final, p in [(0, 1, b""), (0, 0, pattern(1000)), (3, 1, b"last")]:
        secret, binding, aad = rnd(64), rnd(192), rnd(17)
        k_enc, k_mac = sym.dem_keys(secret, b"U26-test dem", binding)
        v["dem_seal"].append({"secret": h(secret), "label": h(b"U26-test dem"), "binding": h(binding),
                              "aad": h(aad), "index": i, "final": final, "plaintext": h(p),
                              "record": h(sym.dem_seal(k_enc, k_mac, binding, aad, i, final, p))})
    v["streebog512"] = [{"input": h(x), "output": h(comps.streebog512(x))}
                        for x in (b"012345678901234567890123456789012345678901234567890123456789012", b"", b"abc")]
    v["ffdhe8192_p"] = h(comps.ffdhe8192_p().to_bytes(1024, "big"))
    v["csidh_p"] = h(int(csidh.P).to_bytes(512, "big"))
    sk_c = alice_nike.component(0x2201)
    v["csidh"] = [{"A_in": h(bytes(512)), "sk": h(sk_c), "A_out": h(alice_nike.public.component(0x2201))}]
    v["csidh_exponents"] = []
    if sqale:
        for e in sqale["vectors"]:
            ex = "".join("+" if (i < 221 and (e["name"].endswith("allplus-221") or i % 3 == 0)) else
                         ("-" if i < 221 else "0") for i in range(csidh.N))
            v["csidh_exponents"].append({"name": e["name"], "source": "SQALE reference C code",
                                         "A_in": h(bytes(512)), "exponents": ex,
                                         "A_out": h(int(e["A_out_hex"], 16).to_bytes(512, "big"))})
    v["csidh_validate"] = [
        {"A": h(alice_nike.public.component(0x2201)), "valid": True},
        {"A": h(bytes(512)), "valid": True},
        {"A": h((2).to_bytes(512, "big")), "valid": False},
        {"A": h((int(csidh.P) - 2).to_bytes(512, "big")), "valid": False},
        {"A": h((123456789).to_bytes(512, "big")), "valid": False},
        {"A": h(int(csidh.P).to_bytes(512, "big")), "valid": False},
    ]
    out.json("primitives.json", v)


def gen_components(out: Out, keys: dict[str, PrivateKey]) -> None:
    a_sig, a_kem, a_nike, b_nike = keys["alice.sig"], keys["alice.kem"], keys["alice.nike"], keys["bob.nike"]
    v: dict = {"sig": [], "kem": [], "nike": []}
    msg = b"U26 component test message"
    for alg, sk_i in a_sig.parts:
        c = comps.SIG_COMPONENTS[alg]
        s = c.sign(sk_i, msg)
        v["sig"].append({"alg": alg, "name": c.name, "key": "alice.sig", "message": h(msg), "signature": h(s),
                         "valid": True})
        bad = bytearray(s)
        bad[len(bad) // 2] ^= 0x01
        v["sig"].append({"alg": alg, "name": c.name, "key": "alice.sig", "message": h(msg), "signature": h(bytes(bad)),
                         "valid": False})
    for alg, pk_i in a_kem.public.parts:
        c = comps.KEM_COMPONENTS[alg]
        ct, ss = c.encaps(pk_i)
        v["kem"].append({"alg": alg, "name": c.name, "key": "alice.kem", "ciphertext": h(ct), "shared_secret": h(ss)})
        bad = bytearray(ct)
        bad[len(bad) // 2] ^= 0x01
        ss_bad = c.decaps(a_kem.component(alg), bytes(bad))
        v["kem"].append({"alg": alg, "name": c.name, "key": "alice.kem", "ciphertext": h(bytes(bad)),
                         "shared_secret": h(ss_bad) if ss_bad is not None else None})
    for alg, sk_i in a_nike.parts:
        c = comps.NIKE_COMPONENTS[alg]
        log("  nike component", c.name)
        z = c.dh(sk_i, b_nike.public.component(alg))
        v["nike"].append({"alg": alg, "name": c.name, "key": "alice.nike", "peer": "bob.nike", "shared": h(z)})
    out.json("components.json", v)


def gen_sig(out: Out, keys) -> None:
    a, b = keys["alice.sig"], keys["bob.sig"]
    cases = []

    def add(name, key, m, ctx, s, valid, mutations=None, verify_key=None, note=None):
        rel = out.file(f"data/{name}.sig", s)
        c = {"name": name, "key": verify_key or key, "message": msg_spec(m), "ctx": h(ctx), "signature_file": rel,
             "valid": valid}
        if mutations:
            c["mutations"] = mutations
        if note:
            c["note"] = note
        cases.append(c)
        return s

    s1 = sig.sign(a, b"", b"")
    add("sig-empty", "alice.sig", b"", b"", s1, True)
    s2 = sig.sign(a, b"abc", b"U26 test vectors")
    add("sig-abc-ctx", "alice.sig", b"abc", b"U26 test vectors", s2, True)
    big = pattern(1 << 20)
    s3 = sig.sign(a, big, b"")
    add("sig-1MiB", "alice.sig", big, b"", s3, True)
    add("sig-wrong-ctx", "alice.sig", b"abc", b"U26 test vectorz", s2, False, note="ctx differs")
    add("sig-wrong-msg", "alice.sig", b"abd", b"U26 test vectors", s2, False, note="message differs")
    add("sig-wrong-key", "alice.sig", b"abc", b"U26 test vectors", s2, False, verify_key="bob.sig",
        note="signature bound to alice's fingerprint")
    start = 6 + 2 + 192 + 64
    for alg, _ in a.parts:
        off = component_offset(s2, start, a.profile, alg)
        add(f"sig-corrupt-{alg:04x}", "alice.sig", b"abc", b"U26 test vectors", s2, False,
            mutations=[{"op": "flip", "offset": off + 7, "mask": 0x10}],
            note=f"component {comps.SIG_COMPONENTS[alg].name} corrupted; every other component is valid")
    add("sig-corrupt-R", "alice.sig", b"abc", b"U26 test vectors", s2, False,
        mutations=[{"op": "flip", "offset": 6 + 2 + 192, "mask": 0x01}], note="randomizer R changed")
    add("sig-truncated", "alice.sig", b"abc", b"U26 test vectors", s2, False,
        mutations=[{"op": "truncate", "length": len(s2) - 1}])
    s4 = sig.sign(b, b"bob", b"")
    add("sig-bob", "bob.sig", b"bob", b"", s4, True)
    out.json("sig.json", {"cases": cases})


def gen_kem(out: Out, keys) -> None:
    a = keys["alice.kem"]
    cases = []
    ct, ms = kem.encaps(a.public)
    rel = out.file("data/kem-alice.ct", ct)
    cases.append({"name": "kem-valid", "key": "alice.kem", "ciphertext_file": rel, "master_secret": h(ms)})
    for alg, how in [(0x1101, "rsa-zero"), (0x1106, "x25519-zero-point"), (0x1103, "p521-not-on-curve"),
                     (0x1201, "mlkem-flip"), (0x1207, "mceliece-flip")]:
        off = component_offset(ct, 0, a.profile, alg)
        ln = int.from_bytes(ct[off - 4:off], "big")
        if how in ("rsa-zero", "x25519-zero-point"):
            muts = [{"op": "flip", "offset": off + i, "mask": ct[off + i]} for i in range(ln) if ct[off + i]]
        else:
            muts = [{"op": "flip", "offset": off + ln - 1, "mask": 0x01}]
        bad = mutate(ct, muts)
        ms_bad = kem.decaps(a, bad)
        cases.append({"name": f"kem-implicit-reject-{how}", "key": "alice.kem", "ciphertext_file": rel,
                      "mutations": muts, "master_secret": h(ms_bad),
                      "note": "component decapsulation fails or rejects implicitly; MS is still defined (SPEC §6.3)"})
    out.json("kem.json", {"cases": cases})


def gen_enc(out: Out, keys) -> None:
    a, b = keys["alice.kem"], keys["bob.kem"]
    cases = []
    m1 = b"hello, ultimate2026"
    c1 = enc.encrypt([a.public], m1, b"")
    cases.append({"name": "enc-single", "file": out.file("data/enc-single.u26", c1), "aad": "",
                  "decrypt_with": ["alice.kem"], "plaintext": msg_spec(m1)})
    c2 = enc.encrypt([a.public], b"", b"aad")
    cases.append({"name": "enc-empty", "file": out.file("data/enc-empty.u26", c2), "aad": h(b"aad"),
                  "decrypt_with": ["alice.kem"], "plaintext": msg_spec(b"")})
    m3 = pattern(3 * 65536 + 123)
    c3 = enc.encrypt([a.public, b.public], m3, b"multi", chunk_size=1 << 16, anonymous=[False, True])
    f3 = out.file("data/enc-multi.u26", c3)
    cases.append({"name": "enc-multi-anon", "file": f3, "aad": h(b"multi"), "decrypt_with": ["alice.kem", "bob.kem"],
                  "plaintext": msg_spec(m3),
                  "note": "two recipients, bob anonymous (all-zero fingerprint), 4 chunks of 2^16"})
    m4 = pattern(2 * 65536)
    c4 = enc.encrypt([a.public], m4, b"", chunk_size=1 << 16)
    cases.append({"name": "enc-exact-chunks", "file": out.file("data/enc-exact.u26", c4), "aad": "",
                  "decrypt_with": ["alice.kem"], "plaintext": msg_spec(m4)})
    hdr, pos = enc.parse_header(c3)
    m5 = b"signed and encrypted"
    c5 = enc.signcrypt(keys["alice.sig"], [b.public, a.public], m5, b"sc", anonymous=[True, False])
    cases.append({"name": "signcrypt-alice-to-bob", "file": out.file("data/signcrypt.u26", c5), "aad": h(b"sc"),
                  "decrypt_with": ["bob.kem", "alice.kem"], "sender": "alice.sig", "plaintext": msg_spec(m5),
                  "note": "SPEC §6.4 signed-and-encrypted; bob's entry is anonymous"})
    cases.append({"name": "signcrypt-wrong-sender", "file": "data/signcrypt.u26", "aad": h(b"sc"),
                  "decrypt_with": ["bob.kem"], "sender": "bob.sig", "error": True})
    cases += [
        {"name": "enc-wrong-aad", "file": f3, "aad": h(b"multj"), "decrypt_with": ["alice.kem"], "error": True},
        {"name": "enc-not-recipient", "file": "data/enc-single.u26", "aad": "",
         "decrypt_with": ["bob.kem"], "error": True},
        {"name": "enc-truncated-last-chunk", "file": f3, "aad": h(b"multi"), "decrypt_with": ["alice.kem"],
         "mutations": [{"op": "truncate", "length": len(c3) - (1 + 4 + 123 + 96)}], "error": True},
        {"name": "enc-header-nonce-flip", "file": f3, "aad": h(b"multi"), "decrypt_with": ["alice.kem"],
         "mutations": [{"op": "flip", "offset": 6 + 2 + 1 + 4, "mask": 0x80}], "error": True,
         "note": "header changes alter H, so every chunk tag fails"},
        {"name": "enc-final-flag-flip", "file": f3, "aad": h(b"multi"), "decrypt_with": ["alice.kem"],
         "mutations": [{"op": "flip", "offset": pos, "mask": 0x01}], "error": True},
        {"name": "enc-wrap-tag-flip", "file": f3, "aad": h(b"multi"), "decrypt_with": ["alice.kem"],
         "mutations": [{"op": "flip", "offset": pos - 1, "mask": 0x01}], "error": True,
         "note": "flips the last header byte (bob's wrap tag); H covers the whole header, so alice fails too"},
    ]
    out.json("enc.json", {"cases": cases})


def gen_nike(out: Out, keys) -> None:
    a, b = keys["alice.nike"], keys["bob.nike"]
    k, zs = nike.agree(a, b.public, return_parts=True)
    out.json("nike.json", {"cases": [{"name": "nike-alice-bob", "key": "alice.nike", "peer": "bob.nike",
                                      "shared": h(k), "components": [{"alg": al, "z": h(z)} for al, z in zs]}]})


def gen_bundles(out: Out, keys, bundles) -> None:
    cases = [{"name": f"bundle-{who}", "file": f"keys/{who}.bundle", "now": NOW, "valid": True,
              "fingerprint": h(bundles[who].fingerprint()), "user_id": bundles[who].user_id}
             for who in ("alice", "bob")]
    raw = bundles["alice"].raw
    cases.append({"name": "bundle-expired", "file": "keys/alice.bundle", "now": EXPIRES + 1, "valid": False})
    cases.append({"name": "bundle-not-yet-valid", "file": "keys/alice.bundle", "now": CREATED - 3600, "valid": False})
    uid_off = raw.index(b"alice@example.invalid")
    cases.append({"name": "bundle-tampered-user-id", "file": "keys/alice.bundle", "now": NOW, "valid": False,
                  "mutations": [{"op": "flip", "offset": uid_off, "mask": 0x20}]})
    out.json("bundle.json", {"cases": cases})


def gen_protect(out: Out, keys) -> None:
    pt = keys["alice.nike"].encode()
    blob = protect.protect(pt, b"correct horse battery staple", protect.TEST_PARAMS, test_mode=True)
    f = out.file("data/protected-alice-nike.u26", blob)
    out.json("protect.json", {"cases": [
        {"name": "protect-test-params", "file": f, "passphrase": h(b"correct horse battery staple"),
         "test_mode": True, "plaintext_file": "keys/alice.nike.key"},
        {"name": "protect-wrong-passphrase", "file": f, "passphrase": h(b"correct horse battery stapler"),
         "test_mode": True, "error": True},
        {"name": "protect-below-minimum", "file": f, "passphrase": h(b"correct horse battery staple"),
         "test_mode": False, "error": True, "note": "test parameters must be refused outside test mode"},
    ]})


def gen_hs(out: Out, keys, bundles) -> None:
    import copy
    prologue = b"U26 handshake test vector"
    e_i = generate(comps.PROFILE_NIKE_MAX)
    ek_i = generate(comps.PROFILE_KEM_EPH)
    e_r = generate(comps.PROFILE_NIKE_MAX)
    I = hs.Initiator(bundles["alice"], keys["alice.sig"], keys["alice.nike"], bundles["bob"], prologue,
                     eph_nike=e_i, eph_kem=ek_i)
    R = hs.Responder(bundles["bob"], keys["bob.sig"], keys["bob.kem"], keys["bob.nike"], prologue,
                     bundle_cache={bundles["alice"].fingerprint(): bundles["alice"].raw}, eph_nike=e_r, now=NOW)
    log("  msg1")
    m1 = I.write_msg1()
    R.read_msg1(m1)
    log("  msg2")
    m2 = R.write_msg2()
    I.read_msg2(m2)
    I_cached, R_cached = copy.deepcopy(I), copy.deepcopy(R)
    log("  msg3 (full bundle)")
    m3 = I.write_msg3(send_full_bundle=True)
    R.read_msg3(m3)
    log("  msg3 (cached bundle)")
    m3c = I_cached.write_msg3(send_full_bundle=False)
    R_cached.read_msg3(m3c)
    assert I.st.ck == R.st.ck and I.st.h == R.st.h and I_cached.st.ck == R_cached.st.ck
    ti, tr = I.transport(), R.transport()
    records = []
    for d, sender, payload, final in [("i2r", ti, b"hello bob", False), ("r2i", tr, b"hello alice", False),
                                      ("i2r", ti, pattern(1000), False), ("i2r", ti, b"", True),
                                      ("r2i", tr, b"bye", True)]:
        rec = sender.seal(payload, final)
        records.append({"dir": d, "final": int(final), "payload": h(payload), "record": h(rec)})
    k_i2r, k_r2i, sid = I.st.split()

    def variant(name, msg3, st):
        a, b, s = st.split()
        return {"name": name, "msg3_file": out.file(f"data/hs-{name}-msg3.bin", msg3),
                "trace": [{"after": lbl, "ck": h(ck), "h": h(hh)} for lbl, ck, hh in st.trace[4:]],
                "h_final": h(st.h), "session_id": h(s), "k_i2r": h(a), "k_r2i": h(b)}

    out.json("hs.json", {
        "prologue": h(prologue), "now": NOW,
        "initiator": {"bundle": "keys/alice.bundle", "sig_key": "keys/alice.sig.key", "nike_key": "keys/alice.nike.key",
                      "eph_nike_key": out.file("data/hs-e_i.key", e_i.encode()),
                      "eph_kem_key": out.file("data/hs-ek_i.key", ek_i.encode())},
        "responder": {"bundle": "keys/bob.bundle", "sig_key": "keys/bob.sig.key", "kem_key": "keys/bob.kem.key",
                      "nike_key": "keys/bob.nike.key", "eph_nike_key": out.file("data/hs-e_r.key", e_r.encode())},
        "msg1_file": out.file("data/hs-msg1.bin", m1),
        "msg2_file": out.file("data/hs-msg2.bin", m2),
        "trace_msg1_msg2": [{"after": lbl, "ck": h(ck), "h": h(hh)} for lbl, ck, hh in R.st.trace[:4]],
        "variants": [variant("full", m3, R.st), variant("cached", m3c, R_cached.st)],
        "transport": {"variant": "full", "records": records},
    })
    assert (k_i2r, k_r2i, sid) == R.st.split()


def generate_all(root: str | Path) -> None:
    root = Path(root)
    out = Out(root)
    sqale_path = root / "sqale_kat.json"
    sqale = json.loads(sqale_path.read_text()) if sqale_path.exists() else None
    keys: dict[str, PrivateKey] = {}
    for who in ("alice", "bob"):
        for kind, prof in (("sig", comps.PROFILE_SIG_MAX), ("kem", comps.PROFILE_KEM_MAX),
                           ("nike", comps.PROFILE_NIKE_MAX)):
            log(f"keygen {who}.{kind}")
            keys[f"{who}.{kind}"] = generate(prof)
            out.file(f"keys/{who}.{kind}.key", keys[f"{who}.{kind}"].encode())
    bundles = {}
    for who in ("alice", "bob"):
        b = u26bundle.Bundle.create(keys[f"{who}.sig"], keys[f"{who}.kem"].public, keys[f"{who}.nike"].public,
                                    f"{who}@example.invalid", created=CREATED, expires=EXPIRES)
        bundles[who] = b
        out.file(f"keys/{who}.bundle", b.raw)
    log("primitives"); gen_primitives(out, keys["alice.nike"], sqale)
    log("components"); gen_components(out, keys)
    log("sig"); gen_sig(out, keys)
    log("kem"); gen_kem(out, keys)
    log("enc"); gen_enc(out, keys)
    log("nike"); gen_nike(out, keys)
    log("bundles"); gen_bundles(out, keys, bundles)
    log("protect"); gen_protect(out, keys)
    log("handshake"); gen_hs(out, keys, bundles)
    manifest = {"files": dict(sorted(out.files.items()))}
    out.json("MANIFEST.json", manifest)
    log("done")


# ------------------------------------------------------------------------------ checking

class Checker:
    def __init__(self, root: Path):
        self.root = root
        self.passed = self.failed = 0
        self._keys: dict[str, PrivateKey] = {}

    def read(self, rel: str) -> bytes:
        return (self.root / rel).read_bytes()

    def key(self, name: str) -> PrivateKey:
        if name not in self._keys:
            self._keys[name] = PrivateKey.decode(self.read(f"keys/{name}.key"))
        return self._keys[name]

    def result(self, group: str, name: str, ok: bool, detail: str = "") -> None:
        if ok:
            self.passed += 1
            print(f"PASS {group}/{name}")
        else:
            self.failed += 1
            print(f"FAIL {group}/{name} {detail}")

    def load(self, name: str) -> dict:
        return json.loads((self.root / name).read_text())

    def run(self, only: set[str] | None = None) -> bool:
        for part in ("manifest", "primitives", "components", "sig", "kem", "enc", "nike", "bundle", "protect", "hs"):
            if only and part not in only:
                continue
            log(f"== {part}")
            getattr(self, f"check_{part}")()
        print(f"\n{self.passed} passed, {self.failed} failed")
        return self.failed == 0

    def check_manifest(self):
        m = self.load("MANIFEST.json")
        for rel, digest in m["files"].items():
            self.result("manifest", rel, hashlib.sha256(self.read(rel)).hexdigest() == digest)

    def check_primitives(self):
        v = self.load("primitives.json")
        for i, t in enumerate(v["thash"]):
            self.result("thash", str(i), sym.thash(uh(t["input"])) == uh(t["output"]))
        for i, t in enumerate(v["kmac256"]):
            self.result("kmac256", str(i), sym.kmac256(uh(t["key"]), uh(t["data"]), t["outbits"], uh(t["custom"]))
                        == uh(t["output"]))
        for i, t in enumerate(v["tkdf"]):
            self.result("tkdf", str(i), sym.tkdf(uh(t["ikm"]), uh(t["label"]), t["length"]) == uh(t["output"]))
        for i, t in enumerate(v["tmac"]):
            self.result("tmac", str(i), sym.tmac(uh(t["key"]), uh(t["input"])) == uh(t["tag"]))
        for i, t in enumerate(v["tstream"]):
            self.result("tstream", str(i), sym.tstream(uh(t["key"]), t["index"], t["length"]) == uh(t["output"]))
        for i, t in enumerate(v["dem_seal"]):
            k_enc, k_mac = sym.dem_keys(uh(t["secret"]), uh(t["label"]), uh(t["binding"]))
            rec = sym.dem_seal(k_enc, k_mac, uh(t["binding"]), uh(t["aad"]), t["index"], t["final"], uh(t["plaintext"]))
            self.result("dem_seal", str(i), rec == uh(t["record"]))
        for i, t in enumerate(v["streebog512"]):
            self.result("streebog512", str(i), comps.streebog512(uh(t["input"])) == uh(t["output"]))
        self.result("constants", "ffdhe8192_p", comps.ffdhe8192_p().to_bytes(1024, "big") == uh(v["ffdhe8192_p"]))
        self.result("constants", "csidh_p", int(csidh.P).to_bytes(512, "big") == uh(v["csidh_p"]))
        for i, t in enumerate(v["csidh"]):
            got = csidh.group_action(int.from_bytes(uh(t["A_in"]), "big"), csidh.sk_to_exps(uh(t["sk"])))
            self.result("csidh", str(i), got.to_bytes(512, "big") == uh(t["A_out"]))
        for t in v["csidh_exponents"]:
            ex = [{"+": 1, "-": -1, "0": 0}[c] for c in t["exponents"]]
            got = csidh.group_action(int.from_bytes(uh(t["A_in"]), "big"), ex)
            self.result("csidh_exponents", t["name"], got.to_bytes(512, "big") == uh(t["A_out"]))
        for i, t in enumerate(v["csidh_validate"]):
            self.result("csidh_validate", str(i), csidh.validate(int.from_bytes(uh(t["A"]), "big")) == t["valid"])

    def check_components(self):
        v = self.load("components.json")
        for t in v["sig"]:
            k = self.key(t["key"])
            ok = comps.SIG_COMPONENTS[t["alg"]].verify(k.public.component(t["alg"]), uh(t["message"]), uh(t["signature"]))
            self.result("component-sig", f'{t["name"]}/{"valid" if t["valid"] else "invalid"}', ok == t["valid"])
        for t in v["kem"]:
            k = self.key(t["key"])
            ss = comps.KEM_COMPONENTS[t["alg"]].decaps(k.component(t["alg"]), uh(t["ciphertext"]))
            want = None if t["shared_secret"] is None else uh(t["shared_secret"])
            self.result("component-kem", t["name"], ss == want)
        for t in v["nike"]:
            k, p = self.key(t["key"]), self.key(t["peer"])
            z = comps.NIKE_COMPONENTS[t["alg"]].dh(k.component(t["alg"]), p.public.component(t["alg"]))
            self.result("component-nike", t["name"], z == uh(t["shared"]))

    def check_sig(self):
        for t in self.load("sig.json")["cases"]:
            s = mutate(self.read(t["signature_file"]), t.get("mutations", []))
            ok = sig.verify(self.key(t["key"]).public, msg_from_spec(t["message"]), s, uh(t["ctx"]))
            self.result("sig", t["name"], ok == t["valid"])

    def check_kem(self):
        for t in self.load("kem.json")["cases"]:
            ct = mutate(self.read(t["ciphertext_file"]), t.get("mutations", []))
            self.result("kem", t["name"], kem.decaps(self.key(t["key"]), ct) == uh(t["master_secret"]))

    def check_enc(self):
        for t in self.load("enc.json")["cases"]:
            data = mutate(self.read(t["file"]), t.get("mutations", []))
            for who in t["decrypt_with"]:
                try:
                    if "sender" in t:
                        pt = enc.decrypt_verify(self.key(who), data, self.key(t["sender"]).public, uh(t["aad"]))
                    else:
                        pt = enc.decrypt(self.key(who), data, uh(t["aad"]))
                    ok = not t.get("error") and pt == msg_from_spec(t["plaintext"])
                except (enc.DecryptError, DecodeError):
                    ok = bool(t.get("error"))
                self.result("enc", f'{t["name"]}/{who}', ok)

    def check_nike(self):
        for t in self.load("nike.json")["cases"]:
            k, zs = nike.agree(self.key(t["key"]), self.key(t["peer"]).public, return_parts=True)
            self.result("nike", t["name"], k == uh(t["shared"]))

    def check_bundle(self):
        for t in self.load("bundle.json")["cases"]:
            raw = mutate(self.read(t["file"]), t.get("mutations", []))
            try:
                b = u26bundle.Bundle.decode(raw, now=t["now"])
                ok = t["valid"] and ("fingerprint" not in t or b.fingerprint() == uh(t["fingerprint"]))
            except (u26bundle.BundleError, DecodeError):
                ok = not t["valid"]
            self.result("bundle", t["name"], ok)

    def check_protect(self):
        for t in self.load("protect.json")["cases"]:
            try:
                pt = protect.unprotect(self.read(t["file"]), uh(t["passphrase"]), test_mode=t["test_mode"])
                ok = not t.get("error") and pt == self.read(t["plaintext_file"])
            except (protect.ProtectError, DecodeError):
                ok = bool(t.get("error"))
            self.result("protect", t["name"], ok)

    def check_hs(self):
        import copy
        v = self.load("hs.json")
        ib = u26bundle.Bundle.decode(self.read(v["initiator"]["bundle"]), now=v["now"])
        rb = u26bundle.Bundle.decode(self.read(v["responder"]["bundle"]), now=v["now"])
        e_i = PrivateKey.decode(self.read(v["initiator"]["eph_nike_key"]))
        ek_i = PrivateKey.decode(self.read(v["initiator"]["eph_kem_key"]))
        e_r = PrivateKey.decode(self.read(v["responder"]["eph_nike_key"]))
        prologue = uh(v["prologue"])
        R = hs.Responder(rb, PrivateKey.decode(self.read(v["responder"]["sig_key"])),
                         PrivateKey.decode(self.read(v["responder"]["kem_key"])),
                         PrivateKey.decode(self.read(v["responder"]["nike_key"])), prologue,
                         bundle_cache={ib.fingerprint(): ib.raw}, eph_nike=e_r, now=v["now"])
        I = hs.Initiator(ib, PrivateKey.decode(self.read(v["initiator"]["sig_key"])),
                         PrivateKey.decode(self.read(v["initiator"]["nike_key"])), rb, prologue,
                         eph_nike=e_i, eph_kem=ek_i)
        m1, m2 = self.read(v["msg1_file"]), self.read(v["msg2_file"])
        exp = v["trace_msg1_msg2"]
        try:
            R.read_msg1(m1)
            ok = [(l, h(c), h(x)) for l, c, x in R.st.trace[:2]] == [(e["after"], e["ck"], e["h"]) for e in exp[:2]]
            self.result("hs", "responder-reads-msg1", ok)
            # the initiator's state after msg1 equals the responder's (its own msg1 used a random encapsulation)
            I.st.ck, I.st.h = R.st.ck, R.st.h
            I.st.trace = list(R.st.trace)
            I.read_msg2(m2)
            ok = [(l, h(c), h(x)) for l, c, x in I.st.trace[2:4]] == [(e["after"], e["ck"], e["h"]) for e in exp[2:4]]
            self.result("hs", "initiator-reads-msg2", ok)
            # the responder reaches the same state by replaying its own msg2 (message bytes are fixed)
            _, ct_e, s2 = hs._parse(m2, 2, 3)
            R.st.mix_hash(e_r.public.encode())
            R.st.mix_hash(ct_e)
            R.st.mix_key(nike.agree(e_r, R.e_i, validate_peer=False), "ee")
            R.st.mix_key(kem.decaps(ek_i, ct_e), "ephemeral-kem")  # MS_e via the initiator's ephemeral key
            R.st.mix_hash(s2)
            self.result("hs", "responder-replays-msg2", (R.st.ck, R.st.h) == (I.st.ck, I.st.h))
        except (hs.HandshakeError, DecodeError) as exc:
            self.result("hs", "msg1-msg2", False, str(exc))
            return
        for var in v["variants"]:
            Rv = copy.deepcopy(R)
            try:
                Rv.read_msg3(self.read(var["msg3_file"]))
                got = [(l, h(c), h(x)) for l, c, x in Rv.st.trace[4:]]
                ok = got == [(e["after"], e["ck"], e["h"]) for e in var["trace"]]
                a, b, s = Rv.st.split()
                ok = ok and (h(Rv.st.h), h(s), h(a), h(b)) == (var["h_final"], var["session_id"], var["k_i2r"], var["k_r2i"])
                self.result("hs", f'responder-reads-msg3-{var["name"]}', ok)
            except (hs.HandshakeError, DecodeError) as exc:
                self.result("hs", f'responder-reads-msg3-{var["name"]}', False, str(exc))
                continue
            if var["name"] == v["transport"]["variant"]:
                tr = Rv.transport()
                ti = hs.Transport(send=tr.recv_key, recv=tr.send_key, session_id=tr.session_id)
                for i, rec in enumerate(v["transport"]["records"]):
                    receiver = tr if rec["dir"] == "i2r" else ti
                    try:
                        p, fin = receiver.open(uh(rec["record"]))
                        ok = p == uh(rec["payload"]) and int(fin) == rec["final"]
                    except Exception as exc:  # noqa: BLE001
                        ok = False
                    self.result("hs", f"transport-record-{i}-{rec['dir']}", ok)


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] not in ("generate", "check"):
        print(__doc__)
        return 2
    if argv[0] == "generate":
        generate_all(argv[1])
        return 0
    only = set(argv[2].split(",")) if len(argv) > 2 else None
    return 0 if Checker(Path(argv[1])).run(only) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
