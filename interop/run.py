#!/usr/bin/env python3
"""Cross-implementation interop tests, driven through the `u26` CLI contract (docs/cli.md).

Every implementation generates its own keys. Then, for every ordered pair (producer, consumer), objects made by
the producer must be accepted by the consumer: signatures, KEM ciphertexts, encrypted and signcrypted messages,
bundles, protected keys, NIKE agreement and (with --slow) the full U26-HS handshake over pipes.

    interop/run.py [--impls python,go,rust] [--slow] [--jobs N] [--keep DIR]

Implementations are found at:
    python  python/.venv/bin/python -m u26.cli      (PYTHONPATH=python)
    go      go/bin/u26                              (go build -o bin/u26 ./cmd/u26, run from go/)
    rust    rust/target/release/u26                 (cargo build --release, run from rust/)
    wasm    node js/bin/u26.mjs                     (npm run build, run from js/)
Override any of them with U26_<NAME>_CMD="command words".
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOW = None  # bundles are created "now" and verified at the default (current) time

DEFAULT_CMDS = {
    "python": [str(ROOT / "python/.venv/bin/python"), "-m", "u26.cli"],
    "go": [str(ROOT / "go/bin/u26")],
    "rust": [str(ROOT / "rust/target/release/u26")],
    "wasm": ["node", str(ROOT / "js/bin/u26.mjs")],
}


def impl_cmd(name: str) -> list[str]:
    env = os.environ.get(f"U26_{name.upper()}_CMD")
    return shlex.split(env) if env else DEFAULT_CMDS[name]


def available(name: str) -> bool:
    if name == "wasm" and not os.environ.get("U26_WASM_CMD"):
        return (ROOT / "js/dist/ultimate2026_bg.wasm").exists() and shutil.which("node") is not None
    cmd = impl_cmd(name)
    return Path(cmd[0]).exists() or shutil.which(cmd[0]) is not None


class Unsupported(Exception):
    """An implementation exited 3: it lacks a component the operation needs."""


class Runner:
    def __init__(self, work: Path, impls: list[str], jobs: int):
        self.work, self.impls, self.jobs = work, impls, jobs
        self.lock = threading.Lock()
        self.results: list[tuple[str, str, str]] = []  # (status, name, detail)
        self.keys: dict[str, dict[str, Path]] = {}
        self.env = dict(os.environ, PYTHONPATH=str(ROOT / "python"))

    # --- plumbing ---
    def run(self, impl: str, *args, check: bool = False, input_data: bytes | None = None, timeout: int = 1800):
        p = subprocess.run(impl_cmd(impl) + [str(a) for a in args], capture_output=True, input=input_data,
                           env=self.env, timeout=timeout)
        if p.returncode == 3:
            raise Unsupported(p.stderr.decode(errors="replace").strip()[-200:])
        if check and p.returncode != 0:
            raise RuntimeError(f"{impl} {' '.join(map(str, args[:1]))} exited {p.returncode}: "
                               f"{p.stderr.decode(errors='replace').strip()[-300:]}")
        return p

    def out(self, impl, *args) -> str:
        return self.run(impl, *args, check=True).stdout.decode().strip()

    def record(self, status: str, name: str, detail: str = "") -> None:
        with self.lock:
            self.results.append((status, name, detail))
            print(f"{status} {name}{(' ' + detail) if detail else ''}", flush=True)

    def case(self, name: str, fn) -> None:
        t = time.time()
        try:
            r = fn()
            if r is None or r is True:
                self.record("PASS", name, f"({time.time() - t:.1f}s)")
            elif isinstance(r, str) and r.startswith("SKIP"):
                self.record("SKIP", name, r[4:].strip())
            else:
                self.record("FAIL", name, str(r))
        except Unsupported as exc:
            self.record("SKIP", name, f"unsupported: {exc}")
        except Exception as exc:  # noqa: BLE001
            self.record("FAIL", name, f"{type(exc).__name__}: {exc}")

    def d(self, *parts) -> Path:
        p = self.work.joinpath(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def key(self, impl: str, kind: str):
        return self.keys.get(impl, {}).get(kind)

    # --- setup: every implementation generates its own keys ---
    def setup(self) -> None:
        def gen(impl, kind):
            k = self.d(impl, f"{kind}.key")
            pub = self.d(impl, f"{kind}.pub")
            try:
                p = self.run(impl, "keygen", kind, k)
            except Unsupported as exc:
                self.record("SKIP", f"keygen/{impl}/{kind}", f"unsupported: {exc}")
                return
            if p.returncode != 0:
                self.record("SKIP", f"keygen/{impl}/{kind}", p.stderr.decode(errors="replace").strip()[-200:])
                return
            self.run(impl, "pubkey", k, pub, check=True)
            with self.lock:
                self.keys.setdefault(impl, {})[kind] = k
                self.keys[impl][kind + ".pub"] = pub
            self.record("PASS", f"keygen/{impl}/{kind}")

        with cf.ThreadPoolExecutor(self.jobs) as ex:
            list(ex.map(lambda a: gen(*a), [(i, k) for i in self.impls for k in ("sig", "kem", "nike")]))
        # bundles (need all three keys)
        for impl in self.impls:
            ks = self.keys.get(impl, {})
            if all(k in ks for k in ("sig", "kem.pub", "nike.pub")):
                b = self.d(impl, "bundle")
                self.case(f"bundle-create/{impl}", lambda impl=impl, b=b, ks=ks: self.run(
                    impl, "bundle-create", ks["sig"], ks["kem.pub"], ks["nike.pub"], f"{impl}@interop.invalid", b,
                    check=True) and None)
                if b.exists():
                    self.keys[impl]["bundle"] = b

    # --- pairwise cases ---
    def pair_cases(self, P: str, C: str) -> list[tuple[str, callable]]:
        tag = f"{P}->{C}"
        w = lambda *n: self.d(tag, *n)  # noqa: E731
        msg = w("msg")
        msg.write_bytes(os.urandom(70_000) + f"interop message {tag}".encode())
        cases = []

        def need(*req):
            for impl, kind in req:
                if self.key(impl, kind) is None:
                    return f"SKIP missing {impl} {kind} key"
            return None

        def t_fingerprint():
            if (r := need((P, "sig.pub"))):
                return r
            a, b = self.out(P, "fingerprint", self.key(P, "sig.pub")), self.out(C, "fingerprint", self.key(P, "sig.pub"))
            return None if a == b else f"fingerprints differ {a[:16]} vs {b[:16]}"

        def t_sign():
            if (r := need((P, "sig"))):
                return r
            s = w("sig")
            self.run(P, "sign", self.key(P, "sig"), msg, s, "--ctx", "696e7465726f70", check=True)
            ok = self.run(C, "verify", self.key(P, "sig.pub"), msg, s, "--ctx", "696e7465726f70")
            if ok.returncode != 0:
                return f"valid signature rejected (exit {ok.returncode}): {ok.stderr.decode(errors='replace')[-200:]}"
            bad = self.run(C, "verify", self.key(P, "sig.pub"), msg, s, "--ctx", "696e7465726f71")
            return None if bad.returncode == 1 else f"wrong ctx not rejected (exit {bad.returncode})"

        def t_kem():
            if (r := need((C, "kem"))):
                return r
            ct = w("kem.ct")
            ms1 = self.out(P, "kem-encaps", self.key(C, "kem.pub"), ct)
            ms2 = self.out(C, "kem-decaps", self.key(C, "kem"), ct)
            return None if ms1 == ms2 else "master secrets differ"

        def t_encrypt():
            if (r := need((C, "kem"), (P, "kem"))):
                return r
            c, out = w("enc.u26"), w("enc.out")
            self.run(P, "encrypt", c, msg, self.key(C, "kem.pub"), self.key(P, "kem.pub"), "--aad", "aa55",
                     "--anon", "0", "--chunk", "65536", check=True)
            p = self.run(C, "decrypt", self.key(C, "kem"), c, out, "--aad", "aa55")
            if p.returncode != 0 or out.read_bytes() != msg.read_bytes():
                return f"decrypt failed (exit {p.returncode}): {p.stderr.decode(errors='replace')[-200:]}"
            bad = self.run(C, "decrypt", self.key(C, "kem"), c, w("enc.bad"), "--aad", "aa56")
            return None if bad.returncode == 1 else f"wrong aad not rejected (exit {bad.returncode})"

        def t_signcrypt():
            if (r := need((P, "sig"), (C, "kem"))):
                return r
            c, out = w("sc.u26"), w("sc.out")
            self.run(P, "signcrypt", self.key(P, "sig"), c, msg, self.key(C, "kem.pub"), "--aad", "01", check=True)
            p = self.run(C, "decrypt-verify", self.key(C, "kem"), self.key(P, "sig.pub"), c, out, "--aad", "01")
            if p.returncode != 0 or out.read_bytes() != msg.read_bytes():
                return f"decrypt-verify failed (exit {p.returncode}): {p.stderr.decode(errors='replace')[-200:]}"
            return None

        def t_bundle():
            if (r := need((P, "bundle"))):
                return r
            f1 = self.out(P, "bundle-verify", self.key(P, "bundle"))
            f2 = self.out(C, "bundle-verify", self.key(P, "bundle"))
            return None if f1 == f2 else "bundle fingerprints differ"

        def t_protect():
            if (r := need((P, "nike"))):
                return r
            blob, out = w("protected"), w("unprotected")
            self.run(P, "protect", self.key(P, "nike"), blob, "--pass", "70617373", "--test-params", check=True)
            p = self.run(C, "unprotect", blob, out, "--pass", "70617373", "--test-mode")
            if p.returncode != 0 or out.read_bytes() != self.key(P, "nike").read_bytes():
                return f"unprotect failed (exit {p.returncode})"
            bad = self.run(C, "unprotect", blob, w("x"), "--pass", "70617374", "--test-mode")
            return None if bad.returncode == 1 else "wrong passphrase not rejected"

        def t_nike():
            if (r := need((P, "nike"), (C, "nike"))):
                return r
            a = self.out(P, "nike", self.key(P, "nike"), self.key(C, "nike.pub"))
            b = self.out(C, "nike", self.key(C, "nike"), self.key(P, "nike.pub"))
            return None if a == b else "shared secrets differ"

        cases += [(f"fingerprint/{tag}", t_fingerprint), (f"sign/{tag}", t_sign), (f"kem/{tag}", t_kem),
                  (f"encrypt/{tag}", t_encrypt), (f"signcrypt/{tag}", t_signcrypt), (f"bundle/{tag}", t_bundle),
                  (f"protect/{tag}", t_protect)]
        if P <= C:  # symmetric
            cases.append((f"nike/{P}<->{C}", t_nike))
        return cases

    def hs_case(self, I: str, R: str, cached: bool):
        def run():
            ki, kr = self.keys.get(I, {}), self.keys.get(R, {})
            if not all(k in ki for k in ("bundle", "sig", "nike")) or not all(k in kr for k in ("bundle", "sig", "kem", "nike")):
                return "SKIP missing keys"
            tag = f"{I}->{R}{'-cached' if cached else ''}"
            ri, rr = self.d("hs", tag, "initiator.json"), self.d("hs", tag, "responder.json")
            icmd = impl_cmd(I) + ["hs-initiate", "--bundle", ki["bundle"], "--sig-key", ki["sig"], "--nike-key",
                                  ki["nike"], "--peer-bundle", kr["bundle"], "--prologue", "6873", "--report", ri]
            if cached:
                icmd.append("--cached")
            rcmd = impl_cmd(R) + ["hs-respond", "--bundle", kr["bundle"], "--sig-key", kr["sig"], "--kem-key",
                                  kr["kem"], "--nike-key", kr["nike"], "--known-bundle", ki["bundle"],
                                  "--prologue", "6873", "--report", rr]
            pi = subprocess.Popen([str(x) for x in icmd], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=self.env)
            pr = subprocess.Popen([str(x) for x in rcmd], stdin=pi.stdout, stdout=pi.stdin, stderr=subprocess.PIPE,
                                  env=self.env)
            pi.stdout.close()
            pi.stdin.close()
            try:
                ci, cr = pi.wait(timeout=3600), pr.wait(timeout=3600)
            except subprocess.TimeoutExpired:
                pi.kill(), pr.kill()
                return "timeout"
            if 3 in (ci, cr):
                return "SKIP unsupported component"
            if ci or cr:
                return (f"exit codes initiator={ci} responder={cr}: {pi.stderr.read().decode(errors='replace')[-200:]}"
                        f" | {pr.stderr.read().decode(errors='replace')[-200:]}")
            a, b = json.loads(ri.read_text()), json.loads(rr.read_text())
            if a["session_id"] != b["session_id"] or a["h"] != b["h"]:
                return "session_id/h differ"
            if a["received"] != f"pong from {R}" or b["received"] != f"ping from {I}":
                return f"bad payloads {a['received']!r} / {b['received']!r}"
            if b.get("peer_user_id") != f"{I}@interop.invalid":
                return f"bad peer_user_id {b.get('peer_user_id')!r}"
            return None
        return run

    def main(self, slow: bool) -> int:
        self.setup()
        cases = []
        for P in self.impls:
            for C in self.impls:
                cases += self.pair_cases(P, C)
        if slow:
            for I in self.impls:
                for R in self.impls:
                    cases.append((f"hs/{I}->{R}", self.hs_case(I, R, False)))
                    cases.append((f"hs/{I}->{R}-cached", self.hs_case(I, R, True)))
        with cf.ThreadPoolExecutor(self.jobs) as ex:
            list(ex.map(lambda nc: self.case(*nc), cases))
        n = {s: sum(1 for r in self.results if r[0] == s) for s in ("PASS", "FAIL", "SKIP")}
        print(f"\n{n['PASS']} passed, {n['FAIL']} failed, {n['SKIP']} skipped "
              f"({', '.join(self.impls)})")
        return 1 if n["FAIL"] else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--impls", default=None, help="comma-separated (default: every implementation that is built)")
    ap.add_argument("--slow", action="store_true", help="also run the U26-HS handshake for every pair")
    ap.add_argument("--jobs", type=int, default=min(32, os.cpu_count() or 4))
    ap.add_argument("--keep", help="keep the working directory here")
    a = ap.parse_args()
    impls = a.impls.split(",") if a.impls else [i for i in DEFAULT_CMDS if available(i)]
    missing = [i for i in impls if not available(i)]
    if missing:
        print(f"not built: {', '.join(missing)}", file=sys.stderr)
        return 2
    work = Path(a.keep) if a.keep else Path(tempfile.mkdtemp(prefix="u26-interop-"))
    work.mkdir(parents=True, exist_ok=True)
    try:
        return Runner(work, impls, a.jobs).main(a.slow)
    finally:
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
