"""The `u26` command-line interface (interop contract: docs/cli.md).

    python -m u26.cli <command> ...
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from . import bundle as u26bundle, enc, hs, kem, nike, protect, sig
from .components import PROFILE_KEM_EPH, PROFILE_KEM_MAX, PROFILE_NIKE_MAX, PROFILE_SIG_MAX
from .encoding import DecodeError, u32
from .keys import PrivateKey, PublicKey, fpr, generate

IMPL = "python"
PROFILES = {"sig": PROFILE_SIG_MAX, "kem": PROFILE_KEM_MAX, "nike": PROFILE_NIKE_MAX, "kem-eph": PROFILE_KEM_EPH}


class CheckFailed(Exception):
    """A cryptographic check failed (exit 1)."""


def _read(p: str) -> bytes:
    with open(p, "rb") as f:
        return f.read()


def _write(p: str, data: bytes) -> None:
    with open(p, "wb") as f:
        f.write(data)


def _hex(s: str | None) -> bytes:
    return bytes.fromhex(s) if s else b""


def _priv(p: str) -> PrivateKey:
    return PrivateKey.decode(_read(p))


def _pub(p: str) -> PublicKey:
    return PublicKey.decode(_read(p))


def _anon(spec: str | None, n: int) -> list[bool]:
    idx = {int(x) for x in spec.split(",")} if spec else set()
    if any(i < 0 or i >= n for i in idx):
        raise ValueError("--anon index out of range")
    return [i in idx for i in range(n)]


def _out(b: bytes) -> None:
    sys.stdout.write(b.hex() + "\n")
    sys.stdout.flush()


# ------------------------------------------------------------------------------------------ commands

def cmd_keygen(a):
    _write(a.out, generate(PROFILES[a.kind]).encode())


def cmd_pubkey(a):
    _write(a.out, _priv(a.key).public.encode())


def cmd_fingerprint(a):
    _out(fpr(_read(a.file)))


def cmd_sign(a):
    _write(a.out, sig.sign(_priv(a.key), _read(a.msg), _hex(a.ctx)))


def cmd_verify(a):
    if not sig.verify(_pub(a.pub), _read(a.msg), _read(a.sig), _hex(a.ctx)):
        raise CheckFailed("invalid signature")


def cmd_kem_encaps(a):
    ct, ms = kem.encaps(_pub(a.pub))
    _write(a.out, ct)
    _out(ms)


def cmd_kem_decaps(a):
    _out(kem.decaps(_priv(a.key), _read(a.ct)))


def cmd_encrypt(a):
    pubs = [_pub(p) for p in a.pubs]
    _write(a.out, enc.encrypt(pubs, _read(a.msg), _hex(a.aad), chunk_size=a.chunk, anonymous=_anon(a.anon, len(pubs))))


def cmd_decrypt(a):
    try:
        _write(a.out, enc.decrypt(_priv(a.key), _read(a.inp), _hex(a.aad)))
    except (enc.DecryptError, DecodeError) as exc:
        raise CheckFailed(f"decryption failed: {exc}") from exc


def cmd_signcrypt(a):
    pubs = [_pub(p) for p in a.pubs]
    _write(a.out, enc.signcrypt(_priv(a.sender), pubs, _read(a.msg), _hex(a.aad), chunk_size=a.chunk,
                                anonymous=_anon(a.anon, len(pubs))))


def cmd_decrypt_verify(a):
    try:
        _write(a.out, enc.decrypt_verify(_priv(a.key), _read(a.inp), _pub(a.sender), _hex(a.aad)))
    except (enc.DecryptError, DecodeError) as exc:
        raise CheckFailed(f"decrypt-verify failed: {exc}") from exc


def cmd_nike(a):
    try:
        _out(nike.agree(_priv(a.key), _pub(a.peer)))
    except nike.NIKEError as exc:
        raise CheckFailed(str(exc)) from exc


def cmd_bundle_create(a):
    sk = _priv(a.sig_key)
    b = u26bundle.Bundle.create(sk, _pub(a.kem_pub), _pub(a.nike_pub), a.user_id,
                                created=a.created if a.created is not None else int(time.time()), expires=a.expires)
    _write(a.out, b.raw)


def cmd_bundle_verify(a):
    try:
        b = u26bundle.Bundle.decode(_read(a.bundle), now=a.now)
    except (u26bundle.BundleError, DecodeError) as exc:
        raise CheckFailed(f"bundle rejected: {exc}") from exc
    _out(b.fingerprint())


def cmd_protect(a):
    params = protect.TEST_PARAMS if a.test_params else protect.Params()
    _write(a.out, protect.protect(_read(a.inp), _hex(a.passphrase), params, test_mode=a.test_params))


def cmd_unprotect(a):
    try:
        _write(a.out, protect.unprotect(_read(a.inp), _hex(a.passphrase), test_mode=a.test_mode))
    except (protect.ProtectError, DecodeError) as exc:
        raise CheckFailed(str(exc)) from exc


# --- handshake over stdio -------------------------------------------------------------------------

def _send(frame: bytes) -> None:
    sys.stdout.buffer.write(u32(len(frame)) + frame)
    sys.stdout.buffer.flush()


def _recv() -> bytes:
    hdr = sys.stdin.buffer.read(4)
    if len(hdr) != 4:
        raise CheckFailed("peer closed the connection")
    n = int.from_bytes(hdr, "big")
    if n > 64 << 20:
        raise CheckFailed("frame too large")
    data = sys.stdin.buffer.read(n)
    if len(data) != n:
        raise CheckFailed("truncated frame")
    return data


def _report(path, st, received, peer_user_id=None):
    rep = {"session_id": st.split()[2].hex(), "h": st.h.hex(), "received": received}
    if peer_user_id is not None:
        rep["peer_user_id"] = peer_user_id
    with open(path, "w") as f:
        json.dump(rep, f)


def cmd_hs_initiate(a):
    try:
        own = u26bundle.Bundle.decode(_read(a.bundle), now=a.now)
        peer = u26bundle.Bundle.decode(_read(a.peer_bundle), now=a.now)
        I = hs.Initiator(own, _priv(a.sig_key), _priv(a.nike_key), peer, _hex(a.prologue))
        _send(I.write_msg1())
        I.read_msg2(_recv())
        _send(I.write_msg3(send_full_bundle=not a.cached))
        t = I.transport()
        _send(t.seal(f"ping from {IMPL}".encode()))
        reply, final = t.open(_recv())
        if not final:
            raise CheckFailed("expected a final reply record")
        _send(t.seal(b"", final=True))
    except (hs.HandshakeError, u26bundle.BundleError, DecodeError, ValueError) as exc:
        raise CheckFailed(f"handshake failed: {exc}") from exc
    _report(a.report, I.st, reply.decode("utf-8", "replace"))


def cmd_hs_respond(a):
    try:
        own = u26bundle.Bundle.decode(_read(a.bundle), now=a.now)
        cache = {}
        for kb in a.known_bundle or []:
            b = u26bundle.Bundle.decode(_read(kb), now=a.now)
            cache[b.fingerprint()] = b.raw
        R = hs.Responder(own, _priv(a.sig_key), _priv(a.kem_key), _priv(a.nike_key), _hex(a.prologue),
                         bundle_cache=cache, now=a.now)
        R.read_msg1(_recv())
        _send(R.write_msg2())
        peer = R.read_msg3(_recv())
        t = R.transport()
        ping, final = t.open(_recv())
        if final:
            raise CheckFailed("ping must not be final")
        _send(t.seal(f"pong from {IMPL}".encode(), final=True))
        last, final = t.open(_recv())
        if not final or last:
            raise CheckFailed("expected the initiator's empty final record")
    except (hs.HandshakeError, u26bundle.BundleError, DecodeError, ValueError) as exc:
        raise CheckFailed(f"handshake failed: {exc}") from exc
    _report(a.report, R.st, ping.decode("utf-8", "replace"), peer.user_id)


# ------------------------------------------------------------------------------------------ parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="u26", description="ultimate2026 reference CLI (docs/cli.md)")
    sp = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, *args):
        q = sp.add_parser(name)
        for a in args:
            q.add_argument(*a[0], **a[1]) if isinstance(a, tuple) else q.add_argument(a)
        q.set_defaults(fn=fn)
        return q

    opt = lambda *names, **kw: (names, kw)  # noqa: E731
    add("keygen", cmd_keygen, opt("kind", choices=list(PROFILES)), "out")
    add("pubkey", cmd_pubkey, "key", "out")
    add("fingerprint", cmd_fingerprint, "file")
    add("sign", cmd_sign, "key", "msg", "out", opt("--ctx"))
    add("verify", cmd_verify, "pub", "msg", "sig", opt("--ctx"))
    add("kem-encaps", cmd_kem_encaps, "pub", "out")
    add("kem-decaps", cmd_kem_decaps, "key", "ct")
    add("encrypt", cmd_encrypt, "out", "msg", opt("pubs", nargs="+"), opt("--aad"), opt("--anon"),
        opt("--chunk", type=int, default=enc.DEFAULT_CHUNK))
    add("decrypt", cmd_decrypt, "key", opt("inp", metavar="in"), "out", opt("--aad"))
    add("signcrypt", cmd_signcrypt, "sender", "out", "msg", opt("pubs", nargs="+"), opt("--aad"), opt("--anon"),
        opt("--chunk", type=int, default=enc.DEFAULT_CHUNK))
    add("decrypt-verify", cmd_decrypt_verify, "key", "sender", opt("inp", metavar="in"), "out", opt("--aad"))
    add("nike", cmd_nike, "key", "peer")
    add("bundle-create", cmd_bundle_create, "sig_key", "kem_pub", "nike_pub", "user_id", "out",
        opt("--created", type=int), opt("--expires", type=int, default=0))
    add("bundle-verify", cmd_bundle_verify, "bundle", opt("--now", type=int))
    add("protect", cmd_protect, opt("inp", metavar="in"), "out", opt("--pass", dest="passphrase", required=True),
        opt("--test-params", action="store_true"))
    add("unprotect", cmd_unprotect, opt("inp", metavar="in"), "out", opt("--pass", dest="passphrase", required=True),
        opt("--test-mode", action="store_true"))
    add("hs-initiate", cmd_hs_initiate, opt("--bundle", required=True), opt("--sig-key", required=True),
        opt("--nike-key", required=True), opt("--peer-bundle", required=True), opt("--prologue"),
        opt("--cached", action="store_true"), opt("--now", type=int), opt("--report", required=True))
    add("hs-respond", cmd_hs_respond, opt("--bundle", required=True), opt("--sig-key", required=True),
        opt("--kem-key", required=True), opt("--nike-key", required=True), opt("--known-bundle", action="append"),
        opt("--prologue"), opt("--now", type=int), opt("--report", required=True))
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        a = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    try:
        a.fn(a)
        return 0
    except CheckFailed as exc:
        print(f"u26: {exc}", file=sys.stderr)
        return 1
    except (DecodeError, ValueError, OSError) as exc:
        print(f"u26: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
