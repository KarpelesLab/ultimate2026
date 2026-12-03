"""SPEC §5 — U26-SIG: composite AND-signatures."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from . import components as comps
from .encoding import DecodeError, Reader, T_SIGNATURE, header, lbytes, u8, u16
from .keys import PrivateKey, PublicKey, _parse_components
from .sym import THasher, tkdf

DOMAIN = b"U26-SIG-v1"


class SignError(RuntimeError):
    pass


def message_digest(R: bytes, message: bytes | None = None, chunks=None) -> bytes:
    """μ = THash("U26-SIG-v1 msg" || R || m); `chunks` allows streaming."""
    h = THasher(b"U26-SIG-v1 msg" + R)
    if message is not None:
        h.update(message)
    for c in chunks or ():
        h.update(c)
    return h.digest()


def m_prime(profile: int, pk_fpr: bytes, ctx: bytes, R: bytes, mu: bytes) -> bytes:
    if len(ctx) > 255:
        raise ValueError("ctx must be at most 255 bytes")
    return DOMAIN + u16(profile) + pk_fpr + u8(len(ctx)) + ctx + R + mu


def component_input(alg_id: int, mp: bytes) -> bytes:
    return b"U26-SIG-v1/" + u16(alg_id) + mp


@dataclass(frozen=True)
class Signature:
    profile: int
    pk_fpr: bytes
    R: bytes
    parts: tuple[tuple[int, bytes], ...]

    def encode(self) -> bytes:
        return (header(T_SIGNATURE) + u16(self.profile) + self.pk_fpr + self.R
                + u16(len(self.parts)) + b"".join(u16(a) + lbytes(s) for a, s in self.parts))

    @classmethod
    def decode(cls, data: bytes) -> "Signature":
        r = Reader(data)
        r.header(T_SIGNATURE)
        profile = r.u16()
        if profile not in comps.PROFILES or comps.PROFILES[profile][0] != "sig":
            raise DecodeError("not a signature profile")
        pk_fpr = r.take(192)
        R = r.take(64)
        parts = _parse_components(r, profile)
        r.end()
        return cls(profile, pk_fpr, R, tuple(parts))


def sign(sk: PrivateKey, message: bytes, ctx: bytes = b"", *, mu: bytes | None = None,
         R: bytes | None = None) -> bytes:
    """Sign `message` (or a precomputed μ together with its R). Returns the encoded Signature."""
    if sk.kind != "sig":
        raise ValueError("not a signing key")
    pk_fpr = sk.public.fingerprint()
    if R is None:
        R = tkdf(sk.secret + secrets.token_bytes(64), b"U26-SIG-v1 randomizer", 64)
    if mu is None:
        mu = message_digest(R, message)
    mp = m_prime(sk.profile, pk_fpr, ctx, R, mu)
    parts = []
    for alg, sk_i in sk.parts:
        c = comps.component(sk.profile, alg)
        pk_i = sk.public.component(alg)
        inp = component_input(alg, mp)
        for _attempt in range(4):  # first try + up to 3 retries (SPEC §5.2)
            sig_i = c.sign(sk_i, inp)
            if c.verify(pk_i, inp, sig_i):
                break
        else:
            raise SignError(f"component {c.name} produced no verifiable signature")
        parts.append((alg, sig_i))
    return Signature(sk.profile, pk_fpr, R, tuple(parts)).encode()


def verify(pk: PublicKey, message: bytes, signature: bytes, ctx: bytes = b"", *,
           mu: bytes | None = None, explain: list | None = None) -> bool:
    """Strict AND verification. `explain`, if given, receives the names of failing components."""
    if pk.kind != "sig":
        raise ValueError("not a signature public key")
    try:
        sig = Signature.decode(signature)
    except DecodeError as exc:
        if explain is not None:
            explain.append(f"decode: {exc}")
        return False
    if sig.profile != pk.profile or sig.pk_fpr != pk.fingerprint():
        if explain is not None:
            explain.append("signature is not bound to this public key")
        return False
    if len(ctx) > 255:
        return False
    if mu is None:
        mu = message_digest(sig.R, message)
    mp = m_prime(pk.profile, sig.pk_fpr, ctx, sig.R, mu)
    ok = True
    for (alg, sig_i), (alg_pk, pk_i) in zip(sig.parts, pk.parts):
        assert alg == alg_pk  # guaranteed by _parse_components
        c = comps.component(pk.profile, alg)
        if not c.verify(pk_i, component_input(alg, mp), sig_i):
            ok = False
            if explain is None:
                return False
            explain.append(c.name)
    return ok
