"""SPEC §6.2 / §6.3 — U26-KEM: composite encapsulation with implicit rejection."""

from __future__ import annotations

from . import components as comps
from .encoding import DecodeError, Reader, lbytes, u16
from .keys import PrivateKey, PublicKey
from .sym import tkdf


def _transcript(profile: int, pk_fpr: bytes, items: list[tuple[int, bytes, bytes]]) -> bytes:
    return (b"U26-KEM-v1" + u16(profile) + pk_fpr
            + b"".join(u16(a) + lbytes(ct) + lbytes(ss) for a, ct, ss in items))


def combine(profile: int, pk_fpr: bytes, items: list[tuple[int, bytes, bytes]]) -> bytes:
    return tkdf(_transcript(profile, pk_fpr, items), b"U26-KEM-v1 combine", 64)


def encode_ct(parts: list[tuple[int, bytes]]) -> bytes:
    return u16(len(parts)) + b"".join(u16(a) + lbytes(c) for a, c in parts)


def parse_ct(r: Reader, profile: int) -> list[tuple[int, bytes]]:
    expected = comps.PROFILES[profile][1]
    n = r.u16()
    if n != len(expected):
        raise DecodeError("wrong number of KEM ciphertext components")
    out = []
    for want in expected:
        a = r.u16()
        if a != want:
            raise DecodeError("KEM ciphertext component out of order")
        out.append((a, r.lbytes()))
    return out


def encaps(pk: PublicKey, *, return_parts: bool = False):
    """Returns (CT bytes, MS) — and the per-component (alg, ct, ss) list if `return_parts`."""
    if pk.kind != "kem":
        raise ValueError("not a KEM public key")
    items = []
    for alg, pk_i in pk.parts:
        ct_i, ss_i = comps.component(pk.profile, alg).encaps(pk_i)
        items.append((alg, ct_i, ss_i))
    ms = combine(pk.profile, pk.fingerprint(), items)
    ct = encode_ct([(a, c) for a, c, _ in items])
    return (ct, ms, items) if return_parts else (ct, ms)


def implicit_reject(sk: PrivateKey, alg: int, ct_i: bytes, length: int) -> bytes:
    return tkdf(sk.secret, b"U26-KEM-v1 implicit-reject" + u16(alg) + ct_i, length)


def decaps(sk: PrivateKey, ct: bytes | list[tuple[int, bytes]], *, return_parts: bool = False):
    """Decapsulate. Structural errors raise DecodeError; component failures are absorbed (implicit rejection)."""
    if sk.kind != "kem":
        raise ValueError("not a KEM private key")
    if isinstance(ct, (bytes, bytearray)):
        r = Reader(ct)
        parts = parse_ct(r, sk.profile)
        r.end()
    else:
        parts = ct
    for alg, ct_i in parts:  # structural: exact component lengths (SPEC §6.3, §10.6)
        if len(ct_i) != comps.component(sk.profile, alg).ct_len:
            raise DecodeError(f"KEM ciphertext component {alg:#06x} has the wrong length")
    items = []
    for (alg, ct_i), (alg_sk, sk_i) in zip(parts, sk.parts):
        assert alg == alg_sk
        c = comps.component(sk.profile, alg)
        ss_i = c.decaps(sk_i, ct_i)  # every component is always run
        if ss_i is None:
            ss_i = implicit_reject(sk, alg, ct_i, c.ss_len)
        items.append((alg, ct_i, ss_i))
    ms = combine(sk.profile, sk.public.fingerprint(), items)
    return (ms, items) if return_parts else ms
