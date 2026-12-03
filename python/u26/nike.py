"""SPEC §7.1 — U26-NIKE: static non-interactive key agreement."""

from __future__ import annotations

from . import components as comps
from .encoding import lbytes, u16
from .keys import PrivateKey, PublicKey
from .sym import tkdf


class NIKEError(ValueError):
    pass


def agree(sk: PrivateKey, peer: PublicKey, *, validate_peer: bool = True, return_parts: bool = False):
    if sk.kind != "nike" or peer.kind != "nike":
        raise ValueError("NIKE requires NIKE keys")
    if sk.profile != peer.profile:
        raise NIKEError("profile mismatch")
    if validate_peer:
        peer.validate()
    zs = []
    for (alg, sk_i), (alg_p, pk_i) in zip(sk.parts, peer.parts):
        if alg != alg_p:
            raise NIKEError("component mismatch")
        c = comps.component(sk.profile, alg)
        try:
            # peer validation already happened above (once); CSIDH validation is expensive
            z = c.dh(sk_i, pk_i) if alg != 0x2201 else _csidh_no_revalidate(sk_i, pk_i)
        except comps.ComponentError as exc:
            raise NIKEError(f"{c.name}: {exc}") from exc
        zs.append((alg, z))
    f_lo, f_hi = sorted([sk.public.fingerprint(), peer.fingerprint()])
    T = (b"U26-NIKE-v1" + u16(sk.profile) + f_lo + f_hi
         + b"".join(u16(a) + lbytes(z) for a, z in zs))
    out = tkdf(T, b"U26-NIKE-v1 combine", 64)
    return (out, zs) if return_parts else out


def _csidh_no_revalidate(sk_i: bytes, pk_i: bytes) -> bytes:
    from . import csidh
    return csidh.shared(sk_i, pk_i, validate_peer=False)
