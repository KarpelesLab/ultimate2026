"""SPEC §4.1 / §4.2 — composite public and private key objects."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from . import components as comps
from .encoding import (DecodeError, Reader, T_KEM_PRIV, T_KEM_PUB, T_NIKE_PRIV, T_NIKE_PUB, T_SIG_PRIV,
                       T_SIG_PUB, header, lbytes, u16)
from .sym import thash

PUB_TYPE = {"sig": T_SIG_PUB, "kem": T_KEM_PUB, "nike": T_NIKE_PUB}
PRIV_TYPE = {"sig": T_SIG_PRIV, "kem": T_KEM_PRIV, "nike": T_NIKE_PRIV}


def fpr(obj: bytes) -> bytes:
    """fpr(X) = THash("U26-fpr-v1" || X) — 192 bytes."""
    return thash(b"U26-fpr-v1" + obj)


def display_id(obj: bytes) -> str:
    import hashlib
    return hashlib.sha3_256(fpr(obj)).digest()[:16].hex()


def _kind(profile: int) -> str:
    if profile not in comps.PROFILES:
        raise DecodeError(f"unknown profile {profile:#06x}")
    return comps.PROFILES[profile][0]


def _parse_components(r: Reader, profile: int) -> list[tuple[int, bytes]]:
    expected = comps.PROFILES[profile][1]
    n = r.u16()
    if n != len(expected):
        raise DecodeError("wrong number of components for profile")
    out = []
    for want in expected:
        alg = r.u16()
        if alg != want:
            raise DecodeError(f"component {alg:#06x} where {want:#06x} was expected")
        out.append((alg, r.lbytes()))
    return out


def _encode_components(items: list[tuple[int, bytes]]) -> bytes:
    return u16(len(items)) + b"".join(u16(a) + lbytes(v) for a, v in items)


@dataclass(frozen=True)
class PublicKey:
    profile: int
    parts: tuple[tuple[int, bytes], ...]

    @property
    def kind(self) -> str:
        return _kind(self.profile)

    def encode(self) -> bytes:
        return header(PUB_TYPE[self.kind]) + u16(self.profile) + _encode_components(list(self.parts))

    def fingerprint(self) -> bytes:
        return fpr(self.encode())

    def component(self, alg_id: int) -> bytes:
        return dict(self.parts)[alg_id]

    @classmethod
    def decode(cls, data: bytes, kind: str | None = None, validate: bool = True) -> "PublicKey":
        r = Reader(data)
        if len(data) < 6:
            raise DecodeError("truncated")
        obj_type = data[5]
        kinds = {v: k for k, v in PUB_TYPE.items()}
        if obj_type not in kinds or (kind is not None and kinds[obj_type] != kind):
            raise DecodeError("not a public key of the expected kind")
        r.header(obj_type)
        profile = r.u16()
        if _kind(profile) != kinds[obj_type]:
            raise DecodeError("profile does not match object type")
        parts = _parse_components(r, profile)
        r.end()
        pk = cls(profile, tuple(parts))
        if validate:
            pk.validate()
        return pk

    def validate(self) -> None:
        """SPEC §10.6 — every component must pass its public-key validation."""
        for alg, v in self.parts:
            comps.component(self.profile, alg).check_pk(v)


@dataclass(frozen=True)
class PrivateKey:
    public: PublicKey
    secret: bytes
    parts: tuple[tuple[int, bytes], ...]

    @property
    def profile(self) -> int:
        return self.public.profile

    @property
    def kind(self) -> str:
        return self.public.kind

    def component(self, alg_id: int) -> bytes:
        return dict(self.parts)[alg_id]

    def encode(self) -> bytes:
        return (header(PRIV_TYPE[self.kind]) + u16(self.profile) + lbytes(self.public.encode())
                + self.secret + _encode_components(list(self.parts)))

    @classmethod
    def decode(cls, data: bytes, kind: str | None = None) -> "PrivateKey":
        r = Reader(data)
        if len(data) < 6:
            raise DecodeError("truncated")
        obj_type = data[5]
        kinds = {v: k for k, v in PRIV_TYPE.items()}
        if obj_type not in kinds or (kind is not None and kinds[obj_type] != kind):
            raise DecodeError("not a private key of the expected kind")
        r.header(obj_type)
        profile = r.u16()
        pub = PublicKey.decode(r.lbytes(), kind=kinds[obj_type], validate=False)
        if pub.profile != profile:
            raise DecodeError("private key profile does not match its public key")
        secret = r.take(64)
        parts = _parse_components(r, profile)
        r.end()
        return cls(pub, secret, tuple(parts))


def generate(profile: int) -> PrivateKey:
    """Generate a composite key pair for `profile` (every component independently)."""
    pub_parts, priv_parts = [], []
    for alg in comps.PROFILES[profile][1]:
        pk, sk = comps.component(profile, alg).keygen()
        pub_parts.append((alg, pk))
        priv_parts.append((alg, sk))
    return PrivateKey(PublicKey(profile, tuple(pub_parts)), secrets.token_bytes(64), tuple(priv_parts))
