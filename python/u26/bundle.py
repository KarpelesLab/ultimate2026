"""SPEC §8.1 — key bundles: a signing key certifying a KEM key and a NIKE key."""

from __future__ import annotations

import time
from dataclasses import dataclass

from . import sig as u26sig
from .encoding import DecodeError, Reader, T_BUNDLE, header, lbytes, u64
from .keys import PrivateKey, PublicKey, fpr

BUNDLE_CTX = b"U26-bundle-v1"
CLOCK_SKEW = 300


class BundleError(ValueError):
    pass


@dataclass(frozen=True)
class Bundle:
    sig_pk: PublicKey
    kem_pk: PublicKey
    nike_pk: PublicKey
    created: int
    expires: int
    user_id: str
    signature: bytes
    raw: bytes

    def fingerprint(self) -> bytes:
        return fpr(self.raw)

    @staticmethod
    def body(sig_pk: PublicKey, kem_pk: PublicKey, nike_pk: PublicKey, created: int, expires: int,
             user_id: str) -> bytes:
        return (header(T_BUNDLE) + lbytes(sig_pk.encode()) + lbytes(kem_pk.encode()) + lbytes(nike_pk.encode())
                + u64(created) + u64(expires) + lbytes(user_id.encode("utf-8")))

    @classmethod
    def create(cls, sig_sk: PrivateKey, kem_pk: PublicKey, nike_pk: PublicKey, user_id: str,
               created: int | None = None, expires: int = 0) -> "Bundle":
        created = int(time.time()) if created is None else created
        body = cls.body(sig_sk.public, kem_pk, nike_pk, created, expires, user_id)
        s = u26sig.sign(sig_sk, body, BUNDLE_CTX)
        raw = body + lbytes(s)
        return cls(sig_sk.public, kem_pk, nike_pk, created, expires, user_id, s, raw)

    @classmethod
    def decode(cls, data: bytes, *, now: int | None = None, validate: bool = True) -> "Bundle":
        r = Reader(data)
        r.header(T_BUNDLE)
        sig_pk = PublicKey.decode(r.lbytes(), "sig", validate=False)
        kem_pk = PublicKey.decode(r.lbytes(), "kem", validate=False)
        nike_pk = PublicKey.decode(r.lbytes(), "nike", validate=False)
        created, expires = r.u64(), r.u64()
        try:
            user_id = r.lbytes().decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DecodeError("user id is not UTF-8") from exc
        body_len = r.pos
        s = r.lbytes()
        r.end()
        b = cls(sig_pk, kem_pk, nike_pk, created, expires, user_id, s, bytes(data))
        if validate:
            b.validate(data[:body_len], now)
        return b

    def validate(self, body: bytes, now: int | None) -> None:
        from .components import PROFILE_KEM_MAX, PROFILE_NIKE_MAX, PROFILE_SIG_MAX
        now = int(time.time()) if now is None else now
        if (self.sig_pk.profile, self.kem_pk.profile, self.nike_pk.profile) != (
                PROFILE_SIG_MAX, PROFILE_KEM_MAX, PROFILE_NIKE_MAX):
            raise BundleError("bundle keys must use the MAX profiles")
        for pk in (self.sig_pk, self.kem_pk, self.nike_pk):
            pk.validate()
        if not u26sig.verify(self.sig_pk, body, self.signature, BUNDLE_CTX):
            raise BundleError("bundle self-signature is invalid")
        if self.created > now + CLOCK_SKEW:
            raise BundleError("bundle created in the future")
        if self.expires and self.expires < now:
            raise BundleError("bundle expired")
        seen = set()
        for pk in (self.sig_pk, self.kem_pk, self.nike_pk):
            for _, v in pk.parts:
                if v in seen:
                    raise BundleError("component key material reused across keys")
                seen.add(v)
