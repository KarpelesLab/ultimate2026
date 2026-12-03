"""SPEC §8.2 — passphrase-protected private keys (Argon2id + scrypt combined with TKDF)."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw

from .encoding import DecodeError, Reader, T_PROTECTED, header, u8, u32
from .sym import DEMError, dem_keys, dem_open_single, dem_seal, thash, tkdf


@dataclass(frozen=True)
class Params:
    argon2_m_kib: int = 1 << 20
    argon2_t: int = 4
    argon2_p: int = 4
    scrypt_log2_n: int = 20
    scrypt_r: int = 8
    scrypt_p: int = 1

    def encode(self) -> bytes:
        return (u32(self.argon2_m_kib) + u32(self.argon2_t) + u32(self.argon2_p) + u8(self.scrypt_log2_n)
                + u32(self.scrypt_r) + u32(self.scrypt_p))

    def within_maximum(self) -> bool:
        return (self.argon2_m_kib <= 1 << 22 and self.argon2_t <= 64 and self.argon2_p <= 255
                and self.scrypt_log2_n <= 24 and self.scrypt_r <= 32 and self.scrypt_p <= 16)

    def meets_minimum(self) -> bool:
        m = Params()
        return (self.argon2_m_kib >= m.argon2_m_kib and self.argon2_t >= m.argon2_t and self.argon2_p >= m.argon2_p
                and self.scrypt_log2_n >= m.scrypt_log2_n and self.scrypt_r >= m.scrypt_r
                and self.scrypt_p >= m.scrypt_p)


TEST_PARAMS = Params(argon2_m_kib=1024, argon2_t=1, argon2_p=1, scrypt_log2_n=10, scrypt_r=8, scrypt_p=1)


class ProtectError(ValueError):
    pass


def _pw_key(passphrase: bytes, salt: bytes, p: Params) -> bytes:
    p1 = hash_secret_raw(passphrase, salt, time_cost=p.argon2_t, memory_cost=p.argon2_m_kib,
                         parallelism=p.argon2_p, hash_len=64, type=Type.ID, version=19)
    n = 1 << p.scrypt_log2_n
    p2 = hashlib.scrypt(passphrase, salt=salt, n=n, r=p.scrypt_r, p=p.scrypt_p, dklen=64,
                        maxmem=256 * n * p.scrypt_r * max(1, p.scrypt_p) + (64 << 20))
    return tkdf(p1 + p2, b"U26-protect-v1", 64)


def protect(private_key: bytes, passphrase: bytes, params: Params = Params(), *, test_mode: bool = False) -> bytes:
    if not params.within_maximum():
        raise ProtectError("parameters above the SPEC §8.2 maximum")
    if not params.meets_minimum() and not test_mode:
        raise ProtectError("parameters below the SPEC §8.2 minimum (use test_mode only for test vectors)")
    salt = secrets.token_bytes(32)
    binding = thash(salt + params.encode())
    k_enc, k_mac = dem_keys(_pw_key(passphrase, salt, params), b"U26-protect-v1 dem", binding)
    return header(T_PROTECTED) + salt + params.encode() + dem_seal(k_enc, k_mac, binding, b"", 0, 1, private_key)


def unprotect(blob: bytes, passphrase: bytes, *, test_mode: bool = False) -> bytes:
    r = Reader(blob)
    r.header(T_PROTECTED)
    salt = r.take(32)
    params = Params(r.u32(), r.u32(), r.u32(), r.u8(), r.u32(), r.u32())
    if not params.meets_minimum() and not test_mode:
        raise ProtectError("parameters below the SPEC §8.2 minimum")
    if not params.within_maximum():
        raise ProtectError("parameters above the SPEC §8.2 maximum")
    binding = thash(salt + params.encode())
    k_enc, k_mac = dem_keys(_pw_key(passphrase, salt, params), b"U26-protect-v1 dem", binding)
    try:
        return dem_open_single(k_enc, k_mac, binding, b"", blob[r.pos:])
    except (DEMError, DecodeError) as exc:
        raise ProtectError("wrong passphrase or corrupted key") from exc
