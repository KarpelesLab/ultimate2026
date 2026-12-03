"""SPEC §2.1 / §4 — byte encoding helpers and the common object header."""

from __future__ import annotations

MAGIC = b"U26!"
VERSION = 0x01

# Object types (SPEC §4)
T_SIG_PUB = 0x01
T_SIG_PRIV = 0x02
T_KEM_PUB = 0x03
T_KEM_PRIV = 0x04
T_SIGNATURE = 0x05
T_ENC_MSG = 0x06
T_BUNDLE = 0x07
T_PROTECTED = 0x08
T_NIKE_PUB = 0x09
T_NIKE_PRIV = 0x0A
T_HS_MSG = 0x0B


class DecodeError(ValueError):
    """Raised on any non-canonical or malformed encoding."""


def u8(v: int) -> bytes:
    return v.to_bytes(1, "big")


def u16(v: int) -> bytes:
    return v.to_bytes(2, "big")


def u32(v: int) -> bytes:
    return v.to_bytes(4, "big")


def u64(v: int) -> bytes:
    return v.to_bytes(8, "big")


def lbytes(x: bytes) -> bytes:
    """bytes(x) = u32(len(x)) || x"""
    return u32(len(x)) + bytes(x)


def i2osp(n: int, length: int) -> bytes:
    if n < 0 or n >= 1 << (8 * length):
        raise ValueError("integer too large")
    return n.to_bytes(length, "big")


def os2ip(b: bytes) -> int:
    return int.from_bytes(b, "big")


def header(obj_type: int) -> bytes:
    return MAGIC + u8(VERSION) + u8(obj_type)


def xor(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("xor length mismatch")
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


class Reader:
    """Strict sequential parser: every read is bounds checked, `end()` rejects trailing data."""

    def __init__(self, data: bytes):
        self.data = memoryview(bytes(data))
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise DecodeError("truncated input")
        out = bytes(self.data[self.pos:self.pos + n])
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "big")

    def lbytes(self) -> bytes:
        return self.take(self.u32())

    def header(self, obj_type: int) -> None:
        if self.take(4) != MAGIC:
            raise DecodeError("bad magic")
        if self.u8() != VERSION:
            raise DecodeError("unsupported version")
        t = self.u8()
        if t != obj_type:
            raise DecodeError(f"wrong object type {t:#04x}, expected {obj_type:#04x}")

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def end(self) -> None:
        if self.pos != len(self.data):
            raise DecodeError("trailing bytes")
