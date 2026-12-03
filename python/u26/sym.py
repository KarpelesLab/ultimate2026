"""SPEC §2.2–§2.7 — symmetric combiners: THash, KMAC256, TKDF, TMAC, TStream, DEM."""

from __future__ import annotations

import hashlib
import hmac as _hmac

import blake3 as _blake3
from Crypto.Cipher import ChaCha20 as _ChaCha20
from Crypto.Hash.cSHAKE256 import _new as _cshake256_new
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:  # Camellia moved to the "decrepit" namespace in recent pyca/cryptography
    from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia as _Camellia
except ImportError:  # pragma: no cover
    _Camellia = algorithms.Camellia

from .encoding import lbytes, u8, u32, u64, xor

TKDF_MAX = 16320
BLAKE3_TKDF_CONTEXT = "ultimate2026 2026-12-03 TKDF v1"


# --- §2.2 THash ----------------------------------------------------------------

def thash(x: bytes) -> bytes:
    """SHA-512(x) || SHA3-512(x) || BLAKE3(x, 64) — 192 bytes."""
    return hashlib.sha512(x).digest() + hashlib.sha3_512(x).digest() + _blake3.blake3(x).digest(64)


class THasher:
    """Streaming THash (used for the signature message digest μ)."""

    def __init__(self, prefix: bytes = b""):
        self._h = (hashlib.sha512(), hashlib.sha3_512(), _blake3.blake3())
        self.update(prefix)

    def update(self, data: bytes) -> "THasher":
        for h in self._h:
            h.update(data)
        return self

    def digest(self) -> bytes:
        return self._h[0].digest() + self._h[1].digest() + self._h[2].digest(64)


# --- §2.3 KMAC256 (SP 800-185) ----------------------------------------------------

def _left_encode(x: int) -> bytes:
    n = max(1, (x.bit_length() + 7) // 8)
    return bytes([n]) + x.to_bytes(n, "big")


def _right_encode(x: int) -> bytes:
    n = max(1, (x.bit_length() + 7) // 8)
    return x.to_bytes(n, "big") + bytes([n])


def _encode_string(s: bytes) -> bytes:
    return _left_encode(8 * len(s)) + s


def _bytepad(x: bytes, w: int) -> bytes:
    z = _left_encode(w) + x
    return z + b"\x00" * ((-len(z)) % w)


def kmac256(key: bytes, data: bytes, out_bits: int, custom: bytes = b"") -> bytes:
    """KMAC256(K, X, L, S) = cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S).

    Built directly on cSHAKE256 because pycryptodome's KMAC256 refuses keys shorter than 32 bytes,
    while U26 (SP 800-185 itself) allows any key length.
    """
    if out_bits % 8:
        raise ValueError("KMAC output must be whole bytes")
    newx = _bytepad(_encode_string(key), 136) + data + _right_encode(out_bits)
    return _cshake256_new(newx, custom, b"KMAC").read(out_bits // 8)


# --- §2.4 TKDF -------------------------------------------------------------------------

def hkdf_sha512(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = _hmac.new(salt, ikm, hashlib.sha512).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = _hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        out += t
        i += 1
    return out[:length]


def tkdf(ikm: bytes, label: bytes, length: int) -> bytes:
    if not 1 <= length <= TKDF_MAX:
        raise ValueError("TKDF length out of range")
    a = hkdf_sha512(b"U26-TKDF-v1", ikm, label, length)
    b = kmac256(ikm, label, 8 * length, b"U26-TKDF-v1")
    c = _blake3.blake3(lbytes(label) + ikm, derive_key_context=BLAKE3_TKDF_CONTEXT).digest(length)
    return xor(xor(a, b), c)


# --- §2.5 TMAC -------------------------------------------------------------------------

TMAC_KEY_LEN = 128
TMAC_TAG_LEN = 96


def tmac(key: bytes, x: bytes) -> bytes:
    if len(key) != TMAC_KEY_LEN:
        raise ValueError("TMAC key must be 128 bytes")
    k_h, k_k, k_b = key[:64], key[64:96], key[96:128]
    return (_hmac.new(k_h, x, hashlib.sha512).digest()[:32]
            + kmac256(k_k, x, 256, b"U26-TMAC-v1")
            + _blake3.blake3(x, key=k_b).digest(32))


def tmac_verify(key: bytes, x: bytes, tag: bytes) -> bool:
    return _hmac.compare_digest(tmac(key, x), tag)


# --- §2.6 TStream ----------------------------------------------------------------------

TSTREAM_KEY_LEN = 128
MAX_CHUNK = 1 << 24


def _ctr(cipher_cls, key: bytes, iv8: bytes, i: int, n: int) -> bytes:
    counter = int.from_bytes(iv8 + u32(i) + u32(0), "big")
    nblocks = (n + 15) // 16
    blocks = b"".join(((counter + j) % (1 << 128)).to_bytes(16, "big") for j in range(nblocks))
    enc = Cipher(cipher_cls(key), modes.ECB()).encryptor()
    return (enc.update(blocks) + enc.finalize())[:n]


def tstream(key: bytes, i: int, n: int) -> bytes:
    if len(key) != TSTREAM_KEY_LEN:
        raise ValueError("TStream key must be 128 bytes")
    if n > MAX_CHUNK or not 0 <= i < (1 << 32):
        raise ValueError("TStream chunk out of range")
    if n == 0:
        return b""
    ka, kc, kx = key[0:32], key[32:64], key[64:96]
    iva, ivc, nx = key[96:104], key[104:112], key[112:128]
    s1 = _ctr(algorithms.AES, ka, iva, i, n)
    s2 = _ctr(_Camellia, kc, ivc, i, n)
    s3 = _ChaCha20.new(key=kx, nonce=nx + u64(i)).encrypt(b"\x00" * n)  # 24-byte nonce = XChaCha20
    return xor(xor(s1, s2), s3)


# --- §2.7 DEM --------------------------------------------------------------------------

class DEMError(ValueError):
    pass


def dem_keys(secret: bytes, label: bytes, binding: bytes) -> tuple[bytes, bytes]:
    k = tkdf(secret, label + binding, 256)
    return k[:128], k[128:]


def _dem_tag_input(binding: bytes, aad: bytes, i: int, final: int, c: bytes) -> bytes:
    return b"U26-DEM-v1" + binding + thash(aad) + u32(i) + u8(final) + lbytes(c)


def dem_seal(k_enc: bytes, k_mac: bytes, binding: bytes, aad: bytes, i: int, final: int, p: bytes) -> bytes:
    if final not in (0, 1):
        raise ValueError("final must be 0 or 1")
    c = xor(p, tstream(k_enc, i, len(p)))
    tag = tmac(k_mac, _dem_tag_input(binding, aad, i, final, c))
    return u8(final) + lbytes(c) + tag


def dem_open_record(k_enc: bytes, k_mac: bytes, binding: bytes, aad: bytes, i: int,
                    final: int, c: bytes, tag: bytes) -> bytes:
    if not tmac_verify(k_mac, _dem_tag_input(binding, aad, i, final, c), tag):
        raise DEMError(f"chunk {i}: authentication failed")
    return xor(c, tstream(k_enc, i, len(c)))


def dem_parse_record(r) -> tuple[int, bytes, bytes]:
    """Read one DEMSeal record from a Reader: (final, c, tag)."""
    final = r.u8()
    if final not in (0, 1):
        raise DEMError("bad final flag")
    c = r.lbytes()
    if len(c) > MAX_CHUNK:
        raise DEMError("chunk too large")
    tag = r.take(TMAC_TAG_LEN)
    return final, c, tag


def dem_open_single(k_enc: bytes, k_mac: bytes, binding: bytes, aad: bytes, record: bytes) -> bytes:
    """Open a record that must be the single, final record of its stream (index 0)."""
    from .encoding import Reader
    r = Reader(record)
    final, c, tag = dem_parse_record(r)
    r.end()
    if final != 1:
        raise DEMError("expected a single final record")
    return dem_open_record(k_enc, k_mac, binding, aad, 0, 1, c, tag)
