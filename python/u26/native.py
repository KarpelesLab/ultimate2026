"""ctypes bindings to the pinned native libraries (SPEC §3.5): liboqs and libntruprime.

The library directory defaults to <repo>/third_party/prefix/lib (built by scripts/build-deps.sh)
and can be overridden with the U26_NATIVE_LIB environment variable.
"""

from __future__ import annotations

import ctypes as C
import os
from functools import lru_cache
from pathlib import Path

_DEFAULT_LIB = Path(__file__).resolve().parents[2] / "third_party" / "prefix" / "lib"


def _libdir() -> Path:
    return Path(os.environ.get("U26_NATIVE_LIB", _DEFAULT_LIB))


class _OQS_SIG(C.Structure):
    _fields_ = [
        ("method_name", C.c_char_p), ("alg_version", C.c_char_p), ("claimed_nist_level", C.c_uint8),
        ("euf_cma", C.c_bool), ("suf_cma", C.c_bool), ("sig_with_ctx_support", C.c_bool),
        ("length_public_key", C.c_size_t), ("length_secret_key", C.c_size_t), ("length_signature", C.c_size_t),
    ]


class _OQS_KEM(C.Structure):
    _fields_ = [
        ("method_name", C.c_char_p), ("alg_version", C.c_char_p), ("claimed_nist_level", C.c_uint8),
        ("ind_cca", C.c_bool), ("length_public_key", C.c_size_t), ("length_secret_key", C.c_size_t),
        ("length_ciphertext", C.c_size_t), ("length_shared_secret", C.c_size_t),
        ("length_keypair_seed", C.c_size_t), ("length_encaps_seed", C.c_size_t),
    ]


@lru_cache(maxsize=None)
def _oqs() -> C.CDLL:
    lib = C.CDLL(str(_libdir() / "liboqs.so"))
    lib.OQS_SIG_new.restype = C.POINTER(_OQS_SIG)
    lib.OQS_SIG_new.argtypes = [C.c_char_p]
    lib.OQS_KEM_new.restype = C.POINTER(_OQS_KEM)
    lib.OQS_KEM_new.argtypes = [C.c_char_p]
    lib.OQS_version.restype = C.c_char_p
    lib.OQS_init()
    return lib


@lru_cache(maxsize=None)
def _ntruprime() -> C.CDLL:
    d = _libdir()
    for dep in ("librandombytes-kernel.so.1", "libcpucycles.so.1"):
        p = d / dep
        if p.exists():
            C.CDLL(str(p), mode=C.RTLD_GLOBAL)
    return C.CDLL(str(d / "libntruprime.so"))


def oqs_version() -> str:
    return _oqs().OQS_version().decode()


class OQSSig:
    def __init__(self, name: str):
        lib = _oqs()
        p = lib.OQS_SIG_new(name.encode())
        if not p:
            raise RuntimeError(f"liboqs does not provide signature {name!r}")
        self._lib, self._p, self.name = lib, p, name
        s = p.contents
        self.pk_len, self.sk_len, self.sig_len = s.length_public_key, s.length_secret_key, s.length_signature

    def keypair(self) -> tuple[bytes, bytes]:
        pk, sk = C.create_string_buffer(self.pk_len), C.create_string_buffer(self.sk_len)
        if self._lib.OQS_SIG_keypair(self._p, pk, sk) != 0:
            raise RuntimeError(f"{self.name}: keypair failed")
        return pk.raw, sk.raw

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        if len(sk) != self.sk_len:
            raise ValueError(f"{self.name}: bad secret key length")
        sig, sl = C.create_string_buffer(self.sig_len), C.c_size_t(0)
        if self._lib.OQS_SIG_sign(self._p, sig, C.byref(sl), msg, C.c_size_t(len(msg)), sk) != 0:
            raise RuntimeError(f"{self.name}: sign failed")
        return sig.raw[:sl.value]

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        if len(pk) != self.pk_len or len(sig) > self.sig_len:
            return False
        return self._lib.OQS_SIG_verify(self._p, msg, C.c_size_t(len(msg)), sig, C.c_size_t(len(sig)), pk) == 0


class OQSKem:
    def __init__(self, name: str):
        lib = _oqs()
        p = lib.OQS_KEM_new(name.encode())
        if not p:
            raise RuntimeError(f"liboqs does not provide KEM {name!r}")
        self._lib, self._p, self.name = lib, p, name
        k = p.contents
        self.pk_len, self.sk_len = k.length_public_key, k.length_secret_key
        self.ct_len, self.ss_len = k.length_ciphertext, k.length_shared_secret

    def keypair(self) -> tuple[bytes, bytes]:
        pk, sk = C.create_string_buffer(self.pk_len), C.create_string_buffer(self.sk_len)
        if self._lib.OQS_KEM_keypair(self._p, pk, sk) != 0:
            raise RuntimeError(f"{self.name}: keypair failed")
        return pk.raw, sk.raw

    def encaps(self, pk: bytes) -> tuple[bytes, bytes]:
        if len(pk) != self.pk_len:
            raise ValueError(f"{self.name}: bad public key length")
        ct, ss = C.create_string_buffer(self.ct_len), C.create_string_buffer(self.ss_len)
        if self._lib.OQS_KEM_encaps(self._p, ct, ss, pk) != 0:
            raise RuntimeError(f"{self.name}: encaps failed")
        return ct.raw, ss.raw

    def decaps(self, sk: bytes, ct: bytes) -> bytes | None:
        """Returns None on an explicit error (implicit rejection is applied by the caller)."""
        if len(ct) != self.ct_len or len(sk) != self.sk_len:
            return None
        ss = C.create_string_buffer(self.ss_len)
        if self._lib.OQS_KEM_decaps(self._p, ss, ct, sk) != 0:
            return None
        return ss.raw


class Sntrup1277:
    """libntruprime sntrup1277 (SPEC §3.5)."""

    pk_len, sk_len, ct_len, ss_len = 2067, 3059, 1847, 32
    name = "sntrup1277"

    def __init__(self):
        self._lib = _ntruprime()

    def keypair(self) -> tuple[bytes, bytes]:
        pk, sk = C.create_string_buffer(self.pk_len), C.create_string_buffer(self.sk_len)
        self._lib.ntruprime_kem_sntrup1277_keypair(pk, sk)
        return pk.raw, sk.raw

    def encaps(self, pk: bytes) -> tuple[bytes, bytes]:
        if len(pk) != self.pk_len:
            raise ValueError("sntrup1277: bad public key length")
        ct, ss = C.create_string_buffer(self.ct_len), C.create_string_buffer(self.ss_len)
        self._lib.ntruprime_kem_sntrup1277_enc(ct, ss, pk)
        return ct.raw, ss.raw

    def decaps(self, sk: bytes, ct: bytes) -> bytes | None:
        if len(ct) != self.ct_len or len(sk) != self.sk_len:
            return None
        ss = C.create_string_buffer(self.ss_len)
        self._lib.ntruprime_kem_sntrup1277_dec(ss, ct, sk)
        return ss.raw
