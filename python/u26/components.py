"""SPEC §3 / §4.3 / §5.2 / §6.1 — every component primitive behind a uniform interface.

Signature components: keygen() -> (pk, sk); sign(sk, msg) -> sig; verify(pk, msg, sig) -> bool
KEM components:       keygen() -> (pk, sk); encaps(pk) -> (ct, ss); decaps(sk, ct) -> ss | None
NIKE components:      keygen() -> (pk, sk); dh(sk, pk_peer) -> Z (raises ComponentError)
All components:       check_pk(pk) raises ComponentError on an invalid public key (SPEC §10.6).

Reference quality: clear rather than fast, and NOT constant time.
"""

from __future__ import annotations

import hashlib
import math
import secrets
from functools import lru_cache

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, mlkem, padding, rsa, x448, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from . import csidh

try:
    from gmpy2 import powmod as _powmod
except ImportError:  # pragma: no cover
    _powmod = pow
from .ecc import GOST512A, SECP256K1, SM2P256V1, Curve
from .encoding import i2osp, os2ip
from .native import OQSKem, OQSSig, Sntrup1277


class ComponentError(ValueError):
    pass


def _rand_scalar(q: int) -> int:
    return 1 + secrets.randbelow(q - 1)


# =====================================================================================
# RSA-4096 (signatures 0x0101 and KEM 0x1101) — SPEC §4.3
# =====================================================================================

RSA_E = 65537
RSA_BYTES = 512


@lru_cache(maxsize=1)
def _small_primes_product() -> int:
    sieve = bytearray([1]) * (1 << 16)
    sieve[0:2] = b"\x00\x00"
    for i in range(2, 256):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    prod = 1
    for i in range(3, 1 << 16, 2):
        if sieve[i]:
            prod *= i
    return prod


def rsa_check_pk(pk: bytes) -> int:
    if len(pk) != RSA_BYTES:
        raise ComponentError("RSA: bad modulus length")
    n = os2ip(pk)
    if n.bit_length() != 4096 or n % 2 == 0:
        raise ComponentError("RSA: modulus must be odd and exactly 4096 bits")
    if math.gcd(n, _small_primes_product()) != 1:
        raise ComponentError("RSA: modulus has a small prime factor")
    return n


def rsa_keygen() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=RSA_E, key_size=4096)
    nums = key.private_numbers()
    p, q = max(nums.p, nums.q), min(nums.p, nums.q)
    return i2osp(p * q, RSA_BYTES), i2osp(p, 256) + i2osp(q, 256)


def rsa_private(sk: bytes) -> rsa.RSAPrivateKey:
    if len(sk) != 512:
        raise ComponentError("RSA: bad private key length")
    p, q = os2ip(sk[:256]), os2ip(sk[256:])
    if not p > q > 1:
        raise ComponentError("RSA: private key requires p > q")
    lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
    d = pow(RSA_E, -1, lam)
    pub = rsa.RSAPublicNumbers(RSA_E, p * q)
    return rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), pub).private_key()


_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64)


class RSAPSS:
    id, name = 0x0101, "RSA-4096-PSS"

    keygen = staticmethod(rsa_keygen)

    def check_pk(self, pk):
        rsa_check_pk(pk)

    def sign(self, sk, msg):
        return rsa_private(sk).sign(msg, _PSS, hashes.SHA512())

    def verify(self, pk, msg, sig):
        if len(sig) != RSA_BYTES:
            return False
        try:
            rsa.RSAPublicNumbers(RSA_E, rsa_check_pk(pk)).public_key().verify(sig, msg, _PSS, hashes.SHA512())
            return True
        except (InvalidSignature, ComponentError):
            return False


class RSAKEM:
    id, name = 0x1101, "RSA-4096-KEM"
    ss_len = ct_len = 512

    keygen = staticmethod(rsa_keygen)

    def check_pk(self, pk):
        rsa_check_pk(pk)

    def encaps(self, pk):
        n = rsa_check_pk(pk)
        z = 2 + secrets.randbelow(n - 3)  # uniform in [2, n-2]
        return i2osp(pow(z, RSA_E, n), RSA_BYTES), i2osp(z, RSA_BYTES)

    def decaps(self, sk, ct):
        if len(ct) != RSA_BYTES:
            return None
        nums = rsa_private(sk).private_numbers()
        n = nums.p * nums.q
        c = os2ip(ct)
        if not 2 <= c <= n - 2:
            return None
        return i2osp(pow(c, nums.d, n), RSA_BYTES)


# =====================================================================================
# OpenSSL-backed elliptic curves: P-521 and brainpoolP512r1 (ECDSA + ECDH)
# =====================================================================================

class _OpenSSLCurve:
    def __init__(self, curve: ec.EllipticCurve, size: int, order: int):
        self.curve, self.size, self.order = curve, size, order

    def keygen(self):
        k = ec.generate_private_key(self.curve)
        d = k.private_numbers().private_value
        return self.encode_pub(k.public_key()), i2osp(d, self.size)

    def encode_pub(self, pub):
        return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def pub(self, pk: bytes):
        if len(pk) != 1 + 2 * self.size or pk[0] != 4:
            raise ComponentError(f"{self.curve.name}: bad point encoding")
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(self.curve, pk)
        except ValueError as exc:
            raise ComponentError(f"{self.curve.name}: invalid point") from exc

    def priv(self, sk: bytes):
        if len(sk) != self.size:
            raise ComponentError("bad EC private key length")
        d = os2ip(sk)
        if not 1 <= d < self.order:
            raise ComponentError("EC private scalar out of range")
        return ec.derive_private_key(d, self.curve)

    def dh(self, sk: bytes, pk: bytes) -> bytes:
        try:
            z = self.priv(sk).exchange(ec.ECDH(), self.pub(pk))
        except ValueError as exc:
            raise ComponentError("ECDH failed") from exc
        return z.rjust(self.size, b"\x00")


P521 = _OpenSSLCurve(ec.SECP521R1(), 66,
                     0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409)
BP512 = _OpenSSLCurve(ec.BrainpoolP512R1(), 64,
                      0xAADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069)


class ECDSA:
    def __init__(self, ident, name, oc: _OpenSSLCurve):
        self.id, self.name, self.c = ident, name, oc

    def keygen(self):
        return self.c.keygen()

    def check_pk(self, pk):
        self.c.pub(pk)

    def sign(self, sk, msg):
        # OpenSSL derives the ECDSA nonce from fresh randomness mixed with the private key and digest (hedged).
        der = self.c.priv(sk).sign(msg, ec.ECDSA(hashes.SHA512()))
        r, s = decode_dss_signature(der)
        return i2osp(r, self.c.size) + i2osp(s, self.c.size)

    def verify(self, pk, msg, sig):
        if len(sig) != 2 * self.c.size:
            return False
        r, s = os2ip(sig[:self.c.size]), os2ip(sig[self.c.size:])
        if not (1 <= r < self.c.order and 1 <= s < self.c.order):
            return False
        try:
            self.c.pub(pk).verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA512()))
            return True
        except (InvalidSignature, ComponentError):
            return False


# =====================================================================================
# EdDSA
# =====================================================================================

class EdDSA:
    def __init__(self, ident, name, mod, pk_len, sig_len):
        self.id, self.name, self.mod, self.pk_len, self.sig_len = ident, name, mod, pk_len, sig_len
        self._priv = mod.Ed448PrivateKey if mod is ed448 else mod.Ed25519PrivateKey
        self._pub = mod.Ed448PublicKey if mod is ed448 else mod.Ed25519PublicKey

    def keygen(self):
        k = self._priv.generate()
        return k.public_key().public_bytes_raw(), k.private_bytes_raw()

    def check_pk(self, pk):
        if len(pk) != self.pk_len:
            raise ComponentError(f"{self.name}: bad public key length")
        try:
            self._pub.from_public_bytes(pk)
        except ValueError as exc:
            raise ComponentError(f"{self.name}: invalid public key") from exc

    def sign(self, sk, msg):
        return self._priv.from_private_bytes(sk).sign(msg)

    def verify(self, pk, msg, sig):
        if len(sig) != self.sig_len or len(pk) != self.pk_len:
            return False
        try:
            self._pub.from_public_bytes(pk).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False


# =====================================================================================
# BIP-340 Schnorr over secp256k1 (pure Python, following the BIP reference code)
# =====================================================================================

def _tagged(tag: bytes, data: bytes) -> bytes:
    t = hashlib.sha256(tag).digest()
    return hashlib.sha256(t + t + data).digest()


def _lift_x(x: int):
    c = SECP256K1
    if x >= c.p:
        return None
    y_sq = (pow(x, 3, c.p) + 7) % c.p
    y = pow(y_sq, (c.p + 1) // 4, c.p)
    if pow(y, 2, c.p) != y_sq:
        return None
    return (x, y if y % 2 == 0 else c.p - y)


class BIP340:
    id, name = 0x0106, "BIP340-secp256k1"
    TAG = b"U26-SIG-v1/BIP340"

    def msg32(self, msg: bytes) -> bytes:
        return _tagged(self.TAG, msg)

    def keygen(self):
        c = SECP256K1
        d = _rand_scalar(c.q)
        return i2osp(c.mul(d, c.g)[0], 32), i2osp(d, 32)

    def check_pk(self, pk):
        if len(pk) != 32 or _lift_x(os2ip(pk)) is None:
            raise ComponentError("BIP-340: invalid public key")

    def sign(self, sk, msg):
        return self.sign_raw(sk, self.msg32(msg), secrets.token_bytes(32))

    def verify(self, pk, msg, sig):
        return self.verify_raw(pk, self.msg32(msg), sig)

    @staticmethod
    def sign_raw(sk: bytes, m: bytes, aux: bytes) -> bytes:
        """BIP-340 Sign(sk, m, aux_rand) on a 32-byte message."""
        c = SECP256K1
        d0 = os2ip(sk)
        if not 1 <= d0 < c.q:
            raise ComponentError("BIP-340: bad secret key")
        P = c.mul(d0, c.g)
        d = d0 if P[1] % 2 == 0 else c.q - d0
        t = i2osp(d ^ os2ip(_tagged(b"BIP0340/aux", aux)), 32)
        k0 = os2ip(_tagged(b"BIP0340/nonce", t + i2osp(P[0], 32) + m)) % c.q
        if k0 == 0:
            raise ComponentError("BIP-340: nonce is zero")
        R = c.mul(k0, c.g)
        k = k0 if R[1] % 2 == 0 else c.q - k0
        e = os2ip(_tagged(b"BIP0340/challenge", i2osp(R[0], 32) + i2osp(P[0], 32) + m)) % c.q
        return i2osp(R[0], 32) + i2osp((k + e * d) % c.q, 32)

    @staticmethod
    def verify_raw(pk: bytes, m: bytes, sig: bytes) -> bool:
        c = SECP256K1
        if len(pk) != 32 or len(sig) != 64:
            return False
        P = _lift_x(os2ip(pk))
        r, s = os2ip(sig[:32]), os2ip(sig[32:])
        if P is None or r >= c.p or s >= c.q:
            return False
        e = os2ip(_tagged(b"BIP0340/challenge", sig[:32] + pk + m)) % c.q
        R = c.add(c.mul(s, c.g), c.mul(c.q - e, P))
        return R is not None and R[1] % 2 == 0 and R[0] == r


# =====================================================================================
# SM2 (GB/T 32918.2) with SM3
# =====================================================================================

def sm3(data: bytes) -> bytes:
    return hashlib.new("sm3", data).digest()


class SM2:
    id, name = 0x0107, "SM2-SM3"
    ID = b"ultimate2026"
    c: Curve = SM2P256V1

    def keygen(self):
        d = 1 + secrets.randbelow(self.c.q - 2)  # [1, n-2]
        return self.c.encode_point(self.c.mul(d, self.c.g)), i2osp(d, 32)

    def check_pk(self, pk):
        try:
            self.c.decode_point(pk)
        except ValueError as exc:
            raise ComponentError(str(exc)) from exc

    def za(self, pk: bytes) -> bytes:
        c = self.c
        entl = (8 * len(self.ID)).to_bytes(2, "big")
        return sm3(entl + self.ID + i2osp(c.a, 32) + i2osp(c.b, 32) + i2osp(c.gx, 32) + i2osp(c.gy, 32) + pk[1:])

    def sign(self, sk, msg):
        c = self.c
        d = os2ip(sk)
        if not 1 <= d <= c.q - 2:
            raise ComponentError("SM2: bad private key")
        pk = c.encode_point(c.mul(d, c.g))
        e = os2ip(sm3(self.za(pk) + msg))
        while True:
            k = _rand_scalar(c.q)
            x1 = c.mul(k, c.g)[0]
            r = (e + x1) % c.q
            if r == 0 or r + k == c.q:
                continue
            s = pow(1 + d, -1, c.q) * (k - r * d) % c.q
            if s != 0:
                return i2osp(r, 32) + i2osp(s, 32)

    def verify(self, pk, msg, sig):
        c = self.c
        if len(sig) != 64:
            return False
        try:
            P = c.decode_point(pk)
        except ValueError:
            return False
        r, s = os2ip(sig[:32]), os2ip(sig[32:])
        if not (1 <= r < c.q and 1 <= s < c.q):
            return False
        t = (r + s) % c.q
        if t == 0:
            return False
        e = os2ip(sm3(self.za(pk) + msg))
        X = c.add(c.mul(s, c.g), c.mul(t, P))
        return X is not None and (e + X[0]) % c.q == r


# =====================================================================================
# GOST R 34.10-2012 (512-bit, paramSetA) with Streebog-512 — SPEC §5.2, §5.4
# =====================================================================================

def streebog512(data: bytes) -> bytes:
    """Streebog-512 with the conventional hash-API byte order of SPEC §5.4 (as gogost, gost-engine and gostcrypto).

    The digest byte string is little-endian with respect to RFC 6986's numeric printing, so the GOST integer
    alpha of the digest is OS2IP(reverse(h)).
    """
    import gostcrypto
    return gostcrypto.gosthash.new("streebog512", data=data).digest()


def _gost_point(pk: bytes):
    c = GOST512A
    if len(pk) != 128:
        raise ComponentError("GOST: bad public key length")
    P = (os2ip(pk[:64]), os2ip(pk[64:]))
    if not c.on_curve(P):
        raise ComponentError("GOST: point not on curve")
    return P


def _gost_pub(P) -> bytes:
    return i2osp(P[0], 64) + i2osp(P[1], 64)


class GOST:
    id, name = 0x0108, "GOST2012-512A-Streebog512"
    c: Curve = GOST512A

    def keygen(self):
        d = _rand_scalar(self.c.q)
        return _gost_pub(self.c.mul(d, self.c.g)), i2osp(d, 64)

    def check_pk(self, pk):
        _gost_point(pk)

    def _e(self, msg):
        e = os2ip(streebog512(msg)[::-1]) % self.c.q
        return e or 1

    def sign(self, sk, msg):
        c = self.c
        d = os2ip(sk)
        if not 1 <= d < c.q:
            raise ComponentError("GOST: bad private key")
        e = self._e(msg)
        while True:
            k = _rand_scalar(c.q)
            r = c.mul(k, c.g)[0] % c.q
            if r == 0:
                continue
            s = (r * d + k * e) % c.q
            if s != 0:
                return i2osp(r, 64) + i2osp(s, 64)

    def verify(self, pk, msg, sig):
        c = self.c
        if len(sig) != 128:
            return False
        try:
            Q = _gost_point(pk)
        except ComponentError:
            return False
        r, s = os2ip(sig[:64]), os2ip(sig[64:])
        if not (1 <= r < c.q and 1 <= s < c.q):
            return False
        v = pow(self._e(msg), -1, c.q)
        z1, z2 = s * v % c.q, (-r * v) % c.q
        C = c.add(c.mul(z1, c.g), c.mul(z2, Q))
        return C is not None and C[0] % c.q == r


# =====================================================================================
# BLS12-381, min-pk, basic scheme (py_ecc G2Basic)
# =====================================================================================

BLS_R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


class BLS:
    id, name = 0x0109, "BLS12381-G2-minpk-NUL"

    @staticmethod
    def _impl():
        from py_ecc.bls import G2Basic
        return G2Basic

    def keygen(self):
        sk = self._impl().KeyGen(secrets.token_bytes(32))
        return self._impl().SkToPk(sk), i2osp(sk, 32)

    def check_pk(self, pk):
        if len(pk) != 48 or not self._impl().KeyValidate(pk):
            raise ComponentError("BLS: invalid public key")

    def sign(self, sk, msg):
        d = os2ip(sk)
        if not 1 <= d < BLS_R:
            raise ComponentError("BLS: bad private key")
        return self._impl().Sign(d, msg)

    def verify(self, pk, msg, sig):
        if len(pk) != 48 or len(sig) != 96:
            return False
        try:
            return bool(self._impl().Verify(pk, msg, sig))
        except Exception:  # py_ecc raises on malformed points
            return False


# =====================================================================================
# ML-DSA-87 (FIPS 204, seed-form private key) via pyca/cryptography
# =====================================================================================

class MLDSA87:
    id, name = 0x0201, "ML-DSA-87"
    pk_len, sig_len = 2592, 4627

    def keygen(self):
        k = mldsa.MLDSA87PrivateKey.generate()
        return k.public_key().public_bytes_raw(), k.private_bytes_raw()

    def check_pk(self, pk):
        if len(pk) != self.pk_len:
            raise ComponentError("ML-DSA-87: bad public key length")
        mldsa.MLDSA87PublicKey.from_public_bytes(pk)

    def sign(self, sk, msg):
        if len(sk) != 32:
            raise ComponentError("ML-DSA-87: private key must be the 32-byte seed")
        return mldsa.MLDSA87PrivateKey.from_seed_bytes(sk).sign(msg)

    def verify(self, pk, msg, sig):
        if len(sig) != self.sig_len or len(pk) != self.pk_len:
            return False
        try:
            mldsa.MLDSA87PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False


# =====================================================================================
# liboqs-pinned signature components
# =====================================================================================

class OQSSigComponent:
    def __init__(self, ident, oqs_name):
        self.id, self.name, self.oqs_name = ident, oqs_name, oqs_name
        self._impl = None

    @property
    def impl(self) -> OQSSig:
        if self._impl is None:
            self._impl = OQSSig(self.oqs_name)
        return self._impl

    def keygen(self):
        return self.impl.keypair()

    def check_pk(self, pk):
        if len(pk) != self.impl.pk_len:
            raise ComponentError(f"{self.name}: bad public key length")

    def sign(self, sk, msg):
        return self.impl.sign(sk, msg)

    def verify(self, pk, msg, sig):
        if len(sig) != self.impl.sig_len:  # SPEC §10.6: exact lengths
            return False
        return self.impl.verify(pk, msg, sig)


# =====================================================================================
# KEM components
# =====================================================================================

class DHKEM:
    """SPEC §6.1: DH-KEM from a NIKE group: ct = ephemeral public key, ss = Z."""

    def __init__(self, ident, name, nike):
        self.id, self.name, self.nike = ident, name, nike
        self.ss_len = nike.z_len
        self.ct_len = nike.pk_len

    def keygen(self):
        return self.nike.keygen()

    def check_pk(self, pk):
        self.nike.check_pk(pk)

    def encaps(self, pk):
        self.nike.check_pk(pk)
        epk, esk = self.nike.keygen()
        return epk, self.nike.dh(esk, pk)

    def decaps(self, sk, ct):
        try:
            return self.nike.dh(sk, ct)
        except (ComponentError, ValueError):
            return None


class MLKEM1024:
    id, name = 0x1201, "ML-KEM-1024"
    pk_len, ct_len, ss_len = 1568, 1568, 32

    def keygen(self):
        k = mlkem.MLKEM1024PrivateKey.generate()
        return k.public_key().public_bytes_raw(), k.private_bytes_raw()

    def check_pk(self, pk):
        if len(pk) != self.pk_len:
            raise ComponentError("ML-KEM-1024: bad public key length")
        try:
            mlkem.MLKEM1024PublicKey.from_public_bytes(pk)  # includes the FIPS 203 modulus check
        except ValueError as exc:
            raise ComponentError("ML-KEM-1024: invalid encapsulation key") from exc

    def encaps(self, pk):
        self.check_pk(pk)
        ss, ct = mlkem.MLKEM1024PublicKey.from_public_bytes(pk).encapsulate()
        return ct, ss

    def decaps(self, sk, ct):
        if len(ct) != self.ct_len or len(sk) != 64:
            return None
        return mlkem.MLKEM1024PrivateKey.from_seed_bytes(sk).decapsulate(ct)


class NativeKEM:
    def __init__(self, ident, name, factory):
        self.id, self.name, self._factory = ident, name, factory
        self._impl = None

    @property
    def impl(self):
        if self._impl is None:
            self._impl = self._factory()
        return self._impl

    @property
    def ss_len(self):
        return self.impl.ss_len

    @property
    def ct_len(self):
        return self.impl.ct_len

    def keygen(self):
        return self.impl.keypair()

    def check_pk(self, pk):
        if len(pk) != self.impl.pk_len:
            raise ComponentError(f"{self.name}: bad public key length")

    def encaps(self, pk):
        self.check_pk(pk)
        return self.impl.encaps(pk)

    def decaps(self, sk, ct):
        return self.impl.decaps(sk, ct)


# =====================================================================================
# NIKE components (also used by DH-KEM)
# =====================================================================================

def _euler_e_scaled(bits: int) -> int:
    one = 1 << (bits + 64)
    s, t, n = 0, one, 0
    while t:
        s += t
        n += 1
        t //= n
    return s >> 64


@lru_cache(maxsize=1)
def ffdhe8192_p() -> int:
    """RFC 7919 ffdhe8192: p = 2^8192 − 2^8128 + ([2^8062 · e] + 10965728) · 2^64 − 1."""
    b = 8192
    return (1 << b) - (1 << (b - 64)) + (_euler_e_scaled(b - 130) + 10965728) * (1 << 64) - 1


class FFDH:
    id, name = 0x2101, "ffdhe8192"
    z_len = pk_len = 1024

    def keygen(self):
        p = ffdhe8192_p()
        x = 1 + secrets.randbelow((1 << 1024) - 1)
        return i2osp(int(_powmod(2, x, p)), 1024), i2osp(x, 128)

    def check_pk(self, pk):
        p = ffdhe8192_p()
        if len(pk) != 1024:
            raise ComponentError("FFDH: bad public key length")
        y = os2ip(pk)
        if not 2 <= y <= p - 2 or _powmod(y, (p - 1) // 2, p) != 1:
            raise ComponentError("FFDH: public value outside the prime-order subgroup")

    def dh(self, sk, pk):
        self.check_pk(pk)
        if len(sk) != 128 or os2ip(sk) == 0:
            raise ComponentError("FFDH: bad private key")
        p = ffdhe8192_p()
        z = int(_powmod(os2ip(pk), os2ip(sk), p))
        if z in (0, 1, p - 1):
            raise ComponentError("FFDH: degenerate shared value")
        return i2osp(z, 1024)


class OpenSSLECDH:
    def __init__(self, ident, name, oc: _OpenSSLCurve):
        self.id, self.name, self.c = ident, name, oc
        self.z_len = oc.size
        self.pk_len = 1 + 2 * oc.size

    def keygen(self):
        return self.c.keygen()

    def check_pk(self, pk):
        self.c.pub(pk)

    def dh(self, sk, pk):
        return self.c.dh(sk, pk)


class XDH:
    def __init__(self, ident, name, mod, size):
        self.id, self.name, self.size, self.z_len, self.pk_len = ident, name, size, size, size
        self._priv = mod.X448PrivateKey if mod is x448 else mod.X25519PrivateKey
        self._pub = mod.X448PublicKey if mod is x448 else mod.X25519PublicKey

    def keygen(self):
        k = self._priv.generate()
        return k.public_key().public_bytes_raw(), k.private_bytes_raw()

    def check_pk(self, pk):
        if len(pk) != self.size:
            raise ComponentError(f"{self.name}: bad public key length")

    def dh(self, sk, pk):
        self.check_pk(pk)
        try:
            z = self._priv.from_private_bytes(sk).exchange(self._pub.from_public_bytes(pk))
        except ValueError as exc:
            raise ComponentError(f"{self.name}: exchange failed") from exc
        if z == bytes(self.size):
            raise ComponentError(f"{self.name}: all-zero shared secret")
        return z


class PyECDH:
    """ECDH on a cofactor-1 curve implemented in ecc.py (SM2 curve, GOST paramSetA)."""

    def __init__(self, ident, name, curve: Curve, gost_encoding: bool, max_scalar: int | None = None):
        self.id, self.name, self.c, self.gost = ident, name, curve, gost_encoding
        self.pk_len = curve.size * 2 + (0 if gost_encoding else 1)
        self.z_len = curve.size
        self.max_d = max_scalar if max_scalar is not None else curve.q - 1

    def _enc(self, P):
        return _gost_pub(P) if self.gost else self.c.encode_point(P)

    def _dec(self, pk):
        if self.gost:
            return _gost_point(pk)
        try:
            return self.c.decode_point(pk)
        except ValueError as exc:
            raise ComponentError(str(exc)) from exc

    def keygen(self):
        d = 1 + secrets.randbelow(self.max_d)  # [1, max_d]
        return self._enc(self.c.mul(d, self.c.g)), i2osp(d, self.c.size)

    def check_pk(self, pk):
        self._dec(pk)

    def dh(self, sk, pk):
        d = os2ip(sk)
        if len(sk) != self.c.size or not 1 <= d <= self.max_d:
            raise ComponentError(f"{self.name}: bad private key")
        Z = self.c.mul(d, self._dec(pk))
        if Z is None:
            raise ComponentError(f"{self.name}: shared point is the identity")
        return i2osp(Z[0], self.c.size)


class CSIDHNike:
    id, name = 0x2201, "CSIDH-4096"
    z_len = pk_len = csidh.PK_LEN

    def keygen(self):
        return csidh.keygen()

    def check_pk(self, pk):
        try:
            csidh.decode_pk(pk)
        except csidh.CSIDHError as exc:
            raise ComponentError(str(exc)) from exc

    def dh(self, sk, pk):
        try:
            return csidh.shared(sk, pk, validate_peer=True)
        except csidh.CSIDHError as exc:
            raise ComponentError(str(exc)) from exc


# =====================================================================================
# Registry
# =====================================================================================

_nike_ffdh = FFDH()
_nike_p521 = OpenSSLECDH(0x2102, "ECDH-P521", P521)
_nike_bp512 = OpenSSLECDH(0x2103, "ECDH-brainpoolP512r1", BP512)
_nike_x448 = XDH(0x2104, "X448", x448, 56)
_nike_x25519 = XDH(0x2105, "X25519", x25519, 32)
_nike_sm2 = PyECDH(0x2106, "ECDH-SM2", SM2P256V1, gost_encoding=False, max_scalar=SM2P256V1.q - 2)
_nike_gost = PyECDH(0x2107, "ECDH-GOST2012-512A", GOST512A, gost_encoding=True)
_nike_csidh = CSIDHNike()

SIG_COMPONENTS = {c.id: c for c in [
    RSAPSS(),
    ECDSA(0x0102, "ECDSA-P521-SHA512", P521),
    ECDSA(0x0103, "ECDSA-brainpoolP512r1-SHA512", BP512),
    EdDSA(0x0104, "Ed448", ed448, 57, 114),
    EdDSA(0x0105, "Ed25519", ed25519, 32, 64),
    BIP340(),
    SM2(),
    GOST(),
    BLS(),
    MLDSA87(),
    OQSSigComponent(0x0202, "Falcon-padded-1024"),
    OQSSigComponent(0x0203, "SLH_DSA_PURE_SHAKE_256S"),
    OQSSigComponent(0x0204, "SLH_DSA_PURE_SHA2_256S"),
    OQSSigComponent(0x0205, "FAEST-256S"),
    OQSSigComponent(0x0206, "FAEST-EM-256S"),
    OQSSigComponent(0x0207, "MAYO-5"),
    OQSSigComponent(0x0208, "OV-V-pkc-skc"),
    OQSSigComponent(0x0209, "SNOVA_V_K"),
    OQSSigComponent(0x020A, "QRUOV-5q31L10-shake"),
    OQSSigComponent(0x020B, "mqom3_cat5_gf2_shorter_ct"),
    OQSSigComponent(0x020C, "SDitH3-L5-gf2-short"),
    OQSSigComponent(0x020D, "cross-rsdpg-256-small"),
    OQSSigComponent(0x020E, "SQIsign-p664-17"),
]}

KEM_COMPONENTS = {c.id: c for c in [
    RSAKEM(),
    DHKEM(0x1102, "DHKEM-ffdhe8192", _nike_ffdh),
    DHKEM(0x1103, "DHKEM-P521", _nike_p521),
    DHKEM(0x1104, "DHKEM-brainpoolP512r1", _nike_bp512),
    DHKEM(0x1105, "DHKEM-X448", _nike_x448),
    DHKEM(0x1106, "DHKEM-X25519", _nike_x25519),
    DHKEM(0x1107, "DHKEM-SM2", _nike_sm2),
    DHKEM(0x1108, "DHKEM-GOST2012-512A", _nike_gost),
    MLKEM1024(),
    NativeKEM(0x1202, "FrodoKEM-1344-SHAKE", lambda: OQSKem("FrodoKEM-1344-SHAKE")),
    NativeKEM(0x1203, "NTRU-HPS-4096-821", lambda: OQSKem("NTRU-HPS-4096-821")),
    NativeKEM(0x1204, "sntrup1277", Sntrup1277),
    NativeKEM(0x1205, "HQC-5", lambda: OQSKem("HQC-5")),
    NativeKEM(0x1206, "BIKE-L5", lambda: OQSKem("BIKE-L5")),
    NativeKEM(0x1207, "Classic-McEliece-8192128", lambda: OQSKem("Classic-McEliece-8192128")),
]}

NIKE_COMPONENTS = {c.id: c for c in [
    _nike_ffdh, _nike_p521, _nike_bp512, _nike_x448, _nike_x25519, _nike_sm2, _nike_gost, _nike_csidh,
]}

# Profiles (SPEC §3)
PROFILE_SIG_MAX = 0x0001
PROFILE_KEM_MAX = 0x0002
PROFILE_NIKE_MAX = 0x0003
PROFILE_KEM_EPH = 0x0004

PROFILES = {
    PROFILE_SIG_MAX: ("sig", sorted(SIG_COMPONENTS)),
    PROFILE_KEM_MAX: ("kem", sorted(KEM_COMPONENTS)),
    PROFILE_NIKE_MAX: ("nike", sorted(NIKE_COMPONENTS)),
    PROFILE_KEM_EPH: ("kem", [i for i in sorted(KEM_COMPONENTS) if i not in (0x1101, 0x1207)]),
}

REGISTRIES = {"sig": SIG_COMPONENTS, "kem": KEM_COMPONENTS, "nike": NIKE_COMPONENTS}


def component(profile: int, alg_id: int):
    kind, _ = PROFILES[profile]
    return REGISTRIES[kind][alg_id]
