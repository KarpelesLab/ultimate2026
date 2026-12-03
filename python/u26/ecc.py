"""Generic short-Weierstrass arithmetic (reference quality, NOT constant time).

Used for the curves pyca/cryptography does not expose: secp256k1 (BIP-340), SM2 (sm2p256v1) and
GOST R 34.10-2012 512-bit paramSetA. P-521 and brainpoolP512r1 go through pyca/cryptography (OpenSSL).
"""

from __future__ import annotations

from dataclasses import dataclass

from .encoding import i2osp, os2ip

Point = tuple[int, int] | None  # affine; None is the point at infinity


@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    a: int
    b: int
    q: int  # prime group order (all curves here have cofactor 1)
    gx: int
    gy: int
    size: int  # field element size in bytes

    @property
    def g(self) -> Point:
        return (self.gx, self.gy)

    def on_curve(self, P: Point) -> bool:
        if P is None:
            return False
        x, y = P
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    # Jacobian coordinates internally
    def _to_jac(self, P: Point):
        return (1, 1, 0) if P is None else (P[0], P[1], 1)

    def _from_jac(self, J) -> Point:
        X, Y, Z = J
        if Z == 0:
            return None
        zi = pow(Z, -1, self.p)
        zi2 = zi * zi % self.p
        return (X * zi2 % self.p, Y * zi2 * zi % self.p)

    def _jdouble(self, J):
        X, Y, Z = J
        p = self.p
        if Z == 0 or Y == 0:
            return (1, 1, 0)
        YY = Y * Y % p
        S = 4 * X * YY % p
        M = (3 * X * X + self.a * pow(Z, 4, p)) % p
        X3 = (M * M - 2 * S) % p
        Y3 = (M * (S - X3) - 8 * YY * YY) % p
        Z3 = 2 * Y * Z % p
        return (X3, Y3, Z3)

    def _jadd(self, J1, J2):
        p = self.p
        X1, Y1, Z1 = J1
        X2, Y2, Z2 = J2
        if Z1 == 0:
            return J2
        if Z2 == 0:
            return J1
        Z1Z1, Z2Z2 = Z1 * Z1 % p, Z2 * Z2 % p
        U1, U2 = X1 * Z2Z2 % p, X2 * Z1Z1 % p
        S1, S2 = Y1 * Z2 * Z2Z2 % p, Y2 * Z1 * Z1Z1 % p
        if U1 == U2:
            return self._jdouble(J1) if S1 == S2 else (1, 1, 0)
        H, R = (U2 - U1) % p, (S2 - S1) % p
        HH = H * H % p
        HHH = H * HH % p
        V = U1 * HH % p
        X3 = (R * R - HHH - 2 * V) % p
        Y3 = (R * (V - X3) - S1 * HHH) % p
        Z3 = H * Z1 * Z2 % p
        return (X3, Y3, Z3)

    def add(self, P: Point, Q: Point) -> Point:
        return self._from_jac(self._jadd(self._to_jac(P), self._to_jac(Q)))

    def neg(self, P: Point) -> Point:
        return None if P is None else (P[0], (-P[1]) % self.p)

    def mul(self, k: int, P: Point) -> Point:
        R = (1, 1, 0)
        J = self._to_jac(P)
        for bit in bin(k)[2:] if k > 0 else "":
            R = self._jdouble(R)
            if bit == "1":
                R = self._jadd(R, J)
        return self._from_jac(R)

    # SEC1 uncompressed encoding
    def encode_point(self, P: Point) -> bytes:
        assert P is not None
        return b"\x04" + i2osp(P[0], self.size) + i2osp(P[1], self.size)

    def decode_point(self, data: bytes) -> Point:
        if len(data) != 1 + 2 * self.size or data[0] != 4:
            raise ValueError(f"{self.name}: bad point encoding")
        P = (os2ip(data[1:1 + self.size]), os2ip(data[1 + self.size:]))
        if not self.on_curve(P):
            raise ValueError(f"{self.name}: point not on curve")
        return P

    def self_check(self) -> None:
        assert self.on_curve(self.g), self.name
        assert self.mul(self.q, self.g) is None, self.name


SECP256K1 = Curve(
    "secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    q=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    size=32,
)

SM2P256V1 = Curve(
    "sm2p256v1",
    p=0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF,
    a=0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC,
    b=0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93,
    q=0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123,
    gx=0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7,
    gy=0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0,
    size=32,
)

# id-tc26-gost-3410-12-512-paramSetA (RFC 7836 §A.1.1), cofactor 1
GOST512A = Curve(
    "id-tc26-gost-3410-12-512-paramSetA",
    p=(1 << 512) - 569,
    a=(1 << 512) - 569 - 3,
    b=0x00E8C2505DEDFC86DDC1BD0B2B6667F1DA34B82574761CB0E879BD081CFD0B6265EE3CB090F30D27614CB4574010DA90DD862EF9D4EBEE4761503190785A71C760,
    q=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF27E69532F48D89116FF22B8D4E0560609B4B38ABFAD2B85DCACDB1411F10B275,
    gx=3,
    gy=0x7503CFE87A836AE3A61B8816E25450E6CE5E1C93ACF1ABC1778064FDCBEFA921DF1626BE4FD036E93D75E6A50E3A41E98028FE5FC235F5B889A589CB5215F2A4,
    size=64,
)
