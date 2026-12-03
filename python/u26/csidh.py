"""CSIDH-4096 (SPEC §3.6) — reference implementation, NOT constant time.

Montgomery curves E_A : y² = x³ + A·x² + x over F_p with
p = 4·∏ℓ_i − 1, ℓ_i = the first 418 odd primes except 1151 (the SQALE CSIDH-4096 prime).
Private key: e ∈ {−1, +1}^417. Public key: the Montgomery coefficient A of [e] ⋆ E_0.
"""

from __future__ import annotations

import secrets

try:
    import gmpy2
    from gmpy2 import mpz

    def _legendre(a, p):
        return gmpy2.legendre(a, p)

    def _inv(a, p):
        return gmpy2.invert(a, p)
except ImportError:  # pragma: no cover - plain-int fallback (much slower)
    mpz = int

    def _legendre(a, p):
        r = pow(a, (p - 1) // 2, p)
        return -1 if r == p - 1 else int(r)

    def _inv(a, p):
        return pow(a, -1, p)

from .encoding import i2osp, os2ip


def _odd_primes(count_plus_skip: int) -> list[int]:
    out, n = [], 3
    while len(out) < count_plus_skip:
        if all(n % q for q in range(3, int(n ** 0.5) + 1, 2)):
            out.append(n)
        n += 2
    return out


ELLS: list[int] = [l for l in _odd_primes(418) if l != 1151]
N = len(ELLS)  # 417
P = mpz(4)
for _l in ELLS:
    P *= _l
P -= 1
SK_LEN = (N + 7) // 8  # 53
PK_LEN = 512


class CSIDHError(ValueError):
    pass


# --- x-only Montgomery arithmetic (projective X:Z, affine A) -----------------------

def _xdbl(X, Z, a24):
    p = P
    t0 = (X + Z) ** 2 % p
    t1 = (X - Z) ** 2 % p
    t2 = t0 - t1
    return t0 * t1 % p, t2 * (t1 + a24 * t2) % p


def _xadd(XP, ZP, XQ, ZQ, Xd, Zd):
    p = P
    u = (XP - ZP) * (XQ + ZQ) % p
    v = (XP + ZP) * (XQ - ZQ) % p
    return Zd * (u + v) ** 2 % p, Xd * (u - v) ** 2 % p


def _xmul(X, Z, k: int, A):
    """Montgomery ladder: [k](X:Z)."""
    if k == 0 or Z == 0:
        return mpz(1), mpz(0)
    a24 = (A + 2) * _inv(4, P) % P
    R0X, R0Z = X, Z
    R1X, R1Z = _xdbl(X, Z, a24)
    for bit in bin(k)[3:]:
        if bit == "1":
            R0X, R0Z = _xadd(R0X, R0Z, R1X, R1Z, X, Z)
            R1X, R1Z = _xdbl(R1X, R1Z, a24)
        else:
            R1X, R1Z = _xadd(R0X, R0Z, R1X, R1Z, X, Z)
            R0X, R0Z = _xdbl(R0X, R0Z, a24)
    return R0X, R0Z


def _isogeny(A, KX, KZ, ell: int, pts):
    """Odd-degree ℓ isogeny with kernel <K> (Vélu / Costello–Hisil / Meyer–Reith).

    Returns the codomain coefficient A' and the images of `pts`.
    """
    p = P
    a24 = (A + 2) * _inv(4, p) % p
    d = (ell - 1) // 2
    # kernel multiples K, 2K, ..., dK
    ks = [(KX, KZ)]
    if d >= 2:
        ks.append(_xdbl(KX, KZ, a24))
    for i in range(2, d):
        (X1, Z1), (X2, Z2) = ks[-1], ks[-2]
        ks.append(_xadd(X1, Z1, KX, KZ, X2, Z2))
    # codomain via twisted Edwards coefficients a = A+2, d = A-2
    piY, piZ = mpz(1), mpz(1)
    for Xi, Zi in ks:
        piY = piY * (Xi - Zi) % p
        piZ = piZ * (Xi + Zi) % p
    ea = pow(A + 2, ell, p) * pow(piZ, 8, p) % p
    ed = pow(A - 2, ell, p) * pow(piY, 8, p) % p
    A2 = 2 * (ea + ed) * _inv((ea - ed) % p, p) % p
    # push points
    out = []
    for X, Z in pts:
        if Z == 0:
            out.append((X, Z))
            continue
        nx, nz = mpz(1), mpz(1)
        for Xi, Zi in ks:
            nx = nx * (X * Xi - Z * Zi) % p
            nz = nz * (X * Zi - Z * Xi) % p
        out.append((X * nx * nx % p, Z * nz * nz % p))
    return A2, out


def _prod(idx) -> int:
    r = 1
    for i in idx:
        r *= ELLS[i]
    return r


def group_action(A: int, exps: list[int]) -> int:
    """[e] ⋆ E_A for exponent vector e (entries in any small range)."""
    if len(exps) != N:
        raise ValueError("exponent vector length")
    A = mpz(A)
    e = list(exps)
    while any(e):
        x = mpz(secrets.randbelow(int(P)))
        rhs = (x * x * x + A * x * x + x) % P
        s = _legendre(rhs, P)
        if s == 0:
            continue
        S = [i for i in range(N) if e[i] != 0 and (e[i] > 0) == (s > 0)]
        if not S:
            continue
        k = _prod(S)
        X, Z = _xmul(x, mpz(1), (int(P) + 1) // k, A)
        state = {"A": A}

        def rec(PX, PZ, idx, pts):
            if len(idx) == 1:
                i = idx[0]
                if PZ != 0:
                    state["A"], pts = _isogeny(state["A"], PX, PZ, ELLS[i], pts)
                    e[i] -= s
                return pts
            mid = len(idx) // 2
            left, right = idx[:mid], idx[mid:]
            LX, LZ = _xmul(PX, PZ, _prod(right), state["A"])
            pts = rec(LX, LZ, left, [(PX, PZ)] + pts)
            (QX, QZ), pts = pts[0], pts[1:]
            return rec(QX, QZ, right, pts)

        rec(X, Z, S, [])
        A = state["A"]
    return int(A)


# --- validation (SPEC §3.6) -------------------------------------------------------------

def _isqrt(n: int) -> int:
    try:
        return int(gmpy2.isqrt(n))
    except NameError:  # pragma: no cover
        import math
        return math.isqrt(n)


_BOUND = 4 * _isqrt(int(P)) + 4  # strictly greater than 4·sqrt(p)


def validate(A: int) -> bool:
    """Supersingularity test (CSIDH paper, Alg. 3 style)."""
    if not 0 <= A < P or A in (2, int(P) - 2):
        return False
    A = mpz(A)
    for _attempt in range(32):  # SPEC §3.6: up to 32 points, then reject
        x = mpz(secrets.randbelow(int(P)))
        X, Z = _xmul(x, mpz(1), 4, A)
        if Z == 0:
            continue
        found = {"d": 1, "bad": False}

        def rec(QX, QZ, idx):
            if found["bad"] or found["d"] > _BOUND:
                return
            if len(idx) == 1:
                ell = ELLS[idx[0]]
                if QZ != 0:
                    _, z = _xmul(QX, QZ, ell, A)
                    if z != 0:
                        found["bad"] = True
                        return
                    found["d"] *= ell
                return
            mid = len(idx) // 2
            left, right = idx[:mid], idx[mid:]
            rec(*_xmul(QX, QZ, _prod(right), A), left)
            rec(*_xmul(QX, QZ, _prod(left), A), right)

        rec(X, Z, list(range(N)))
        if found["bad"]:
            return False
        if found["d"] > _BOUND:
            return True
    return False


# --- key encoding -----------------------------------------------------------------

def sk_to_exps(sk: bytes) -> list[int]:
    if len(sk) != SK_LEN:
        raise CSIDHError("bad CSIDH private key length")
    if sk[-1] >> (N - 8 * (SK_LEN - 1)):
        raise CSIDHError("non-canonical CSIDH private key (padding bits set)")
    return [1 if (sk[k >> 3] >> (k & 7)) & 1 else -1 for k in range(N)]


def keygen() -> tuple[bytes, bytes]:
    raw = bytearray(secrets.token_bytes(SK_LEN))
    raw[-1] &= (1 << (N - 8 * (SK_LEN - 1))) - 1
    sk = bytes(raw)
    return public_from_secret(sk), sk


def public_from_secret(sk: bytes) -> bytes:
    return i2osp(group_action(0, sk_to_exps(sk)), PK_LEN)


def decode_pk(pk: bytes) -> int:
    if len(pk) != PK_LEN:
        raise CSIDHError("bad CSIDH public key length")
    A = os2ip(pk)
    if not validate(A):
        raise CSIDHError("CSIDH public key is not a valid supersingular curve")
    return A


def shared(sk: bytes, pk_peer: bytes, validate_peer: bool = True) -> bytes:
    A = decode_pk(pk_peer) if validate_peer else os2ip(pk_peer)
    return i2osp(group_action(A, sk_to_exps(sk)), PK_LEN)
