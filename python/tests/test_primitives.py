"""Known-answer tests for the building blocks (external vectors where they exist)."""

import hashlib

from u26 import sym
from u26.components import BIP340, ffdhe8192_p, streebog512
from u26.ecc import GOST512A, SECP256K1, SM2P256V1


def test_kmac256_sp800_185_samples():
    k = bytes(range(0x40, 0x60))
    # SP 800-185 KMAC256 samples #4 and #5
    assert sym.kmac256(k, bytes([0, 1, 2, 3]), 512, b"My Tagged Application").hex().upper().startswith(
        "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7")
    assert sym.kmac256(k, bytes(range(200)), 512, b"").hex().upper().startswith(
        "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691")


def test_kmac256_short_keys_allowed():
    assert len(sym.kmac256(b"", b"x", 256, b"")) == 32


def test_streebog_rfc6986_m1():
    m1 = b"012345678901234567890123456789012345678901234567890123456789012"
    # conventional byte string (gogost / gost-engine); RFC 6986 prints it reversed as 0x486f64c1...
    assert streebog512(m1).hex() == (
        "1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa"
        "00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48")


def test_bip340_official_vectors():
    b = BIP340()
    assert b.sign_raw(bytes(31) + b"\x03", bytes(32), bytes(32)).hex().upper() == (
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
        "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")
    sk = bytes.fromhex("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF")
    m = bytes.fromhex("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89")
    assert b.sign_raw(sk, m, bytes(31) + b"\x01").hex().upper() == (
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
        "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A")


def test_curves_self_consistent():
    for c in (SECP256K1, SM2P256V1, GOST512A):
        c.self_check()


def test_ffdhe8192_is_safe_prime():
    import gmpy2
    p = ffdhe8192_p()
    assert p.bit_length() == 8192 and p % (1 << 64) == (1 << 64) - 1
    assert gmpy2.is_prime(p, 30) and gmpy2.is_prime((p - 1) // 2, 30)
    # leading 64 bits are ones, followed by the digits of e (RFC 7919)
    assert hex(p)[2:34] == "ffffffffffffffffadf85458a2bb4a9a"


def test_thash_layout():
    x = b"abc"
    t = sym.thash(x)
    assert t[:64] == hashlib.sha512(x).digest() and t[64:128] == hashlib.sha3_512(x).digest() and len(t) == 192


def test_tkdf_is_xor_of_three():
    a = sym.hkdf_sha512(b"U26-TKDF-v1", b"ikm", b"lbl", 40)
    b = sym.kmac256(b"ikm", b"lbl", 320, b"U26-TKDF-v1")
    import blake3
    c = blake3.blake3(sym.lbytes(b"lbl") + b"ikm", derive_key_context=sym.BLAKE3_TKDF_CONTEXT).digest(40)
    assert sym.tkdf(b"ikm", b"lbl", 40) == bytes(x ^ y ^ z for x, y, z in zip(a, b, c))


def test_dem_roundtrip_and_tamper():
    k_enc, k_mac = sym.dem_keys(b"s" * 64, b"lbl", b"bind")
    rec = sym.dem_seal(k_enc, k_mac, b"bind", b"aad", 5, 1, b"payload")
    from u26.encoding import Reader
    final, c, tag = sym.dem_parse_record(Reader(rec))
    assert sym.dem_open_record(k_enc, k_mac, b"bind", b"aad", 5, final, c, tag) == b"payload"
    import pytest
    with pytest.raises(sym.DEMError):
        sym.dem_open_record(k_enc, k_mac, b"bind", b"aae", 5, final, c, tag)
    with pytest.raises(sym.DEMError):
        sym.dem_open_record(k_enc, k_mac, b"bind", b"aad", 6, final, c, tag)
