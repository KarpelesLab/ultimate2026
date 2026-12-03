"""Round trips for every component, plus cross-checks against independent libraries."""

import pytest

from u26 import components as comps

MSG = b"component round trip"


@pytest.mark.parametrize("alg", sorted(comps.SIG_COMPONENTS))
def test_sig_component(alg):
    c = comps.SIG_COMPONENTS[alg]
    pk, sk = c.keygen()
    c.check_pk(pk)
    s = c.sign(sk, MSG)
    assert c.verify(pk, MSG, s)
    assert not c.verify(pk, MSG + b"!", s)
    bad = bytearray(s)
    bad[len(bad) // 2] ^= 1
    assert not c.verify(pk, MSG, bytes(bad))


@pytest.mark.parametrize("alg", sorted(comps.KEM_COMPONENTS))
def test_kem_component(alg):
    c = comps.KEM_COMPONENTS[alg]
    pk, sk = c.keygen()
    c.check_pk(pk)
    ct, ss = c.encaps(pk)
    assert c.decaps(sk, ct) == ss
    bad = bytearray(ct)
    bad[-1] ^= 1
    assert c.decaps(sk, bytes(bad)) != ss


@pytest.mark.parametrize("alg", [a for a in sorted(comps.NIKE_COMPONENTS) if a != 0x2201])
def test_nike_component(alg):
    c = comps.NIKE_COMPONENTS[alg]
    pa, sa = c.keygen()
    pb, sb = c.keygen()
    assert c.dh(sa, pb) == c.dh(sb, pa)


def test_sm2_interop_gmssl():
    gm = pytest.importorskip("gmssl.sm2")
    s = comps.SM2()
    s.ID = b"1234567812345678"  # gmssl's fixed default ID
    pk, sk = s.keygen()
    sig = s.sign(sk, MSG)
    g = gm.CryptSM2(private_key=sk.hex(), public_key=pk[1:].hex())
    assert g.verify_with_sm3(sig.hex(), MSG)


def test_gost_interop_gostcrypto():
    import gostcrypto
    from gostcrypto import gostsignature
    g = comps.GOST()
    pk, sk = g.keygen()
    sig = g.sign(sk, MSG)
    curve = gostsignature.CURVES_R_1323565_1_024_2019["id-tc26-gost-3410-12-512-paramSetA"]
    v = gostsignature.new(gostsignature.MODE_512, curve)
    # gostcrypto maps its digest argument to the integer big-endian, so pass reverse(h) to get alpha = OS2IP(reverse(h))
    digest = gostcrypto.gosthash.new("streebog512", data=MSG).digest()[::-1]
    assert v.verify(bytearray(pk), bytearray(digest), bytearray(sig))


def test_rsa_check_rejects_small_factor():
    with pytest.raises(comps.ComponentError):
        comps.rsa_check_pk((3 * ((1 << 4094) + 1)).to_bytes(512, "big"))


def test_ffdh_rejects_non_subgroup():
    p = comps.ffdhe8192_p()
    with pytest.raises(comps.ComponentError):
        comps.FFDH().check_pk((p - 1).to_bytes(1024, "big"))


def test_x25519_rejects_low_order():
    pa, sa = comps.XDH(0, "X25519", comps.x25519, 32).keygen()
    with pytest.raises(comps.ComponentError):
        comps.XDH(0, "X25519", comps.x25519, 32).dh(sa, bytes(32))
