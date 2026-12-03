"""Composite schemes: U26-SIG, U26-KEM, U26-ENC, bundles, protected keys, handshake (slow)."""

import pytest

from u26 import bundle, enc, kem, protect, sig
from u26.components import PROFILE_KEM_MAX, PROFILE_NIKE_MAX, PROFILE_SIG_MAX
from u26.encoding import DecodeError
from u26.keys import PrivateKey, PublicKey, generate


@pytest.fixture(scope="module")
def sig_key():
    return generate(PROFILE_SIG_MAX)


@pytest.fixture(scope="module")
def kem_keys():
    return generate(PROFILE_KEM_MAX), generate(PROFILE_KEM_MAX)


def test_key_encoding_roundtrip(sig_key):
    assert PrivateKey.decode(sig_key.encode()) == sig_key
    assert PublicKey.decode(sig_key.public.encode(), "sig") == sig_key.public
    with pytest.raises(DecodeError):
        PublicKey.decode(sig_key.public.encode() + b"\x00", "sig")


def test_sig(sig_key):
    s = sig.sign(sig_key, b"msg", b"ctx")
    assert sig.verify(sig_key.public, b"msg", s, b"ctx")
    assert not sig.verify(sig_key.public, b"msg", s, b"ctX")
    explain = []
    bad = bytearray(s)
    bad[-10] ^= 1  # inside the last component (SQIsign)
    assert not sig.verify(sig_key.public, b"msg", bytes(bad), b"ctx", explain=explain)
    assert explain == ["SQIsign-p664-17"]


def test_kem(kem_keys):
    a, _ = kem_keys
    ct, ms = kem.encaps(a.public)
    assert kem.decaps(a, ct) == ms


def test_enc_multi(kem_keys):
    a, b = kem_keys
    m = bytes(200_000)
    c = enc.encrypt([a.public, b.public], m, b"aad", chunk_size=1 << 16, anonymous=[True, False])
    assert enc.decrypt(a, c, b"aad") == m
    assert enc.decrypt(b, c, b"aad") == m
    with pytest.raises(enc.DecryptError):
        enc.decrypt(a, c, b"other")


def test_signcrypt(sig_key, kem_keys):
    a, b = kem_keys
    c = enc.signcrypt(sig_key, [a.public, b.public], b"signed secret", b"aad", anonymous=[False, True])
    assert enc.decrypt_verify(b, c, sig_key.public, b"aad") == b"signed secret"
    other = generate(PROFILE_SIG_MAX)
    with pytest.raises(enc.DecryptError):
        enc.decrypt_verify(a, c, other.public, b"aad")


def test_protect():
    blob = protect.protect(b"secret key bytes", b"pw", protect.TEST_PARAMS, test_mode=True)
    assert protect.unprotect(blob, b"pw", test_mode=True) == b"secret key bytes"
    with pytest.raises(protect.ProtectError):
        protect.unprotect(blob, b"pw")
    with pytest.raises(protect.ProtectError):
        protect.unprotect(blob, b"wrong", test_mode=True)


@pytest.mark.slow
def test_bundle_and_handshake(sig_key, kem_keys):
    from u26 import hs
    a_nike, b_nike = generate(PROFILE_NIKE_MAX), generate(PROFILE_NIKE_MAX)
    b_sig = generate(PROFILE_SIG_MAX)
    ba = bundle.Bundle.create(sig_key, kem_keys[0].public, a_nike.public, "alice")
    bb = bundle.Bundle.create(b_sig, kem_keys[1].public, b_nike.public, "bob")
    assert bundle.Bundle.decode(ba.raw).fingerprint() == ba.fingerprint()
    I = hs.Initiator(ba, sig_key, a_nike, bb)
    R = hs.Responder(bb, b_sig, kem_keys[1], b_nike)
    R.read_msg1(I.write_msg1())
    I.read_msg2(R.write_msg2())
    assert R.read_msg3(I.write_msg3()).user_id == "alice"
    ti, tr = I.transport(), R.transport()
    assert tr.open(ti.seal(b"ping"))[0] == b"ping"
    assert ti.open(tr.seal(b"pong", final=True)) == (b"pong", True)
