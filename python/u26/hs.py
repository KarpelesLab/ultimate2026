"""SPEC §7.2–§7.3 — U26-HS: the three-message mutually authenticated handshake, plus transport records."""

from __future__ import annotations

from . import kem, nike, sig as u26sig
from .bundle import Bundle, BundleError
from .components import PROFILE_KEM_EPH, PROFILE_NIKE_MAX
from .encoding import DecodeError, Reader, T_HS_MSG, header, lbytes, u8
from .keys import PrivateKey, PublicKey, fpr, generate
from .sym import (DEMError, TMAC_TAG_LEN, dem_keys, dem_open_record, dem_open_single, dem_parse_record, dem_seal,
                  thash, tkdf, tmac, tmac_verify)

PROTO = b"U26-HS-v1"


class HandshakeError(ValueError):
    pass


class _State:
    def __init__(self, prologue: bytes, bundle_r_fpr: bytes):
        self.ck = tkdf(PROTO, b"U26-HS-v1 init", 64)
        self.h = thash(PROTO + lbytes(prologue) + bundle_r_fpr)
        self.trace: list[tuple[str, bytes, bytes]] = []

    def mix_hash(self, x: bytes) -> None:
        self.h = thash(self.h + lbytes(x))

    def mix_key(self, s: bytes, label: str = "") -> None:
        self.ck = tkdf(self.ck + s, b"U26-HS-v1 mix", 64)
        self.trace.append((label, self.ck, self.h))

    def seal(self, x: bytes, label: bytes) -> bytes:
        k_enc, k_mac = dem_keys(self.ck, b"U26-HS-v1 " + label, self.h)
        return dem_seal(k_enc, k_mac, self.h, b"", 0, 1, x)

    def open(self, rec: bytes, label: bytes) -> bytes:
        k_enc, k_mac = dem_keys(self.ck, b"U26-HS-v1 " + label, self.h)
        try:
            return dem_open_single(k_enc, k_mac, self.h, b"", rec)
        except (DEMError, DecodeError) as exc:
            raise HandshakeError(f"cannot open {label.decode()}: {exc}") from exc

    def confirm(self, who: bytes) -> bytes:
        return tmac(tkdf(self.ck, b"U26-HS-v1 confirm " + who, 128), self.h)

    def check_confirm(self, who: bytes, tag: bytes) -> bool:
        return tmac_verify(tkdf(self.ck, b"U26-HS-v1 confirm " + who, 128), self.h, tag)

    def split(self) -> tuple[bytes, bytes, bytes]:
        sid = thash(b"U26-HS-v1 session" + self.h)
        k = tkdf(self.ck, b"U26-HS-v1 traffic" + self.h, 512)
        return k[:256], k[256:], sid


def _msg(no: int, *fields: bytes) -> bytes:
    return header(T_HS_MSG) + u8(no) + b"".join(lbytes(f) for f in fields)


def _parse(data: bytes, no: int, nfields: int) -> list[bytes]:
    r = Reader(data)
    r.header(T_HS_MSG)
    if r.u8() != no:
        raise HandshakeError(f"expected handshake message {no}")
    fields = [r.lbytes() for _ in range(nfields)]
    r.end()
    return fields


def _sig_payload(signature: bytes, conf: bytes) -> bytes:
    return lbytes(signature) + conf


def _parse_sig_payload(p: bytes) -> tuple[bytes, bytes]:
    r = Reader(p)
    s = r.lbytes()
    c = r.take(TMAC_TAG_LEN)
    r.end()
    return s, c


class Initiator:
    def __init__(self, bundle_i: Bundle, sig_sk: PrivateKey, nike_sk: PrivateKey, bundle_r: Bundle,
                 prologue: bytes = b"", *, eph_nike: PrivateKey | None = None, eph_kem: PrivateKey | None = None):
        self.bi, self.sig_sk, self.nike_sk, self.br = bundle_i, sig_sk, nike_sk, bundle_r
        self.st = _State(prologue, bundle_r.fingerprint())
        self.e = eph_nike or generate(PROFILE_NIKE_MAX)
        self.ek = eph_kem or generate(PROFILE_KEM_EPH)
        self.e_r: PublicKey | None = None

    def write_msg1(self) -> bytes:
        st = self.st
        ct_s, ms_s = kem.encaps(self.br.kem_pk)
        e_pk, ek_pk = self.e.public.encode(), self.ek.public.encode()
        for f in (e_pk, ek_pk, ct_s):
            st.mix_hash(f)
        st.mix_key(nike.agree(self.e, self.br.nike_pk, validate_peer=False), "es")
        st.mix_key(ms_s, "static-kem")
        return _msg(1, e_pk, ek_pk, ct_s)

    def read_msg2(self, data: bytes) -> None:
        st = self.st
        e_r_raw, ct_e, s2 = _parse(data, 2, 3)
        self.e_r = PublicKey.decode(e_r_raw, "nike")
        st.mix_hash(e_r_raw)
        st.mix_hash(ct_e)
        st.mix_key(nike.agree(self.e, self.e_r, validate_peer=False), "ee")
        st.mix_key(kem.decaps(self.ek, ct_e), "ephemeral-kem")
        signature, conf = _parse_sig_payload(st.open(s2, b"msg2"))
        if not u26sig.verify(self.br.sig_pk, st.h, signature, b"U26-HS-v1 responder"):
            raise HandshakeError("responder signature invalid")
        if not st.check_confirm(b"R", conf):
            raise HandshakeError("responder key confirmation failed")
        st.mix_hash(s2)

    def write_msg3(self, send_full_bundle: bool = True) -> bytes:
        st = self.st
        ident = u8(0) + self.bi.raw if send_full_bundle else u8(1) + self.bi.fingerprint()
        s3a = st.seal(ident, b"msg3-id")
        st.mix_hash(s3a)
        st.mix_key(nike.agree(self.nike_sk, self.e_r, validate_peer=False), "se")
        st.mix_key(nike.agree(self.nike_sk, self.br.nike_pk, validate_peer=False), "ss")
        signature = u26sig.sign(self.sig_sk, st.h, b"U26-HS-v1 initiator")
        s3b = st.seal(_sig_payload(signature, st.confirm(b"I")), b"msg3-auth")
        st.mix_hash(s3b)
        return _msg(3, s3a, s3b)

    def transport(self) -> "Transport":
        k_i2r, k_r2i, sid = self.st.split()
        return Transport(send=k_i2r, recv=k_r2i, session_id=sid)


class Responder:
    def __init__(self, bundle_r: Bundle, sig_sk: PrivateKey, kem_sk: PrivateKey, nike_sk: PrivateKey,
                 prologue: bytes = b"", *, bundle_cache: dict[bytes, bytes] | None = None,
                 eph_nike: PrivateKey | None = None, now: int | None = None):
        self.br, self.sig_sk, self.kem_sk, self.nike_sk = bundle_r, sig_sk, kem_sk, nike_sk
        self.cache, self.now = bundle_cache or {}, now
        self.st = _State(prologue, bundle_r.fingerprint())
        self.e = eph_nike or generate(PROFILE_NIKE_MAX)
        self.e_i: PublicKey | None = None
        self.ek_i: PublicKey | None = None
        self.peer: Bundle | None = None

    def read_msg1(self, data: bytes) -> None:
        st = self.st
        e_raw, ek_raw, ct_s = _parse(data, 1, 3)
        self.e_i = PublicKey.decode(e_raw, "nike")
        self.ek_i = PublicKey.decode(ek_raw, "kem")
        if self.e_i.profile != PROFILE_NIKE_MAX or self.ek_i.profile != PROFILE_KEM_EPH:
            raise HandshakeError("unexpected ephemeral key profiles")
        for f in (e_raw, ek_raw, ct_s):
            st.mix_hash(f)
        st.mix_key(nike.agree(self.nike_sk, self.e_i, validate_peer=False), "es")
        st.mix_key(kem.decaps(self.kem_sk, ct_s), "static-kem")

    def write_msg2(self) -> bytes:
        st = self.st
        ct_e, ms_e = kem.encaps(self.ek_i)
        e_pk = self.e.public.encode()
        st.mix_hash(e_pk)
        st.mix_hash(ct_e)
        st.mix_key(nike.agree(self.e, self.e_i, validate_peer=False), "ee")
        st.mix_key(ms_e, "ephemeral-kem")
        signature = u26sig.sign(self.sig_sk, st.h, b"U26-HS-v1 responder")
        s2 = st.seal(_sig_payload(signature, st.confirm(b"R")), b"msg2")
        st.mix_hash(s2)
        return _msg(2, e_pk, ct_e, s2)

    def read_msg3(self, data: bytes) -> Bundle:
        st = self.st
        s3a, s3b = _parse(data, 3, 2)
        ident = st.open(s3a, b"msg3-id")
        if not ident:
            raise HandshakeError("empty identity")
        if ident[0] == 0:
            raw = ident[1:]
        elif ident[0] == 1 and len(ident) == 193:
            raw = self.cache.get(ident[1:])
            if raw is None:
                raise HandshakeError("initiator bundle fingerprint not in cache")
        else:
            raise HandshakeError("bad identity field")
        try:
            self.peer = Bundle.decode(raw, now=self.now)
        except (BundleError, DecodeError) as exc:
            raise HandshakeError(f"initiator bundle rejected: {exc}") from exc
        st.mix_hash(s3a)
        st.mix_key(nike.agree(self.e, self.peer.nike_pk, validate_peer=False), "se")
        st.mix_key(nike.agree(self.nike_sk, self.peer.nike_pk, validate_peer=False), "ss")
        signature, conf = _parse_sig_payload(st.open(s3b, b"msg3-auth"))
        if not u26sig.verify(self.peer.sig_pk, st.h, signature, b"U26-HS-v1 initiator"):
            raise HandshakeError("initiator signature invalid")
        if not st.check_confirm(b"I", conf):
            raise HandshakeError("initiator key confirmation failed")
        st.mix_hash(s3b)
        return self.peer

    def transport(self) -> "Transport":
        k_i2r, k_r2i, sid = self.st.split()
        return Transport(send=k_r2i, recv=k_i2r, session_id=sid)


REKEY_AFTER = 1 << 20


class Transport:
    """One DEM stream per direction (SPEC §7.3); record number = chunk index; deterministic rekeying."""

    def __init__(self, send: bytes, recv: bytes, session_id: bytes):
        self.send_key, self.recv_key, self.session_id = send, recv, session_id
        self.send_i = self.recv_i = 0
        self.send_closed = self.recv_closed = False

    def seal(self, payload: bytes, final: bool = False) -> bytes:
        if self.send_closed:
            raise HandshakeError("send direction closed")
        rec = dem_seal(self.send_key[:128], self.send_key[128:], self.session_id, b"", self.send_i, int(final),
                       payload)
        self.send_i += 1
        if self.send_i == REKEY_AFTER:
            self.send_key, self.send_i = tkdf(self.send_key, b"U26-HS-v1 rekey", 256), 0
        self.send_closed = final
        return rec

    def open(self, record: bytes) -> tuple[bytes, bool]:
        if self.recv_closed:
            raise HandshakeError("receive direction closed")
        r = Reader(record)
        final, c, tag = dem_parse_record(r)
        r.end()
        p = dem_open_record(self.recv_key[:128], self.recv_key[128:], self.session_id, b"", self.recv_i, final, c, tag)
        self.recv_i += 1
        if self.recv_i == REKEY_AFTER:
            self.recv_key, self.recv_i = tkdf(self.recv_key, b"U26-HS-v1 rekey", 256), 0
        self.recv_closed = bool(final)
        return p, bool(final)
