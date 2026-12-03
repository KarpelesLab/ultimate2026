"""SPEC §6.4 — U26-ENC: multi-recipient public-key encryption (KEM + chunked cascade DEM)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from . import kem
from .components import PROFILE_KEM_MAX
from .encoding import DecodeError, Reader, T_ENC_MSG, header, u8, u16, u32, xor
from .keys import PrivateKey, PublicKey
from .sym import (DEMError, TMAC_TAG_LEN, dem_keys, dem_open_record, dem_parse_record, dem_seal, thash, tkdf,
                  tmac, tmac_verify)

DEM_SUITE = 0x01
DEFAULT_CHUNK = 1 << 20
ZERO_FPR = bytes(192)


class DecryptError(ValueError):
    pass


@dataclass
class Recipient:
    fpr: bytes
    ct: list[tuple[int, bytes]]
    wrapped_cek: bytes
    wrap_tag: bytes

    def encode(self) -> bytes:
        return self.fpr + kem.encode_ct(self.ct) + self.wrapped_cek + self.wrap_tag


def _wrap_keys(ms: bytes, j: int) -> tuple[bytes, bytes]:
    w = tkdf(ms, b"U26-ENC-v1 wrap" + u16(j), 192)
    return w[:64], w[64:]


def _wrap_input(j: int, wrapped: bytes) -> bytes:
    return b"U26-ENC-v1 wrap" + u16(j) + wrapped


def encrypt(recipients: list[PublicKey], message: bytes, aad: bytes = b"", *, chunk_size: int = DEFAULT_CHUNK,
            anonymous: list[bool] | None = None) -> bytes:
    if not recipients:
        raise ValueError("at least one recipient required")
    if chunk_size & (chunk_size - 1) or not (1 << 16) <= chunk_size <= (1 << 24):
        raise ValueError("chunk_size must be a power of two in [2^16, 2^24]")
    profile = recipients[0].profile
    if any(pk.profile != profile or pk.kind != "kem" for pk in recipients):
        raise ValueError("all recipients must use the same KEM profile")
    anonymous = anonymous or [False] * len(recipients)
    nonce = secrets.token_bytes(32)
    cek = tkdf(secrets.token_bytes(64) + nonce, b"U26-ENC-v1 cek", 64)
    head = header(T_ENC_MSG) + u16(profile) + u8(DEM_SUITE) + u32(chunk_size) + nonce + u16(len(recipients))
    for j, pk in enumerate(recipients):
        ct, ms = kem.encaps(pk)
        pad, mk = _wrap_keys(ms, j)
        wrapped = xor(cek, pad)
        head += (ZERO_FPR if anonymous[j] else pk.fingerprint()) + ct + wrapped + tmac(mk, _wrap_input(j, wrapped))
    H = thash(head)
    k_enc, k_mac = dem_keys(cek, b"U26-ENC-v1 dem", H)
    out = [head]
    chunks = [message[o:o + chunk_size] for o in range(0, len(message), chunk_size)] or [b""]
    for i, chunk in enumerate(chunks):
        out.append(dem_seal(k_enc, k_mac, H, aad, i, int(i == len(chunks) - 1), chunk))
    return b"".join(out)


def parse_header(data: bytes) -> tuple[dict, int]:
    r = Reader(data)
    r.header(T_ENC_MSG)
    profile = r.u16()
    if profile != PROFILE_KEM_MAX:
        raise DecodeError("unsupported KEM profile for U26-ENC")
    suite = r.u8()
    if suite != DEM_SUITE:
        raise DecodeError("unsupported DEM suite")
    chunk_size = r.u32()
    if chunk_size & (chunk_size - 1) or not (1 << 16) <= chunk_size <= (1 << 24):
        raise DecodeError("bad chunk size")
    nonce = r.take(32)
    n = r.u16()
    if n == 0:
        raise DecodeError("no recipients")
    recips = []
    for _ in range(n):
        f = r.take(192)
        ct = kem.parse_ct(r, profile)
        recips.append(Recipient(f, ct, r.take(64), r.take(TMAC_TAG_LEN)))
    return {"profile": profile, "chunk_size": chunk_size, "nonce": nonce, "recipients": recips}, r.pos


def decrypt(sk: PrivateKey, data: bytes, aad: bytes = b"") -> bytes:
    hdr, pos = parse_header(data)
    if hdr["profile"] != sk.profile:
        raise DecryptError("key profile mismatch")
    H = thash(data[:pos])
    my_fpr = sk.public.fingerprint()
    candidates = [j for j, rc in enumerate(hdr["recipients"]) if rc.fpr == my_fpr]
    candidates += [j for j, rc in enumerate(hdr["recipients"]) if rc.fpr == ZERO_FPR]
    cek = None
    for j in candidates:
        rc = hdr["recipients"][j]
        ms = kem.decaps(sk, rc.ct)
        pad, mk = _wrap_keys(ms, j)
        if tmac_verify(mk, _wrap_input(j, rc.wrapped_cek), rc.wrap_tag):
            cek = xor(rc.wrapped_cek, pad)
            break
    if cek is None:
        raise DecryptError("no recipient entry could be opened with this key")
    k_enc, k_mac = dem_keys(cek, b"U26-ENC-v1 dem", H)
    r = Reader(data[pos:])
    out, i = [], 0
    while True:
        if r.remaining() == 0:
            raise DecryptError("truncated: stream ended without a final chunk")
        try:
            final, c, tag = dem_parse_record(r)
            if (final == 0 and len(c) != hdr["chunk_size"]) or len(c) > hdr["chunk_size"]:
                raise DecryptError("chunk with wrong size")
            out.append(dem_open_record(k_enc, k_mac, H, aad, i, final, c, tag))
        except (DEMError, DecodeError) as exc:
            raise DecryptError(str(exc)) from exc
        i += 1
        if final:
            break
    if r.remaining():
        raise DecryptError("data after the final chunk")
    return b"".join(out)


# --- signed and encrypted messages (SPEC §6.4) -------------------------------------------------

SIGNCRYPT_CTX = b"U26-signcrypt-v1"


def _recipient_digest(fprs: list[bytes]) -> bytes:
    return thash(b"".join(sorted(fprs)))


def signcrypt(sender: PrivateKey, recipients: list[PublicKey], plaintext: bytes, aad: bytes = b"", *,
              chunk_size: int = DEFAULT_CHUNK, anonymous: list[bool] | None = None) -> bytes:
    from . import sig
    from .encoding import lbytes
    anonymous = anonymous or [False] * len(recipients)
    fprs = [ZERO_FPR if anon else pk.fingerprint() for pk, anon in zip(recipients, anonymous)]
    s = sig.sign(sender, _recipient_digest(fprs) + plaintext, SIGNCRYPT_CTX)
    return encrypt(recipients, lbytes(s) + plaintext, aad, chunk_size=chunk_size, anonymous=anonymous)


def decrypt_verify(sk: PrivateKey, data: bytes, sender: PublicKey, aad: bytes = b"") -> bytes:
    from . import sig
    inner = decrypt(sk, data, aad)
    hdr, _ = parse_header(data)
    r = Reader(inner)
    try:
        s = r.lbytes()
    except DecodeError as exc:
        raise DecryptError("signcrypted payload too short") from exc
    plaintext = inner[r.pos:]
    digest = _recipient_digest([rc.fpr for rc in hdr["recipients"]])
    if not sig.verify(sender, digest + plaintext, s, SIGNCRYPT_CTX):
        raise DecryptError("sender signature invalid")
    return plaintext
