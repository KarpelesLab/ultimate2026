//! SPEC §7.2–§7.3: U26-HS, the three-message mutually authenticated handshake,
//! and the transport record layer with deterministic rekeying.
//!
//! [`HsState`] is the symmetric state (chaining key + transcript hash) and is
//! public so that test-vector checkers can replay individual steps.
//! [`Initiator`] and [`Responder`] are step-wise state machines.

use std::collections::HashMap;

use crate::bundle::Bundle;
use crate::components::{Kind, PROFILE_KEM_EPH, PROFILE_NIKE_MAX};
use crate::encoding::{Put, Reader, ct_eq, header, lbytes, obj};
use crate::error::{Error, Result};
use crate::keys::{PrivateKey, PublicKey, generate};
use crate::sym::{
    DemKeys, THASH_LEN, TMAC_TAG_LEN, dem_open, dem_open_single, dem_parse, dem_seal, thash, thash_parts, tkdf,
    tmac,
};
use crate::{kem, nike, sig};

const PROTO: &[u8] = b"U26-HS-v1";
pub const CTX_RESPONDER: &[u8] = b"U26-HS-v1 responder";
pub const CTX_INITIATOR: &[u8] = b"U26-HS-v1 initiator";
/// Records per direction before a deterministic rekey.
pub const REKEY_AFTER: u64 = 1 << 20;

fn hs_err(e: Error) -> Error {
    match e {
        Error::Unsupported(a) => Error::Unsupported(a),
        Error::Crypto(m) => Error::Crypto(m),
        other => Error::crypto(format!("handshake failed: {other}")),
    }
}

/// Chaining key, transcript hash and a trace of every MixKey.
#[derive(Clone)]
pub struct HsState {
    pub ck: Vec<u8>,
    pub h: [u8; THASH_LEN],
    /// `(label, ck, h)` after each MixKey.
    pub trace: Vec<(String, Vec<u8>, [u8; THASH_LEN])>,
}

impl HsState {
    pub fn new(prologue: &[u8], bundle_r_fpr: &[u8]) -> Self {
        HsState {
            ck: tkdf(PROTO, b"U26-HS-v1 init", 64),
            h: thash_parts(&[PROTO, &lbytes(prologue), bundle_r_fpr]),
            trace: Vec::new(),
        }
    }
    pub fn mix_hash(&mut self, x: &[u8]) {
        self.h = thash_parts(&[&self.h, &lbytes(x)]);
    }
    pub fn mix_key(&mut self, s: &[u8], label: &str) {
        self.ck = tkdf(&[&self.ck[..], s].concat(), b"U26-HS-v1 mix", 64);
        self.trace.push((label.to_string(), self.ck.clone(), self.h));
    }
    fn keys(&self, label: &[u8]) -> DemKeys {
        DemKeys::derive(&self.ck, &[b"U26-HS-v1 ".as_slice(), label].concat(), &self.h)
    }
    pub fn seal(&self, x: &[u8], label: &[u8]) -> Result<Vec<u8>> {
        dem_seal(&self.keys(label), &self.h, b"", 0, true, x)
    }
    pub fn open(&self, rec: &[u8], label: &[u8]) -> Result<Vec<u8>> {
        dem_open_single(&self.keys(label), &self.h, b"", rec).map_err(|e| {
            Error::crypto(format!("cannot open {}: {e}", String::from_utf8_lossy(label)))
        })
    }
    fn confirm_key(&self, who: &[u8]) -> Vec<u8> {
        tkdf(&self.ck, &[b"U26-HS-v1 confirm ".as_slice(), who].concat(), 128)
    }
    pub fn confirm(&self, who: &[u8]) -> [u8; TMAC_TAG_LEN] {
        tmac(&self.confirm_key(who), &self.h)
    }
    pub fn check_confirm(&self, who: &[u8], tag: &[u8]) -> bool {
        ct_eq(&self.confirm(who), tag)
    }
    /// `(K_i2r, K_r2i, session_id)`.
    pub fn split(&self) -> (Vec<u8>, Vec<u8>, [u8; THASH_LEN]) {
        let sid = thash_parts(&[b"U26-HS-v1 session", &self.h]);
        let k = tkdf(&self.ck, &[b"U26-HS-v1 traffic".as_slice(), &self.h].concat(), 512);
        (k[..256].to_vec(), k[256..].to_vec(), sid)
    }
}

/// `Header(0x0B) || u8(no) || bytes(f)...`.
pub fn encode_msg(no: u8, fields: &[&[u8]]) -> Vec<u8> {
    let mut m = header(obj::HS_MSG);
    m.put_u8(no);
    for f in fields {
        m.put_lbytes(f);
    }
    m
}

/// Parses a handshake message with exactly `n` fields.
pub fn parse_msg(data: &[u8], no: u8, n: usize) -> Result<Vec<Vec<u8>>> {
    let mut r = Reader::new(data);
    r.header(obj::HS_MSG)?;
    if r.u8()? != no {
        return Err(Error::decode(format!("expected handshake message {no}")));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(r.lbytes()?.to_vec());
    }
    r.end()?;
    Ok(out)
}

/// `bytes(Signature) || confirmation`.
pub fn auth_payload(signature: &[u8], conf: &[u8]) -> Vec<u8> {
    let mut v = lbytes(signature);
    v.put(conf);
    v
}

/// Splits an auth payload into `(signature, confirmation)`.
pub fn parse_auth_payload(p: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut r = Reader::new(p);
    let s = r.lbytes()?.to_vec();
    let c = r.take(TMAC_TAG_LEN)?.to_vec();
    r.end()?;
    Ok((s, c))
}

fn decode_eph_nike(raw: &[u8]) -> Result<PublicKey> {
    let pk = PublicKey::decode_kind(raw, Kind::Nike)?;
    if pk.profile != PROFILE_NIKE_MAX {
        return Err(Error::decode("ephemeral NIKE key must be U26-NIKE-MAX"));
    }
    Ok(pk)
}

/// The initiator side.
pub struct Initiator {
    pub bundle_i: Bundle,
    sig_sk: PrivateKey,
    nike_sk: PrivateKey,
    pub bundle_r: Bundle,
    pub st: HsState,
    e: PrivateKey,
    ek: PrivateKey,
    e_r: Option<PublicKey>,
}

impl Initiator {
    /// `eph` supplies `(E_I, EK_I)` (for test vectors); otherwise they are generated.
    pub fn new(
        bundle_i: Bundle,
        sig_sk: PrivateKey,
        nike_sk: PrivateKey,
        bundle_r: Bundle,
        prologue: &[u8],
        eph: Option<(PrivateKey, PrivateKey)>,
    ) -> Result<Self> {
        let (e, ek) = match eph {
            Some(x) => x,
            None => (generate(PROFILE_NIKE_MAX)?, generate(PROFILE_KEM_EPH)?),
        };
        if e.profile() != PROFILE_NIKE_MAX || ek.profile() != PROFILE_KEM_EPH {
            return Err(Error::param("bad ephemeral key profiles"));
        }
        let st = HsState::new(prologue, &bundle_r.fingerprint());
        Ok(Initiator { bundle_i, sig_sk, nike_sk, bundle_r, st, e, ek, e_r: None })
    }

    pub fn write_msg1(&mut self) -> Result<Vec<u8>> {
        let (ct_s, ms_s) = kem::encaps(&self.bundle_r.kem_pk)?;
        let e_pk = self.e.public.encode();
        let ek_pk = self.ek.public.encode();
        for f in [&e_pk, &ek_pk, &ct_s] {
            self.st.mix_hash(f);
        }
        let (z, _) = nike::agree_parts(&self.e, &self.bundle_r.nike_pk, false)?;
        self.st.mix_key(&z, "es");
        self.st.mix_key(&ms_s, "static-kem");
        Ok(encode_msg(1, &[&e_pk, &ek_pk, &ct_s]))
    }

    pub fn read_msg2(&mut self, data: &[u8]) -> Result<()> {
        self.read_msg2_inner(data).map_err(hs_err)
    }

    fn read_msg2_inner(&mut self, data: &[u8]) -> Result<()> {
        let f = parse_msg(data, 2, 3)?;
        let (e_r_raw, ct_e, s2) = (&f[0], &f[1], &f[2]);
        let e_r = decode_eph_nike(e_r_raw)?;
        self.st.mix_hash(e_r_raw);
        self.st.mix_hash(ct_e);
        let (z, _) = nike::agree_parts(&self.e, &e_r, false)?;
        self.st.mix_key(&z, "ee");
        let ms_e = kem::decaps(&self.ek, ct_e)?;
        self.st.mix_key(&ms_e, "ephemeral-kem");
        let (signature, conf) = parse_auth_payload(&self.st.open(s2, b"msg2")?)?;
        if !sig::verify(&self.bundle_r.sig_pk, &self.st.h, &signature, CTX_RESPONDER)? {
            return Err(Error::crypto("responder signature invalid"));
        }
        if !self.st.check_confirm(b"R", &conf) {
            return Err(Error::crypto("responder key confirmation failed"));
        }
        self.st.mix_hash(s2);
        self.e_r = Some(e_r);
        Ok(())
    }

    /// `send_full_bundle = false` sends the fingerprint form.
    pub fn write_msg3(&mut self, send_full_bundle: bool) -> Result<Vec<u8>> {
        let e_r = self.e_r.clone().ok_or_else(|| Error::param("msg2 not read yet"))?;
        let mut ident = Vec::new();
        if send_full_bundle {
            ident.put_u8(0);
            ident.put(&self.bundle_i.raw);
        } else {
            ident.put_u8(1);
            ident.put(&self.bundle_i.fingerprint());
        }
        let s3a = self.st.seal(&ident, b"msg3-id")?;
        self.st.mix_hash(&s3a);
        let (z, _) = nike::agree_parts(&self.nike_sk, &e_r, false)?;
        self.st.mix_key(&z, "se");
        let (z, _) = nike::agree_parts(&self.nike_sk, &self.bundle_r.nike_pk, false)?;
        self.st.mix_key(&z, "ss");
        let signature = sig::sign(&self.sig_sk, &self.st.h, CTX_INITIATOR)?;
        let s3b = self.st.seal(&auth_payload(&signature, &self.st.confirm(b"I")), b"msg3-auth")?;
        self.st.mix_hash(&s3b);
        Ok(encode_msg(3, &[&s3a, &s3b]))
    }

    pub fn transport(&self) -> Transport {
        let (i2r, r2i, sid) = self.st.split();
        Transport::new(i2r, r2i, sid)
    }
}

/// The responder side.
pub struct Responder {
    pub bundle_r: Bundle,
    sig_sk: PrivateKey,
    kem_sk: PrivateKey,
    nike_sk: PrivateKey,
    cache: HashMap<Vec<u8>, Vec<u8>>,
    now: u64,
    pub st: HsState,
    e: PrivateKey,
    pub e_i: Option<PublicKey>,
    pub ek_i: Option<PublicKey>,
    pub peer: Option<Bundle>,
}

impl Responder {
    /// `cache` maps bundle fingerprints to bundle bytes (for the cached msg3 form).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        bundle_r: Bundle,
        sig_sk: PrivateKey,
        kem_sk: PrivateKey,
        nike_sk: PrivateKey,
        prologue: &[u8],
        cache: HashMap<Vec<u8>, Vec<u8>>,
        now: u64,
        eph_nike: Option<PrivateKey>,
    ) -> Result<Self> {
        let e = match eph_nike {
            Some(e) => e,
            None => generate(PROFILE_NIKE_MAX)?,
        };
        let st = HsState::new(prologue, &bundle_r.fingerprint());
        Ok(Responder {
            bundle_r,
            sig_sk,
            kem_sk,
            nike_sk,
            cache,
            now,
            st,
            e,
            e_i: None,
            ek_i: None,
            peer: None,
        })
    }

    pub fn read_msg1(&mut self, data: &[u8]) -> Result<()> {
        self.read_msg1_inner(data).map_err(hs_err)
    }

    fn read_msg1_inner(&mut self, data: &[u8]) -> Result<()> {
        let f = parse_msg(data, 1, 3)?;
        let e_i = decode_eph_nike(&f[0])?;
        let ek_i = PublicKey::decode_kind(&f[1], Kind::Kem)?;
        if ek_i.profile != PROFILE_KEM_EPH {
            return Err(Error::decode("ephemeral KEM key must be U26-KEM-EPH"));
        }
        for x in &f {
            self.st.mix_hash(x);
        }
        let (z, _) = nike::agree_parts(&self.nike_sk, &e_i, false)?;
        self.st.mix_key(&z, "es");
        let ms = kem::decaps(&self.kem_sk, &f[2])?;
        self.st.mix_key(&ms, "static-kem");
        self.e_i = Some(e_i);
        self.ek_i = Some(ek_i);
        Ok(())
    }

    pub fn write_msg2(&mut self) -> Result<Vec<u8>> {
        let e_i = self.e_i.clone().ok_or_else(|| Error::param("msg1 not read yet"))?;
        let ek_i = self.ek_i.clone().ok_or_else(|| Error::param("msg1 not read yet"))?;
        let (ct_e, ms_e) = kem::encaps(&ek_i)?;
        let e_pk = self.e.public.encode();
        self.st.mix_hash(&e_pk);
        self.st.mix_hash(&ct_e);
        let (z, _) = nike::agree_parts(&self.e, &e_i, false)?;
        self.st.mix_key(&z, "ee");
        self.st.mix_key(&ms_e, "ephemeral-kem");
        let signature = sig::sign(&self.sig_sk, &self.st.h, CTX_RESPONDER)?;
        let s2 = self.st.seal(&auth_payload(&signature, &self.st.confirm(b"R")), b"msg2")?;
        self.st.mix_hash(&s2);
        Ok(encode_msg(2, &[&e_pk, &ct_e, &s2]))
    }

    /// Reads msg3; returns the initiator's (validated) bundle.
    pub fn read_msg3(&mut self, data: &[u8]) -> Result<Bundle> {
        self.read_msg3_inner(data).map_err(hs_err)
    }

    fn read_msg3_inner(&mut self, data: &[u8]) -> Result<Bundle> {
        let f = parse_msg(data, 3, 2)?;
        let (s3a, s3b) = (&f[0], &f[1]);
        let ident = self.st.open(s3a, b"msg3-id")?;
        let raw = match ident.split_first() {
            Some((0, rest)) => rest.to_vec(),
            Some((1, rest)) if rest.len() == THASH_LEN => self
                .cache
                .get(rest)
                .cloned()
                .ok_or_else(|| Error::crypto("initiator bundle fingerprint not in cache"))?,
            _ => return Err(Error::crypto("bad identity field")),
        };
        let peer = Bundle::decode(&raw, self.now)?;
        let e_r_sk = &self.e; // E_R.sk
        self.st.mix_hash(s3a);
        let (z, _) = nike::agree_parts(e_r_sk, &peer.nike_pk, false)?;
        self.st.mix_key(&z, "se");
        let (z, _) = nike::agree_parts(&self.nike_sk, &peer.nike_pk, false)?;
        self.st.mix_key(&z, "ss");
        let (signature, conf) = parse_auth_payload(&self.st.open(s3b, b"msg3-auth")?)?;
        if !sig::verify(&peer.sig_pk, &self.st.h, &signature, CTX_INITIATOR)? {
            return Err(Error::crypto("initiator signature invalid"));
        }
        if !self.st.check_confirm(b"I", &conf) {
            return Err(Error::crypto("initiator key confirmation failed"));
        }
        self.st.mix_hash(s3b);
        self.peer = Some(peer.clone());
        Ok(peer)
    }

    pub fn transport(&self) -> Transport {
        let (i2r, r2i, sid) = self.st.split();
        Transport::new(r2i, i2r, sid)
    }
}

/// One direction of the record layer.
struct Direction {
    key: Vec<u8>,
    index: u64,
    closed: bool,
}

impl Direction {
    fn advance(&mut self) {
        self.index += 1;
        if self.index == REKEY_AFTER {
            self.key = tkdf(&self.key, b"U26-HS-v1 rekey", 256);
            self.index = 0;
        }
    }
}

/// Transport records after the handshake (SPEC §7.3).
pub struct Transport {
    send: Direction,
    recv: Direction,
    pub session_id: [u8; THASH_LEN],
}

impl Transport {
    /// `send` / `recv` are the 256-byte direction keys.
    pub fn new(send: Vec<u8>, recv: Vec<u8>, session_id: [u8; THASH_LEN]) -> Self {
        Transport {
            send: Direction { key: send, index: 0, closed: false },
            recv: Direction { key: recv, index: 0, closed: false },
            session_id,
        }
    }

    pub fn seal(&mut self, payload: &[u8], fin: bool) -> Result<Vec<u8>> {
        if self.send.closed {
            return Err(Error::crypto("send direction closed"));
        }
        let rec = dem_seal(
            &DemKeys::from_256(&self.send.key),
            &self.session_id,
            b"",
            self.send.index as u32,
            fin,
            payload,
        )?;
        self.send.advance();
        self.send.closed = fin;
        Ok(rec)
    }

    pub fn open(&mut self, record: &[u8]) -> Result<(Vec<u8>, bool)> {
        if self.recv.closed {
            return Err(Error::crypto("receive direction closed"));
        }
        let mut r = Reader::new(record);
        let rec = dem_parse(&mut r)?;
        r.end()?;
        let p = dem_open(
            &DemKeys::from_256(&self.recv.key),
            &self.session_id,
            &thash(b""),
            self.recv.index as u32,
            &rec,
        )?;
        self.recv.advance();
        self.recv.closed = rec.fin;
        Ok((p, rec.fin))
    }
}
