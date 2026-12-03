//! WebAssembly API (feature `wasm`), on `Uint8Array`s.
//!
//! Every function throws a JS `Error` on failure; messages starting with
//! `unsupported component` mean the profile needs a component purecrypto lacks.
//! Times are Unix seconds as JS numbers (the module reads no clock).

use std::collections::HashMap;

use wasm_bindgen::prelude::*;

use crate::bundle::Bundle;
use crate::components::{self, PROFILE_KEM_EPH, PROFILE_KEM_MAX, PROFILE_NIKE_MAX, PROFILE_SIG_MAX};
use crate::hs::{Initiator, Responder, Transport};
use crate::keys::{PrivateKey, PublicKey, fpr, generate};
use crate::{Error, enc, kem, nike, protect, sig};

/// Errors cross into JS as `Error`s whose message starts with a class tag:
/// `[unsupported]`, `[crypto]`, `[component]`, `[decode]` or `[param]`
/// (the JS wrapper turns it into `U26Error.code`).
fn je(e: Error) -> JsError {
    let tag = match &e {
        Error::Unsupported(_) => "unsupported",
        Error::Crypto(_) => "crypto",
        Error::Component { .. } => "component",
        Error::Decode(_) => "decode",
        Error::Param(_) => "param",
    };
    JsError::new(&format!("[{tag}] {e}"))
}

fn param(msg: &str) -> JsError {
    JsError::new(&format!("[param] {msg}"))
}

/// Raw binary or PEM (docs/x509.md: readers accept both).
fn obj_bytes(b: &[u8]) -> Result<Vec<u8>, JsError> {
    crate::x509::read_object(b).map_err(je)
}

fn sk(b: &[u8]) -> Result<PrivateKey, JsError> {
    PrivateKey::decode(&obj_bytes(b)?).map_err(je)
}

fn pk(b: &[u8]) -> Result<PublicKey, JsError> {
    PublicKey::decode(&obj_bytes(b)?).map_err(je)
}

/// JSON list of every registered component: `[{"id": 257, "name": "...", "role": "sig", "supported": true}, ...]`.
#[wasm_bindgen]
pub fn components() -> String {
    let mut out = String::from("[");
    for (n, id) in components::all_ids().enumerate() {
        let role = if components::sig(id).is_some() {
            "sig"
        } else if components::kem(id).is_some() {
            "kem"
        } else {
            "nike"
        };
        if n > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"id\":{id},\"hex\":\"0x{id:04x}\",\"name\":\"{}\",\"role\":\"{role}\",\"supported\":{}}}",
            components::name(id),
            components::is_supported(id)
        ));
    }
    out.push(']');
    out
}

/// Generates a private key for `kind` = `sig`, `kem`, `nike` or `kem-eph`.
#[wasm_bindgen]
pub fn keygen(kind: &str) -> Result<Vec<u8>, JsError> {
    let p = match kind {
        "sig" => PROFILE_SIG_MAX,
        "kem" => PROFILE_KEM_MAX,
        "nike" => PROFILE_NIKE_MAX,
        "kem-eph" => PROFILE_KEM_EPH,
        _ => return Err(param("kind must be sig, kem, nike or kem-eph")),
    };
    Ok(generate(p).map_err(je)?.encode())
}

/// The public key object embedded in a private key.
#[wasm_bindgen]
pub fn pubkey(private_key: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(sk(private_key)?.public.encode())
}

/// `fpr(object)` (192 bytes).
#[wasm_bindgen]
pub fn fingerprint(object: &[u8]) -> Vec<u8> {
    fpr(object).to_vec()
}

#[wasm_bindgen]
pub fn sign(private_key: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, JsError> {
    sig::sign(&sk(private_key)?, msg, ctx).map_err(je)
}

#[wasm_bindgen]
pub fn verify(public_key: &[u8], msg: &[u8], signature: &[u8], ctx: &[u8]) -> Result<bool, JsError> {
    sig::verify(&pk(public_key)?, msg, signature, ctx).map_err(je)
}

/// Result of [`kem_encaps`].
#[wasm_bindgen]
pub struct Encapsulation {
    ct: Vec<u8>,
    ms: Vec<u8>,
}

#[wasm_bindgen]
impl Encapsulation {
    #[wasm_bindgen(getter)]
    pub fn ct(&self) -> Vec<u8> {
        self.ct.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn ms(&self) -> Vec<u8> {
        self.ms.clone()
    }
}

#[wasm_bindgen]
pub fn kem_encaps(public_key: &[u8]) -> Result<Encapsulation, JsError> {
    let (ct, ms) = kem::encaps(&pk(public_key)?).map_err(je)?;
    Ok(Encapsulation { ct, ms })
}

#[wasm_bindgen]
pub fn kem_decaps(private_key: &[u8], ct: &[u8]) -> Result<Vec<u8>, JsError> {
    kem::decaps(&sk(private_key)?, ct).map_err(je)
}

/// Recipient list for [`encrypt`] / [`signcrypt`].
#[wasm_bindgen]
#[derive(Default)]
pub struct Recipients {
    keys: Vec<PublicKey>,
    anon: Vec<bool>,
}

#[wasm_bindgen]
impl Recipients {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Recipients {
        Recipients::default()
    }
    /// Adds a KEM public key; `anonymous` hides its fingerprint.
    pub fn add(&mut self, public_key: &[u8], anonymous: bool) -> Result<(), JsError> {
        self.keys.push(pk(public_key)?);
        self.anon.push(anonymous);
        Ok(())
    }
    #[wasm_bindgen(getter)]
    pub fn length(&self) -> usize {
        self.keys.len()
    }
}

/// `chunk_size` 0 means the default (2^20).
#[wasm_bindgen]
pub fn encrypt(recipients: &Recipients, msg: &[u8], aad: &[u8], chunk_size: u32) -> Result<Vec<u8>, JsError> {
    let cs = if chunk_size == 0 { enc::DEFAULT_CHUNK } else { chunk_size };
    enc::encrypt(&recipients.keys, msg, aad, cs, &recipients.anon).map_err(je)
}

#[wasm_bindgen]
pub fn decrypt(private_key: &[u8], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    enc::decrypt(&sk(private_key)?, data, aad).map_err(je)
}

#[wasm_bindgen]
pub fn signcrypt(sender_key: &[u8], recipients: &Recipients, msg: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    enc::signcrypt(&sk(sender_key)?, &recipients.keys, msg, aad, enc::DEFAULT_CHUNK, &recipients.anon).map_err(je)
}

#[wasm_bindgen]
pub fn decrypt_verify(private_key: &[u8], sender_public: &[u8], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    enc::decrypt_verify(&sk(private_key)?, data, &pk(sender_public)?, aad).map_err(je)
}

/// U26-NIKE shared secret (64 bytes). `validate_peer = false` skips the peer
/// key validation (only when the caller already validated it, e.g. with
/// `key_info`): CSIDH validation is the expensive part.
#[wasm_bindgen]
pub fn nike_agree(private_key: &[u8], peer_public: &[u8], validate_peer: bool) -> Result<Vec<u8>, JsError> {
    let peer = PublicKey::decode_unvalidated(peer_public, None).map_err(je)?;
    Ok(nike::agree_parts(&sk(private_key)?, &peer, validate_peer).map_err(je)?.0)
}

/// Display key id `hex(SHA3-256(fpr(object))[0:16])` (for humans only).
#[wasm_bindgen]
pub fn display_id(object: &[u8]) -> String {
    crate::keys::display_id(object)
}

/// Decodes (and, for public keys, fully validates) a key object. Returns JSON
/// `{"object": "public"|"private", "kind": "sig"|"kem"|"nike", "profile": n, "profileName": "..."}`.
#[wasm_bindgen]
pub fn key_info(object: &[u8]) -> Result<String, JsError> {
    let object = &obj_bytes(object)?;
    let t = object.get(5).copied().ok_or_else(|| je(Error::Decode("truncated".into())))?;
    let (what, profile, kind) = if matches!(t, 0x02 | 0x04 | 0x0A) {
        let k = sk(object)?;
        ("private", k.profile(), k.kind())
    } else {
        let k = pk(object)?;
        ("public", k.profile, k.kind())
    };
    Ok(format!(
        "{{\"object\":\"{what}\",\"kind\":\"{}\",\"profile\":{profile},\"profileName\":\"{}\"}}",
        kind.as_str(),
        components::profile_name(profile)
    ))
}

/// A decoded key bundle.
#[wasm_bindgen]
pub struct BundleInfo {
    b: Bundle,
}

#[wasm_bindgen]
impl BundleInfo {
    #[wasm_bindgen(getter, js_name = userId)]
    pub fn user_id(&self) -> String {
        self.b.user_id.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn created(&self) -> f64 {
        self.b.created as f64
    }
    #[wasm_bindgen(getter)]
    pub fn expires(&self) -> f64 {
        self.b.expires as f64
    }
    #[wasm_bindgen(getter)]
    pub fn fingerprint(&self) -> Vec<u8> {
        self.b.fingerprint().to_vec()
    }
    #[wasm_bindgen(getter, js_name = sigPublicKey)]
    pub fn sig_public_key(&self) -> Vec<u8> {
        self.b.sig_pk.encode()
    }
    #[wasm_bindgen(getter, js_name = kemPublicKey)]
    pub fn kem_public_key(&self) -> Vec<u8> {
        self.b.kem_pk.encode()
    }
    #[wasm_bindgen(getter, js_name = nikePublicKey)]
    pub fn nike_public_key(&self) -> Vec<u8> {
        self.b.nike_pk.encode()
    }
}

/// Decodes a bundle. With `now` it is fully validated (SPEC §8.1); without, only
/// its structure is checked (the result must not be trusted).
#[wasm_bindgen]
pub fn bundle_decode(bundle: &[u8], now: Option<f64>) -> Result<BundleInfo, JsError> {
    let b = match now {
        Some(t) => Bundle::decode(bundle, t as u64),
        None => Bundle::decode_unvalidated(bundle),
    }
    .map_err(je)?;
    Ok(BundleInfo { b })
}

// ------------------------------------------------------------------ official vectors

#[wasm_bindgen]
extern "C" {
    /// `{ read(path: string): Uint8Array }`: vector files relative to the vectors directory.
    pub type VectorFiles;
    #[wasm_bindgen(method)]
    fn read(this: &VectorFiles, path: &str) -> Vec<u8>;
    /// `{ line(s: string): void, log(s: string): void }`.
    pub type VectorSink;
    #[wasm_bindgen(method)]
    fn line(this: &VectorSink, s: &str);
    #[wasm_bindgen(method)]
    fn log(this: &VectorSink, s: &str);
}

struct JsFiles<'a>(&'a VectorFiles);
impl crate::vectors::Files for JsFiles<'_> {
    fn read(&self, rel: &str) -> Vec<u8> {
        self.0.read(rel)
    }
}

/// Runs the official vector checker (same code and output as `u26 vectors`).
/// Returns the exit code.
#[wasm_bindgen]
pub fn run_vectors(files: &VectorFiles, sink: &VectorSink, parts: Option<String>) -> i32 {
    crate::vectors::run(&JsFiles(files), parts.as_deref(), &mut |l| sink.line(l), &mut |l| sink.log(l))
}

#[wasm_bindgen]
pub fn bundle_create(
    sig_key: &[u8],
    kem_public: &[u8],
    nike_public: &[u8],
    user_id: &str,
    created: f64,
    expires: f64,
) -> Result<Vec<u8>, JsError> {
    let b = Bundle::create(&sk(sig_key)?, &pk(kem_public)?, &pk(nike_public)?, user_id, created as u64, expires as u64)
        .map_err(je)?;
    Ok(b.raw)
}

/// Validates a bundle at `now`; returns its fingerprint.
#[wasm_bindgen]
pub fn bundle_verify(bundle: &[u8], now: f64) -> Result<Vec<u8>, JsError> {
    Ok(Bundle::decode(bundle, now as u64).map_err(je)?.fingerprint().to_vec())
}

/// `test_params` uses the docs/cli.md test parameters (test mode).
#[wasm_bindgen]
pub fn protect_key(private_key: &[u8], passphrase: &[u8], test_params: bool) -> Result<Vec<u8>, JsError> {
    let p = if test_params { protect::TEST_PARAMS } else { protect::MIN_PARAMS };
    protect::protect(private_key, passphrase, &p, test_params).map_err(je)
}

#[wasm_bindgen]
pub fn unprotect_key(blob: &[u8], passphrase: &[u8], test_mode: bool) -> Result<Vec<u8>, JsError> {
    protect::unprotect(blob, passphrase, test_mode).map_err(je)
}

// ------------------------------------------------------------------ handshake

fn tr_open(t: &mut Option<Transport>, rec: &[u8], last_final: &mut bool) -> Result<Vec<u8>, JsError> {
    let t = t.as_mut().ok_or_else(|| param("handshake not finished"))?;
    let (p, f) = t.open(rec).map_err(je)?;
    *last_final = f;
    Ok(p)
}

fn tr_seal(t: &mut Option<Transport>, payload: &[u8], fin: bool) -> Result<Vec<u8>, JsError> {
    t.as_mut().ok_or_else(|| param("handshake not finished"))?.seal(payload, fin).map_err(je)
}

/// U26-HS initiator, step by step: `writeMsg1`, `readMsg2`, `writeMsg3`, then
/// `seal` / `open` transport records.
#[wasm_bindgen]
pub struct HsInitiator {
    inner: Initiator,
    transport: Option<Transport>,
    last_final: bool,
}

#[wasm_bindgen]
impl HsInitiator {
    #[wasm_bindgen(constructor)]
    pub fn new(
        own_bundle: &[u8],
        sig_key: &[u8],
        nike_key: &[u8],
        peer_bundle: &[u8],
        prologue: &[u8],
        now: f64,
    ) -> Result<HsInitiator, JsError> {
        let own = Bundle::decode(own_bundle, now as u64).map_err(je)?;
        let peer = Bundle::decode(peer_bundle, now as u64).map_err(je)?;
        let inner = Initiator::new(own, sk(sig_key)?, sk(nike_key)?, peer, prologue, None).map_err(je)?;
        Ok(HsInitiator { inner, transport: None, last_final: false })
    }
    #[wasm_bindgen(js_name = writeMsg1)]
    pub fn write_msg1(&mut self) -> Result<Vec<u8>, JsError> {
        self.inner.write_msg1().map_err(je)
    }
    #[wasm_bindgen(js_name = readMsg2)]
    pub fn read_msg2(&mut self, msg: &[u8]) -> Result<(), JsError> {
        self.inner.read_msg2(msg).map_err(je)
    }
    /// `cached` sends the bundle fingerprint instead of the full bundle.
    #[wasm_bindgen(js_name = writeMsg3)]
    pub fn write_msg3(&mut self, cached: bool) -> Result<Vec<u8>, JsError> {
        let m = self.inner.write_msg3(!cached).map_err(je)?;
        self.transport = Some(self.inner.transport());
        Ok(m)
    }
    pub fn seal(&mut self, payload: &[u8], fin: bool) -> Result<Vec<u8>, JsError> {
        tr_seal(&mut self.transport, payload, fin)
    }
    pub fn open(&mut self, record: &[u8]) -> Result<Vec<u8>, JsError> {
        tr_open(&mut self.transport, record, &mut self.last_final)
    }
    /// Whether the last opened record had `final = 1`.
    #[wasm_bindgen(getter, js_name = lastFinal)]
    pub fn last_final(&self) -> bool {
        self.last_final
    }
    #[wasm_bindgen(getter, js_name = sessionId)]
    pub fn session_id(&self) -> Vec<u8> {
        self.inner.st.split().2.to_vec()
    }
    #[wasm_bindgen(getter, js_name = transcriptHash)]
    pub fn transcript_hash(&self) -> Vec<u8> {
        self.inner.st.h.to_vec()
    }
}

/// U26-HS responder: `addKnownBundle`*, `readMsg1`, `writeMsg2`, `readMsg3`,
/// then `seal` / `open`.
#[wasm_bindgen]
pub struct HsResponder {
    own: Option<(Bundle, PrivateKey, PrivateKey, PrivateKey, Vec<u8>, u64)>,
    cache: HashMap<Vec<u8>, Vec<u8>>,
    inner: Option<Responder>,
    transport: Option<Transport>,
    last_final: bool,
    peer_user_id: String,
}

#[wasm_bindgen]
impl HsResponder {
    #[wasm_bindgen(constructor)]
    pub fn new(
        own_bundle: &[u8],
        sig_key: &[u8],
        kem_key: &[u8],
        nike_key: &[u8],
        prologue: &[u8],
        now: f64,
    ) -> Result<HsResponder, JsError> {
        let own = Bundle::decode(own_bundle, now as u64).map_err(je)?;
        Ok(HsResponder {
            own: Some((own, sk(sig_key)?, sk(kem_key)?, sk(nike_key)?, prologue.to_vec(), now as u64)),
            cache: HashMap::new(),
            inner: None,
            transport: None,
            last_final: false,
            peer_user_id: String::new(),
        })
    }
    /// Adds a bundle that the cached-fingerprint form of msg3 may refer to.
    #[wasm_bindgen(js_name = addKnownBundle)]
    pub fn add_known_bundle(&mut self, bundle: &[u8]) -> Result<(), JsError> {
        let now = self.own.as_ref().map(|o| o.5).unwrap_or(0);
        let b = Bundle::decode(bundle, now).map_err(je)?;
        self.cache.insert(b.fingerprint().to_vec(), b.raw);
        Ok(())
    }
    #[wasm_bindgen(js_name = readMsg1)]
    pub fn read_msg1(&mut self, msg: &[u8]) -> Result<(), JsError> {
        let (b, s, k, n, pro, now) = self.own.take().ok_or_else(|| param("msg1 already read"))?;
        let mut r = Responder::new(b, s, k, n, &pro, std::mem::take(&mut self.cache), now, None).map_err(je)?;
        r.read_msg1(msg).map_err(je)?;
        self.inner = Some(r);
        Ok(())
    }
    #[wasm_bindgen(js_name = writeMsg2)]
    pub fn write_msg2(&mut self) -> Result<Vec<u8>, JsError> {
        self.inner.as_mut().ok_or_else(|| param("msg1 not read"))?.write_msg2().map_err(je)
    }
    /// Reads msg3; returns the initiator's user id.
    #[wasm_bindgen(js_name = readMsg3)]
    pub fn read_msg3(&mut self, msg: &[u8]) -> Result<String, JsError> {
        let r = self.inner.as_mut().ok_or_else(|| param("msg1 not read"))?;
        let peer = r.read_msg3(msg).map_err(je)?;
        self.transport = Some(r.transport());
        self.peer_user_id = peer.user_id.clone();
        Ok(peer.user_id)
    }
    pub fn seal(&mut self, payload: &[u8], fin: bool) -> Result<Vec<u8>, JsError> {
        tr_seal(&mut self.transport, payload, fin)
    }
    pub fn open(&mut self, record: &[u8]) -> Result<Vec<u8>, JsError> {
        tr_open(&mut self.transport, record, &mut self.last_final)
    }
    #[wasm_bindgen(getter, js_name = lastFinal)]
    pub fn last_final(&self) -> bool {
        self.last_final
    }
    #[wasm_bindgen(getter, js_name = peerUserId)]
    pub fn peer_user_id(&self) -> String {
        self.peer_user_id.clone()
    }
    #[wasm_bindgen(getter, js_name = sessionId)]
    pub fn session_id(&self) -> Vec<u8> {
        self.inner.as_ref().map(|r| r.st.split().2.to_vec()).unwrap_or_default()
    }
    #[wasm_bindgen(getter, js_name = transcriptHash)]
    pub fn transcript_hash(&self) -> Vec<u8> {
        self.inner.as_ref().map(|r| r.st.h.to_vec()).unwrap_or_default()
    }
}

// ------------------------------------------------------------------ X.509 and PEM (docs/x509.md)

use crate::x509;

/// Self-signed certificate (DER) for a U26-SIG-MAX key.
#[wasm_bindgen]
pub fn x509_self_signed(sig_key: &[u8], subject: &str, days: u32, is_ca: bool, now: f64) -> Result<Vec<u8>, JsError> {
    x509::self_signed(&sk(sig_key)?, subject, days, is_ca, now as u64).map_err(je)
}

/// Issues a certificate (DER) for a U26 public key. `san` is newline-separated.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn x509_issue(
    ca_key: &[u8],
    ca_cert: &[u8],
    subject_public_key: &[u8],
    subject: &str,
    days: u32,
    is_ca: bool,
    san: &str,
    now: f64,
) -> Result<Vec<u8>, JsError> {
    let san: Vec<String> = san.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
    x509::issue(&sk(ca_key)?, &obj_bytes(ca_cert)?, &pk(subject_public_key)?, subject, days, is_ca, &san, now as u64)
        .map_err(je)
}

/// CSR (DER). `signing_key` is required for KEM and NIKE keys.
#[wasm_bindgen]
pub fn csr_create(key: &[u8], signing_key: Option<Vec<u8>>, subject: &str) -> Result<Vec<u8>, JsError> {
    let signer = match signing_key {
        Some(b) => Some(sk(&b)?),
        None => None,
    };
    x509::csr_create(&sk(key)?, signer.as_ref(), subject).map_err(je)
}

/// Verifies a CSR and issues a certificate (DER) for it.
#[wasm_bindgen]
pub fn x509_issue_from_csr(ca_key: &[u8], ca_cert: &[u8], csr: &[u8], days: u32, now: f64) -> Result<Vec<u8>, JsError> {
    x509::issue_from_csr(&sk(ca_key)?, &obj_bytes(ca_cert)?, &obj_bytes(csr)?, days, now as u64).map_err(je)
}

/// JSON description of any certificate, CSR or CRL (DER or PEM).
#[wasm_bindgen]
pub fn x509_parse(input: &[u8]) -> Result<String, JsError> {
    x509::parse_json(input).map_err(je)
}

/// `{"valid": bool, "reason": string}` for a certificate (against `issuer`, or
/// itself), a CSR, or a CRL (against `issuer`).
#[wasm_bindgen]
pub fn x509_verify(object: &[u8], issuer: Option<Vec<u8>>, now: f64) -> Result<String, JsError> {
    let v = x509::verify(object, issuer.as_deref(), now as u64).map_err(je)?;
    Ok(format!("{{\"valid\":{},\"reason\":{}}}", v.valid, crate::vectors::json::quote(&v.reason)))
}

#[wasm_bindgen]
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    x509::pem_encode(label, der)
}

/// Every PEM block, framed as `u32(len(label)) || label || u32(len(der)) || der` repeated.
#[wasm_bindgen]
pub fn pem_decode_framed(text: &str) -> Result<Vec<u8>, JsError> {
    let mut out = Vec::new();
    for (label, der) in x509::pem_decode(text).map_err(je)? {
        x509::check_label(&label, &der).map_err(je)?;
        out.extend_from_slice(&(label.len() as u32).to_be_bytes());
        out.extend_from_slice(label.as_bytes());
        out.extend_from_slice(&(der.len() as u32).to_be_bytes());
        out.extend_from_slice(&der);
    }
    Ok(out)
}

/// PEM text with the label chosen from the object (U26 header or X.509 kind).
#[wasm_bindgen]
pub fn to_pem(object: &[u8]) -> Result<String, JsError> {
    x509::to_pem(&obj_bytes(object)?).map_err(je)
}

/// The binary form of an object given as PEM or binary (label checked).
#[wasm_bindgen]
pub fn read_object(input: &[u8]) -> Result<Vec<u8>, JsError> {
    obj_bytes(input)
}
