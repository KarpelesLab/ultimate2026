//! `u26 vectors <dir> [parts]`: checks the official test vectors
//! (vectors/README.md). One PASS/FAIL/SKIP line per check, then a summary.
//!
//! Checks that need a component purecrypto lacks print
//! `SKIP <name> (unsupported: …)`. Where part of such a check can still be run
//! (e.g. the handshake key schedule without the signature verification), that
//! part is reported as a separate `<name>-partial` check.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ultimate2026::bundle::Bundle;
use ultimate2026::components::{self, csidh};
use ultimate2026::encoding::{hex, unhex};
use ultimate2026::hs::{self, HsState, Responder, Transport};
use ultimate2026::keys::{PrivateKey, PublicKey};
use ultimate2026::sym::{self, DemKeys};
use ultimate2026::{Error, enc, kem, nike, protect, sig};

use super::json::{self, Value};

pub const ALL_PARTS: &[&str] =
    &["manifest", "primitives", "components", "sig", "kem", "enc", "nike", "bundle", "protect", "hs"];

enum Outcome {
    Pass,
    Fail(String),
    Skip(String),
}

struct Checker {
    root: PathBuf,
    pass: usize,
    fail: usize,
    skip: usize,
    keys: HashMap<String, PrivateKey>,
    verbose_time: bool,
}

fn uh(s: &str) -> Vec<u8> {
    unhex(s).expect("vector hex")
}

fn unsupported_list(ids: &[u16]) -> String {
    ids.iter().map(|&a| format!("0x{a:04x} {}", components::name(a))).collect::<Vec<_>>().join(", ")
}

/// Turns a library result into an outcome: `Unsupported` → SKIP.
fn from_err(e: &Error) -> Outcome {
    match e {
        Error::Unsupported(a) => Outcome::Skip(format!("unsupported: 0x{a:04x} {}", components::name(*a))),
        e => Outcome::Fail(format!("{e}")),
    }
}

fn ok_str(b: bool) -> &'static str {
    if b { "matches" } else { "MISMATCH" }
}

fn mutate(mut data: Vec<u8>, muts: &[Value]) -> Vec<u8> {
    for m in muts {
        match m.str("op") {
            "flip" => {
                let off = m.int("offset") as usize;
                data[off] ^= m.int("mask") as u8;
            }
            "truncate" => data.truncate(m.int("length") as usize),
            op => panic!("unknown mutation {op}"),
        }
    }
    data
}

fn message(spec: &Value) -> Vec<u8> {
    if let Some(h) = spec.opt_str("hex") {
        return uh(h);
    }
    assert_eq!(spec.str("pattern"), "mod251");
    (0..spec.int("length") as usize).map(|i| (i % 251) as u8).collect()
}

/// Verifies only the supported component signatures of a composite signature
/// (used for `-partial` checks when the profile has unsupported components).
/// Returns `None` if the signature is rejected before any component runs.
fn partial_sig(pk: &PublicKey, msg: &[u8], s: &[u8], ctx: &[u8]) -> Option<bool> {
    let sg = sig::Signature::decode(s).ok()?;
    if sg.profile != pk.profile || sg.pk_fpr != pk.fingerprint() {
        return None;
    }
    let mu = sig::message_digest(&sg.r, msg);
    let mp = sig::m_prime(pk.profile, &sg.pk_fpr, ctx, &sg.r, &mu).ok()?;
    let mut all = true;
    for ((a, si), (_, pki)) in sg.parts.iter().zip(&pk.parts) {
        let c = components::sig(*a).unwrap();
        if c.supported() {
            all &= c.verify(pki, &sig::component_input(*a, &mp), si).unwrap_or(false);
        }
    }
    Some(all)
}

impl Checker {
    fn read(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.root.join(rel)).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
    }
    fn load(&self, name: &str) -> Value {
        json::parse(&String::from_utf8(self.read(name)).unwrap()).unwrap_or_else(|e| panic!("{name}: {e}"))
    }
    fn key(&mut self, name: &str) -> PrivateKey {
        if !self.keys.contains_key(name) {
            let k = PrivateKey::decode(&self.read(&format!("keys/{name}.key"))).expect("vector key decodes");
            self.keys.insert(name.to_string(), k);
        }
        self.keys[name].clone()
    }
    fn result(&mut self, group: &str, name: &str, o: Outcome) {
        match o {
            Outcome::Pass => {
                self.pass += 1;
                println!("PASS {group}/{name}");
            }
            Outcome::Fail(d) => {
                self.fail += 1;
                println!("FAIL {group}/{name} {d}");
            }
            Outcome::Skip(d) => {
                self.skip += 1;
                println!("SKIP {group}/{name} ({d})");
            }
        }
    }
    fn check(&mut self, group: &str, name: &str, ok: bool) {
        self.result(group, name, if ok { Outcome::Pass } else { Outcome::Fail("mismatch".into()) });
    }

    // ------------------------------------------------------------------ manifest

    fn manifest(&mut self) {
        let m = self.load("MANIFEST.json");
        for (rel, digest) in m.get("files").unwrap().obj() {
            let ok = hex(&purecrypto::hash::sha256(&self.read(rel))) == digest.as_str();
            self.check("manifest", rel, ok);
        }
    }

    // ------------------------------------------------------------------ primitives

    fn primitives(&mut self) {
        let v = self.load("primitives.json");
        for (i, t) in v.arr("thash").iter().enumerate() {
            self.check("thash", &i.to_string(), sym::thash(&uh(t.str("input")))[..] == uh(t.str("output"))[..]);
        }
        for (i, t) in v.arr("kmac256").iter().enumerate() {
            let out = sym::kmac256(&uh(t.str("key")), &uh(t.str("data")), t.int("outbits") as usize / 8, &uh(t.str("custom")));
            self.check("kmac256", &i.to_string(), out == uh(t.str("output")));
        }
        for (i, t) in v.arr("tkdf").iter().enumerate() {
            let out = sym::tkdf(&uh(t.str("ikm")), &uh(t.str("label")), t.int("length") as usize);
            self.check("tkdf", &i.to_string(), out == uh(t.str("output")));
        }
        for (i, t) in v.arr("tmac").iter().enumerate() {
            self.check("tmac", &i.to_string(), sym::tmac(&uh(t.str("key")), &uh(t.str("input")))[..] == uh(t.str("tag"))[..]);
        }
        for (i, t) in v.arr("tstream").iter().enumerate() {
            let out = sym::tstream(&uh(t.str("key")), t.int("index") as u32, t.int("length") as usize).unwrap();
            self.check("tstream", &i.to_string(), out == uh(t.str("output")));
        }
        for (i, t) in v.arr("dem_seal").iter().enumerate() {
            let binding = uh(t.str("binding"));
            let k = DemKeys::derive(&uh(t.str("secret")), &uh(t.str("label")), &binding);
            let rec = sym::dem_seal(&k, &binding, &uh(t.str("aad")), t.int("index") as u32, t.int("final") == 1, &uh(t.str("plaintext")))
                .unwrap();
            self.check("dem_seal", &i.to_string(), rec == uh(t.str("record")));
        }
        for (i, t) in v.arr("streebog512").iter().enumerate() {
            let out = purecrypto::hash::streebog512(&uh(t.str("input")));
            self.check("streebog512", &i.to_string(), out[..] == uh(t.str("output"))[..]);
        }
        self.check("constants", "ffdhe8192_p", components::ffdhe8192_p_bytes() == uh(v.str("ffdhe8192_p")));
        self.check("constants", "csidh_p", csidh::p_bytes() == uh(v.str("csidh_p")));
        for (i, t) in v.arr("csidh").iter().enumerate() {
            let t0 = Instant::now();
            let ex = csidh::sk_to_exps(&uh(t.str("sk"))).unwrap();
            let got = csidh::group_action(&uh(t.str("A_in")), &ex).unwrap();
            self.timed(t0);
            self.check("csidh", &i.to_string(), got == uh(t.str("A_out")));
        }
        for t in v.arr("csidh_exponents") {
            let ex: Vec<i8> = t
                .str("exponents")
                .chars()
                .map(|c| match c {
                    '+' => 1,
                    '-' => -1,
                    _ => 0,
                })
                .collect();
            let t0 = Instant::now();
            let got = csidh::group_action(&uh(t.str("A_in")), &ex).unwrap();
            self.timed(t0);
            self.check("csidh_exponents", t.str("name"), got == uh(t.str("A_out")));
        }
        for (i, t) in v.arr("csidh_validate").iter().enumerate() {
            self.check("csidh_validate", &i.to_string(), csidh::validate(&uh(t.str("A"))) == t.bool("valid"));
        }
    }

    fn timed(&self, t0: Instant) {
        if self.verbose_time {
            eprintln!("  ({:.2} s)", t0.elapsed().as_secs_f64());
        }
    }

    // ------------------------------------------------------------------ components

    fn components(&mut self) {
        let v = self.load("components.json");
        for t in v.arr("sig") {
            let k = self.key(t.str("key"));
            let alg = t.int("alg") as u16;
            let c = components::sig(alg).unwrap();
            let name = format!("{}/{}", t.str("name"), if t.bool("valid") { "valid" } else { "invalid" });
            let o = match c.verify(k.public.component(alg).unwrap(), &uh(t.str("message")), &uh(t.str("signature"))) {
                Ok(ok) if ok == t.bool("valid") => Outcome::Pass,
                Ok(ok) => Outcome::Fail(format!("verify returned {ok}")),
                Err(e) => from_err(&e),
            };
            self.result("component-sig", &name, o);
        }
        for t in v.arr("kem") {
            let k = self.key(t.str("key"));
            let alg = t.int("alg") as u16;
            let c = components::kem(alg).unwrap();
            let want = if t.is_null("shared_secret") { None } else { Some(uh(t.str("shared_secret"))) };
            let o = match c.decaps(k.component(alg).unwrap(), &uh(t.str("ciphertext"))) {
                Ok(ss) if ss == want => Outcome::Pass,
                Ok(ss) => Outcome::Fail(format!(
                    "got {}",
                    ss.map(|s| hex(&s[..s.len().min(16)]) + "…").unwrap_or_else(|| "error".into())
                )),
                Err(e) => from_err(&e),
            };
            self.result("component-kem", t.str("name"), o);
        }
        for t in v.arr("nike") {
            let k = self.key(t.str("key"));
            let p = self.key(t.str("peer"));
            let alg = t.int("alg") as u16;
            let c = components::nike(alg).unwrap();
            let t0 = Instant::now();
            let o = match c.dh(k.component(alg).unwrap(), p.public.component(alg).unwrap()) {
                Ok(z) if z == uh(t.str("shared")) => Outcome::Pass,
                Ok(_) => Outcome::Fail("mismatch".into()),
                Err(e) => from_err(&e),
            };
            self.timed(t0);
            self.result("component-nike", t.str("name"), o);
        }
    }

    // ------------------------------------------------------------------ composite

    fn sig(&mut self) {
        let v = self.load("sig.json");
        for t in v.arr("cases") {
            let s = mutate(self.read(t.str("signature_file")), t.arr("mutations"));
            let k = self.key(t.str("key"));
            let msg = message(t.get("message").unwrap());
            let ctx = uh(t.str("ctx"));
            let o = match sig::verify(&k.public, &msg, &s, &ctx) {
                Ok(ok) if ok == t.bool("valid") => Outcome::Pass,
                Ok(ok) => Outcome::Fail(format!("verify returned {ok}")),
                Err(e) => {
                    // Partial check: the supported components alone.
                    let name = t.str("name");
                    let corrupt_unsupported = name
                        .strip_prefix("sig-corrupt-")
                        .and_then(|h| u16::from_str_radix(h, 16).ok())
                        .is_some_and(|a| !components::is_supported(a));
                    let want = t.bool("valid") || corrupt_unsupported;
                    let got = partial_sig(&k.public, &msg, &s, &ctx);
                    self.check("sig", &format!("{name}-partial"), got == Some(want));
                    from_err(&e)
                }
            };
            self.result("sig", t.str("name"), o);
        }
    }

    fn kem(&mut self) {
        let v = self.load("kem.json");
        for t in v.arr("cases") {
            let ct = mutate(self.read(t.str("ciphertext_file")), t.arr("mutations"));
            let k = self.key(t.str("key"));
            let o = match kem::decaps(&k, &ct) {
                Ok(ms) if ms == uh(t.str("master_secret")) => Outcome::Pass,
                Ok(_) => Outcome::Fail("master secret mismatch".into()),
                Err(e) => from_err(&e),
            };
            self.result("kem", t.str("name"), o);
        }
    }

    fn enc(&mut self) {
        let v = self.load("enc.json");
        for t in v.arr("cases") {
            let data = mutate(self.read(t.str("file")), t.arr("mutations"));
            let expect_err = t.bool("error");
            for who in t.arr("decrypt_with") {
                let who = who.as_str();
                let k = self.key(who);
                let aad = uh(t.str("aad"));
                let res = match t.opt_str("sender") {
                    Some(sender) => {
                        let s = self.key(sender);
                        enc::decrypt_verify(&k, &data, &s.public, &aad)
                    }
                    None => enc::decrypt(&k, &data, &aad),
                };
                let o = match res {
                    Ok(pt) if !expect_err && pt == message(t.get("plaintext").unwrap()) => Outcome::Pass,
                    Ok(_) => Outcome::Fail(if expect_err { "decryption succeeded".into() } else { "plaintext mismatch".into() }),
                    Err(e @ Error::Unsupported(_)) => from_err(&e),
                    Err(e) => {
                        if expect_err {
                            Outcome::Pass
                        } else {
                            Outcome::Fail(format!("{e}"))
                        }
                    }
                };
                self.result("enc", &format!("{}/{}", t.str("name"), who), o);
            }
        }
    }

    fn nike(&mut self) {
        let v = self.load("nike.json");
        for t in v.arr("cases") {
            let k = self.key(t.str("key"));
            let p = self.key(t.str("peer"));
            let o = match nike::agree_parts(&k, &p.public, true) {
                Ok((out, zs)) => {
                    let comps_ok = t.arr("components").iter().all(|c| {
                        zs.iter().any(|(a, z)| *a as u64 == c.int("alg") && *z == uh(c.str("z")))
                    });
                    if out == uh(t.str("shared")) && comps_ok {
                        Outcome::Pass
                    } else {
                        Outcome::Fail("mismatch".into())
                    }
                }
                Err(e) => from_err(&e),
            };
            self.result("nike", t.str("name"), o);
        }
    }

    fn bundle(&mut self) {
        let v = self.load("bundle.json");
        for t in v.arr("cases") {
            let raw = mutate(self.read(t.str("file")), t.arr("mutations"));
            let o = match Bundle::decode(&raw, t.int("now")) {
                Ok(b) => {
                    let fp_ok = t.opt_str("fingerprint").is_none_or(|f| b.fingerprint()[..] == uh(f)[..]);
                    if t.bool("valid") && fp_ok {
                        Outcome::Pass
                    } else {
                        Outcome::Fail("accepted".into())
                    }
                }
                Err(e @ Error::Unsupported(_)) => {
                    // Partial check: the self-signature's supported components
                    // and the validation of every supported component key.
                    if let Ok(b) = Bundle::decode_unvalidated(&raw) {
                        let body_len = raw.len() - 4 - b.signature.len();
                        let sig_ok = partial_sig(&b.sig_pk, &raw[..body_len], &b.signature, ultimate2026::bundle::BUNDLE_CTX);
                        let keys_ok = [&b.sig_pk, &b.kem_pk, &b.nike_pk].iter().all(|pk| {
                            pk.parts.iter().all(|(a, v)| {
                                let ok = match pk.kind() {
                                    components::Kind::Sig => components::sig(*a).unwrap().check_pk(v),
                                    components::Kind::Kem => components::kem(*a).unwrap().check_pk(v),
                                    components::Kind::Nike => components::nike(*a).unwrap().check_pk(v),
                                };
                                ok.is_ok()
                            })
                        });
                        let got = sig_ok == Some(true) && keys_ok;
                        self.check("bundle", &format!("{}-partial", t.str("name")), got == t.bool("valid"));
                    }
                    from_err(&e)
                }
                Err(e) => {
                    if t.bool("valid") {
                        Outcome::Fail(format!("{e}"))
                    } else {
                        Outcome::Pass
                    }
                }
            };
            self.result("bundle", t.str("name"), o);
        }
    }

    fn protect(&mut self) {
        let v = self.load("protect.json");
        for t in v.arr("cases") {
            let res = protect::unprotect(&self.read(t.str("file")), &uh(t.str("passphrase")), t.bool("test_mode"));
            let o = match res {
                Ok(pt) if !t.bool("error") && pt == self.read(t.str("plaintext_file")) => Outcome::Pass,
                Ok(_) => Outcome::Fail("unexpected plaintext / accepted".into()),
                Err(e) => {
                    if t.bool("error") {
                        Outcome::Pass
                    } else {
                        Outcome::Fail(format!("{e}"))
                    }
                }
            };
            self.result("protect", t.str("name"), o);
        }
    }

    // ------------------------------------------------------------------ handshake

    fn trace_eq(st: &HsState, range: std::ops::Range<usize>, exp: &[Value]) -> bool {
        let got = &st.trace[range];
        got.len() == exp.len()
            && got.iter().zip(exp).all(|((l, ck, h), e)| {
                l == e.str("after") && hex(ck) == e.str("ck") && hex(h) == e.str("h")
            })
    }

    fn hs(&mut self) {
        let v = self.load("hs.json");
        let now = v.int("now");
        let ini = v.get("initiator").unwrap().clone();
        let res = v.get("responder").unwrap().clone();
        let sig_unsupported = components::unsupported_in_profile(components::PROFILE_SIG_MAX);
        let sig_skip = || Outcome::Skip(format!("unsupported: {}", unsupported_list(&sig_unsupported)));

        // Bundles: full validation needs U26-SIG; the key schedule only needs the keys.
        let ib_raw = self.read(ini.str("bundle"));
        let rb_raw = self.read(res.str("bundle"));
        let ib = Bundle::decode_unvalidated(&ib_raw).expect("bundle structure");
        let rb = Bundle::decode_unvalidated(&rb_raw).expect("bundle structure");
        let pk = |p: &str| PrivateKey::decode(&self.read(p)).expect("key");
        let e_i = pk(ini.str("eph_nike_key"));
        let ek_i = pk(ini.str("eph_kem_key"));
        let e_r = pk(res.str("eph_nike_key"));
        let a_nike = pk(ini.str("nike_key"));
        let b_sig = pk(res.str("sig_key"));
        let b_kem = pk(res.str("kem_key"));
        let b_nike = pk(res.str("nike_key"));
        let prologue = uh(v.str("prologue"));
        let mut cache = HashMap::new();
        cache.insert(ib.fingerprint().to_vec(), ib_raw.clone());

        let m1 = self.read(v.str("msg1_file"));
        let m2 = self.read(v.str("msg2_file"));
        let exp = v.arr("trace_msg1_msg2").to_vec();

        // 1. responder reads msg1
        let mut r =
            Responder::new(rb.clone(), b_sig, b_kem, b_nike.clone(), &prologue, cache.clone(), now, Some(e_r.clone()))
                .expect("responder");
        if let Err(e) = r.read_msg1(&m1) {
            self.result("hs", "responder-reads-msg1", from_err(&e));
            return;
        }
        let o = match (Self::trace_eq(&r.st, 0..1, &exp[..1]), Self::trace_eq(&r.st, 1..2, &exp[1..2])) {
            (true, true) => Outcome::Pass,
            (es, kem) => Outcome::Fail(format!("trace: es {}, static-kem {}", ok_str(es), ok_str(kem))),
        };
        self.result("hs", "responder-reads-msg1", o);

        // 2. initiator reads msg2 (step by step, so the key schedule can be
        //    checked even when the signature cannot be verified).
        let mut ist = r.st.clone();
        let f = match hs::parse_msg(&m2, 2, 3) {
            Ok(f) => f,
            Err(e) => {
                self.result("hs", "initiator-reads-msg2", from_err(&e));
                return;
            }
        };
        let step2 = (|| -> Result<(bool, bool, Result<bool, Error>), Error> {
            let e_r_pub = PublicKey::decode(&f[0])?;
            ist.mix_hash(&f[0]);
            ist.mix_hash(&f[1]);
            ist.mix_key(&nike::agree_parts(&e_i, &e_r_pub, false)?.0, "ee");
            ist.mix_key(&kem::decaps(&ek_i, &f[1])?, "ephemeral-kem");
            let keys_ok = Self::trace_eq(&ist, 2..4, &exp[2..4]);
            let (signature, conf) = hs::parse_auth_payload(&ist.open(&f[2], b"msg2")?)?;
            let conf_ok = ist.check_confirm(b"R", &conf);
            let sig_ok = sig::verify(&rb.sig_pk, &ist.h, &signature, hs::CTX_RESPONDER);
            ist.mix_hash(&f[2]);
            Ok((keys_ok, conf_ok, sig_ok))
        })();
        match step2 {
            Err(e) => self.result("hs", "initiator-reads-msg2", from_err(&e)),
            Ok((keys_ok, conf_ok, sig_ok)) => match sig_ok {
                Err(Error::Unsupported(_)) => {
                    self.check("hs", "initiator-reads-msg2-partial", keys_ok && conf_ok);
                    self.result("hs", "initiator-reads-msg2", sig_skip());
                }
                Err(e) => self.result("hs", "initiator-reads-msg2", Outcome::Fail(format!("{e}"))),
                Ok(s) => self.check("hs", "initiator-reads-msg2", keys_ok && conf_ok && s),
            },
        }

        // 3. responder replays its own msg2
        let replay = (|| -> Result<bool, Error> {
            let e_i_pub = e_i.public.clone();
            r.st.mix_hash(&e_r.public.encode());
            r.st.mix_hash(&f[1]);
            r.st.mix_key(&nike::agree_parts(&e_r, &e_i_pub, false)?.0, "ee");
            r.st.mix_key(&kem::decaps(&ek_i, &f[1])?, "ephemeral-kem");
            r.st.mix_hash(&f[2]);
            Ok(r.st.ck == ist.ck && r.st.h == ist.h)
        })();
        match replay {
            Ok(ok) => self.check("hs", "responder-replays-msg2", ok),
            Err(e) => self.result("hs", "responder-replays-msg2", from_err(&e)),
        }

        // 4. msg3 variants
        for var in v.arr("variants").to_vec() {
            let name = format!("responder-reads-msg3-{}", var.str("name"));
            let m3 = self.read(var.str("msg3_file"));
            let mut st = r.st.clone();
            let step3 = (|| -> Result<(bool, Result<bool, Error>, HsState), Error> {
                let f = hs::parse_msg(&m3, 3, 2)?;
                let ident = st.open(&f[0], b"msg3-id")?;
                let raw = match ident.split_first() {
                    Some((0, rest)) => rest.to_vec(),
                    Some((1, rest)) => cache.get(rest).cloned().ok_or_else(|| Error::Crypto("not in cache".into()))?,
                    _ => return Err(Error::Crypto("bad identity".into())),
                };
                let peer = Bundle::decode_unvalidated(&raw)?;
                let bundle_ok = peer.validate(now);
                st.mix_hash(&f[0]);
                st.mix_key(&nike::agree_parts(&e_r, &peer.nike_pk, false)?.0, "se");
                st.mix_key(&nike::agree_parts(&b_nike, &peer.nike_pk, false)?.0, "ss");
                let (signature, conf) = hs::parse_auth_payload(&st.open(&f[1], b"msg3-auth")?)?;
                let conf_ok = st.check_confirm(b"I", &conf);
                let sig_ok = bundle_ok.and_then(|_| sig::verify(&peer.sig_pk, &st.h, &signature, hs::CTX_INITIATOR));
                st.mix_hash(&f[1]);
                Ok((conf_ok, sig_ok, st.clone()))
            })();
            let (conf_ok, sig_ok, st) = match step3 {
                Ok(x) => x,
                Err(e) => {
                    self.result("hs", &name, from_err(&e));
                    continue;
                }
            };
            let (a, b, sid) = st.split();
            let sched_ok = Self::trace_eq(&st, 4..st.trace.len(), var.arr("trace"))
                && hex(&st.h) == var.str("h_final")
                && hex(&sid) == var.str("session_id")
                && hex(&a) == var.str("k_i2r")
                && hex(&b) == var.str("k_r2i");
            match sig_ok {
                Err(Error::Unsupported(_)) => {
                    self.check("hs", &format!("{name}-partial"), sched_ok && conf_ok);
                    self.result("hs", &name, sig_skip());
                }
                Err(e) => self.result("hs", &name, Outcome::Fail(format!("{e}"))),
                Ok(s) => self.check("hs", &name, sched_ok && conf_ok && s),
            }

            if var.str("name") == v.get("transport").unwrap().str("variant") {
                let mut tr = Transport::new(b.clone(), a.clone(), sid);
                let mut ti = Transport::new(a, b, sid);
                for (i, rec) in v.get("transport").unwrap().arr("records").iter().enumerate() {
                    let rx = if rec.str("dir") == "i2r" { &mut tr } else { &mut ti };
                    let ok = match rx.open(&uh(rec.str("record"))) {
                        Ok((p, fin)) => p == uh(rec.str("payload")) && fin as u64 == rec.int("final"),
                        Err(_) => false,
                    };
                    self.check("hs", &format!("transport-record-{i}-{}", rec.str("dir")), ok);
                }
            }
        }
        let _ = a_nike;
    }

    // ------------------------------------------------------------------ keys (opt-in, not an official part)

    /// Loads every component private key of the vector keys and checks that it
    /// matches its public key (sign→verify, encaps→decaps).
    fn keys_part(&mut self) {
        for who in ["alice", "bob"] {
            for kind in ["sig", "kem", "nike"] {
                let k = self.key(&format!("{who}.{kind}"));
                for (alg, sk_i) in &k.parts {
                    let pk_i = k.public.component(*alg).unwrap();
                    let name = format!("{who}.{kind}/{}", components::name(*alg));
                    let o = match kind {
                        "sig" => {
                            let c = components::sig(*alg).unwrap();
                            let m = b"U26 key consistency";
                            match c.check_sk(sk_i).and_then(|_| c.sign(sk_i, m)) {
                                Ok(s) => match c.verify(pk_i, m, &s) {
                                    Ok(true) => Outcome::Pass,
                                    Ok(false) => Outcome::Fail("signature with the vector sk does not verify".into()),
                                    Err(e) => from_err(&e),
                                },
                                Err(e) => from_err(&e),
                            }
                        }
                        "kem" => {
                            let c = components::kem(*alg).unwrap();
                            match c.check_sk(sk_i).and_then(|_| c.encaps(pk_i)) {
                                Ok((ct, ss)) => match c.decaps(sk_i, &ct) {
                                    Ok(Some(s2)) if s2 == ss => Outcome::Pass,
                                    Ok(_) => Outcome::Fail("decapsulation mismatch".into()),
                                    Err(e) => from_err(&e),
                                },
                                Err(e) => from_err(&e),
                            }
                        }
                        _ => {
                            let c = components::nike(*alg).unwrap();
                            match c.check_sk(sk_i) {
                                Ok(()) => Outcome::Pass,
                                Err(e) => from_err(&e),
                            }
                        }
                    };
                    self.result("keys", &name, o);
                }
            }
        }
    }
}

/// Runs the checker; returns the process exit code.
pub fn run(dir: &Path, parts: Option<&str>) -> i32 {
    let selected: Vec<String> = match parts {
        Some(p) => p.split(',').map(|s| s.trim().to_string()).collect(),
        None => ALL_PARTS.iter().map(|s| s.to_string()).collect(),
    };
    let mut c = Checker {
        root: dir.to_path_buf(),
        pass: 0,
        fail: 0,
        skip: 0,
        keys: HashMap::new(),
        verbose_time: std::env::var_os("U26_TIMING").is_some(),
    };
    for part in &selected {
        eprintln!("== {part}");
        let t0 = Instant::now();
        match part.as_str() {
            "manifest" => c.manifest(),
            "primitives" => c.primitives(),
            "components" => c.components(),
            "sig" => c.sig(),
            "kem" => c.kem(),
            "enc" => c.enc(),
            "nike" => c.nike(),
            "bundle" => c.bundle(),
            "protect" => c.protect(),
            "hs" => c.hs(),
            "keys" => c.keys_part(),
            other => {
                eprintln!("unknown part {other}");
                return 2;
            }
        }
        eprintln!("   {part}: {:.1} s", t0.elapsed().as_secs_f64());
    }
    println!();
    println!("{} passed, {} failed, {} skipped", c.pass, c.fail, c.skip);
    if c.fail == 0 { 0 } else { 1 }
}
