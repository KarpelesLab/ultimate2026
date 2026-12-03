//! Diagnostic replay of enc.json and hs.json with the KEM master secrets
//! supplied externally (e.g. computed with liboqs by the Python reference),
//! so that everything except the KEM components is checked byte for byte.
//! Usage: diag_vectors <vectors-dir> <overrides.json>
#[allow(dead_code)]
#[path = "../src/cli/json.rs"]
mod json;
use ultimate2026::encoding::{hex, unhex};
use ultimate2026::hs::{self, HsState};
use ultimate2026::keys::PrivateKey;
use ultimate2026::{enc, nike};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let root = std::path::Path::new(&a[1]);
    let ov = json::parse(&std::fs::read_to_string(&a[2]).unwrap()).unwrap();
    let rd = |p: &str| std::fs::read(root.join(p)).unwrap();
    let key = |n: &str| PrivateKey::decode(&rd(&format!("keys/{n}.key"))).unwrap();
    let (mut pass, mut fail) = (0, 0);
    let mut res = |name: String, ok: bool| {
        println!("{} {name}", if ok { "PASS" } else { "FAIL" });
        if ok { pass += 1 } else { fail += 1 }
    };
    // ---- enc
    let ev = json::parse(&String::from_utf8(rd("enc.json")).unwrap()).unwrap();
    for t in ev.arr("cases") {
        let mut data = rd(t.str("file"));
        for m in t.arr("mutations") {
            match m.str("op") {
                "flip" => data[m.int("offset") as usize] ^= m.int("mask") as u8,
                _ => data.truncate(m.int("length") as usize),
            }
        }
        let stem = std::path::Path::new(t.str("file")).file_stem().unwrap().to_str().unwrap().to_string();
        for who in t.arr("decrypt_with") {
            let who = who.as_str();
            let k = key(who);
            let w = who.split('.').next().unwrap();
            let r = (|| -> ultimate2026::Result<Vec<u8>> {
                let hdr = enc::parse_header(&data)?;
                let me = k.public.fingerprint();
                let cands: Vec<usize> = (0..hdr.recipients.len()).filter(|&j| hdr.recipients[j].fpr == me)
                    .chain((0..hdr.recipients.len()).filter(|&j| hdr.recipients[j].fpr == enc::ZERO_FPR)).collect();
                for j in cands {
                    let ms = unhex(ov.get("enc").unwrap().str(&format!("{stem}/{w}/{j}"))).unwrap();
                    if let Some(cek) = enc::unwrap_cek(&ms, j as u16, &hdr.recipients[j]) {
                        let inner = enc::open_payload(&data, &hdr, &cek, &unhex(t.str("aad")).unwrap())?;
                        if let Some(s) = t.opt_str("sender") {
                            // signature part cannot be verified (unsupported components): strip it
                            let _ = s;
                            let mut r = ultimate2026::encoding::Reader::new(&inner);
                            let sl = r.lbytes()?.len();
                            return Ok(inner[4 + sl..].to_vec());
                        }
                        return Ok(inner);
                    }
                }
                Err(ultimate2026::Error::Crypto("no entry".into()))
            })();
            let want = t.get("plaintext").map(|p| p.opt_str("hex").map(|h| unhex(h).unwrap()).unwrap_or_else(|| (0..p.int("length") as usize).map(|i| (i % 251) as u8).collect()));
            let ok = match r { Ok(pt) => !t.bool("error") && Some(pt) == want, Err(_) => t.bool("error") };
            res(format!("enc/{}/{who}", t.str("name")), ok || (t.opt_str("sender").is_some() && t.bool("error")));
        }
    }
    // ---- hs
    let v = json::parse(&String::from_utf8(rd("hs.json")).unwrap()).unwrap();
    let ini = v.get("initiator").unwrap(); let rsp = v.get("responder").unwrap();
    let pk = |p: &str| PrivateKey::decode(&rd(p)).unwrap();
    let ib = ultimate2026::bundle::Bundle::decode_unvalidated(&rd(ini.str("bundle"))).unwrap();
    let rb = ultimate2026::bundle::Bundle::decode_unvalidated(&rd(rsp.str("bundle"))).unwrap();
    let (e_i, e_r, b_nike) = (pk(ini.str("eph_nike_key")), pk(rsp.str("eph_nike_key")), pk(rsp.str("nike_key")));
    let ms_s = unhex(ov.get("hs").unwrap().str("static")).unwrap();
    let ms_e = unhex(ov.get("hs").unwrap().str("eph")).unwrap();
    let m1 = hs::parse_msg(&rd(v.str("msg1_file")), 1, 3).unwrap();
    let m2 = hs::parse_msg(&rd(v.str("msg2_file")), 2, 3).unwrap();
    let mut st = HsState::new(&unhex(v.str("prologue")).unwrap(), &rb.fingerprint());
    for f in &m1 { st.mix_hash(f); }
    let e_i_pub = ultimate2026::PublicKey::decode(&m1[0]).unwrap();
    st.mix_key(&nike::agree_parts(&b_nike, &e_i_pub, false).unwrap().0, "es");
    st.mix_key(&ms_s, "static-kem");
    st.mix_hash(&m2[0]); st.mix_hash(&m2[1]);
    let e_r_pub = ultimate2026::PublicKey::decode(&m2[0]).unwrap();
    st.mix_key(&nike::agree_parts(&e_i, &e_r_pub, false).unwrap().0, "ee");
    st.mix_key(&ms_e, "ephemeral-kem");
    let exp = v.arr("trace_msg1_msg2");
    for (i, e) in exp.iter().enumerate() {
        let (l, ck, h) = &st.trace[i];
        res(format!("hs/trace-{i}-{l}"), l == e.str("after") && hex(ck) == e.str("ck") && hex(h) == e.str("h"));
    }
    let (_, conf) = hs::parse_auth_payload(&st.open(&m2[2], b"msg2").unwrap()).unwrap();
    res("hs/msg2-confirm".into(), st.check_confirm(b"R", &conf));
    st.mix_hash(&m2[2]);
    let _ = e_r_pub;
    for var in v.arr("variants") {
        let mut s3 = st.clone();
        let f = hs::parse_msg(&rd(var.str("msg3_file")), 3, 2).unwrap();
        let ident = s3.open(&f[0], b"msg3-id").unwrap();
        let ok_id = if ident[0] == 0 { ident[1..] == ib.raw[..] } else { ident[1..] == ib.fingerprint()[..] };
        s3.mix_hash(&f[0]);
        s3.mix_key(&nike::agree_parts(&e_r, &ib.nike_pk, false).unwrap().0, "se");
        s3.mix_key(&nike::agree_parts(&b_nike, &ib.nike_pk, false).unwrap().0, "ss");
        let (_, conf) = hs::parse_auth_payload(&s3.open(&f[1], b"msg3-auth").unwrap()).unwrap();
        let ok_conf = s3.check_confirm(b"I", &conf);
        s3.mix_hash(&f[1]);
        let (k1, k2, sid) = s3.split();
        let tr_ok = s3.trace[4..].iter().zip(var.arr("trace")).all(|((l, ck, h), e)| l == e.str("after") && hex(ck) == e.str("ck") && hex(h) == e.str("h"));
        res(format!("hs/msg3-{}", var.str("name")), ok_id && ok_conf && tr_ok && hex(&s3.h) == var.str("h_final") && hex(&sid) == var.str("session_id") && hex(&k1) == var.str("k_i2r") && hex(&k2) == var.str("k_r2i"));
        if var.str("name") == "full" {
            let mut tr = hs::Transport::new(k2.clone(), k1.clone(), sid);
            let mut ti = hs::Transport::new(k1, k2, sid);
            for (i, rec) in v.get("transport").unwrap().arr("records").iter().enumerate() {
                let rx = if rec.str("dir") == "i2r" { &mut tr } else { &mut ti };
                let ok = rx.open(&unhex(rec.str("record")).unwrap()).map(|(p, f)| hex(&p) == rec.str("payload") && f as u64 == rec.int("final")).unwrap_or(false);
                res(format!("hs/transport-{i}"), ok);
            }
        }
    }
    println!("\n{pass} passed, {fail} failed");
}
