//! The `u26` command (docs/cli.md interop contract), plus `u26 vectors`.

use ultimate2026::vectors::{self, json};

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use ultimate2026::bundle::Bundle;
use ultimate2026::components::{PROFILE_KEM_EPH, PROFILE_KEM_MAX, PROFILE_NIKE_MAX, PROFILE_SIG_MAX};
use ultimate2026::encoding::{hex, unhex};
use ultimate2026::hs::{Initiator, Responder};
use ultimate2026::keys::{PrivateKey, PublicKey, fpr, generate};
use ultimate2026::{Error, enc, kem, nike, protect, sig, x509};

const IMPL: &str = "rust";

/// Exit 1 (a cryptographic check failed) or 2 (usage / malformed input).
enum Fail {
    Check(String),
    Usage(String),
    /// Exit 3: a component the operation needs is not available (docs/cli.md).
    Unsupported(String),
}

impl From<Error> for Fail {
    fn from(e: Error) -> Self {
        match e {
            Error::Crypto(_) | Error::Component { .. } => Fail::Check(e.to_string()),
            Error::Unsupported(_) => Fail::Unsupported(e.to_string()),
            _ => Fail::Usage(e.to_string()),
        }
    }
}

impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        Fail::Usage(e.to_string())
    }
}

type R<T> = Result<T, Fail>;

/// Maps any library error to a check failure, except usage-type errors.
fn check<T>(r: ultimate2026::Result<T>) -> R<T> {
    r.map_err(|e| match e {
        Error::Unsupported(_) => Fail::Unsupported(e.to_string()),
        Error::Param(_) => Fail::Usage(e.to_string()),
        e => Fail::Check(e.to_string()),
    })
}

fn usage(msg: &str) -> Fail {
    Fail::Usage(msg.to_string())
}

struct Args {
    pos: Vec<String>,
    opts: HashMap<String, Vec<String>>,
    flags: Vec<String>,
}

const FLAGS: &[&str] = &["--test-params", "--test-mode", "--cached", "--ca", "--pem"];

fn parse_args(raw: &[String]) -> R<Args> {
    let mut a = Args { pos: Vec::new(), opts: HashMap::new(), flags: Vec::new() };
    let mut i = 0;
    while i < raw.len() {
        let s = &raw[i];
        if let Some(name) = s.strip_prefix("--") {
            if FLAGS.contains(&s.as_str()) {
                a.flags.push(s.clone());
            } else if let Some((k, v)) = name.split_once('=') {
                a.opts.entry(format!("--{k}")).or_default().push(v.to_string());
            } else {
                i += 1;
                let v = raw.get(i).ok_or_else(|| usage(&format!("{s} needs a value")))?;
                a.opts.entry(s.clone()).or_default().push(v.clone());
            }
        } else {
            a.pos.push(s.clone());
        }
        i += 1;
    }
    Ok(a)
}

impl Args {
    fn opt(&self, k: &str) -> Option<&str> {
        self.opts.get(k).and_then(|v| v.last()).map(|s| s.as_str())
    }
    fn req(&self, k: &str) -> R<&str> {
        self.opt(k).ok_or_else(|| usage(&format!("missing {k}")))
    }
    fn hex(&self, k: &str) -> R<Vec<u8>> {
        match self.opt(k) {
            None => Ok(Vec::new()),
            Some(h) => unhex(h).map_err(|_| usage(&format!("{k}: bad hex"))),
        }
    }
    fn int(&self, k: &str) -> R<Option<u64>> {
        self.opt(k).map(|s| s.parse::<u64>().map_err(|_| usage(&format!("{k}: not an integer")))).transpose()
    }
    fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
    fn n(&self, n: usize) -> R<()> {
        if self.pos.len() != n {
            return Err(usage(&format!("expected {n} arguments, got {}", self.pos.len())));
        }
        Ok(())
    }
    fn at_least(&self, n: usize) -> R<()> {
        if self.pos.len() < n {
            return Err(usage(&format!("expected at least {n} arguments")));
        }
        Ok(())
    }
}

fn read(p: &str) -> R<Vec<u8>> {
    std::fs::read(p).map_err(|e| usage(&format!("{p}: {e}")))
}

fn write(p: &str, d: &[u8]) -> R<()> {
    std::fs::write(p, d).map_err(|e| usage(&format!("{p}: {e}")))
}

fn out_hex(b: &[u8]) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{}", hex(b));
    let _ = o.flush();
}

/// Reads an object given as raw binary or PEM (docs/x509.md).
fn read_obj(p: &str) -> R<Vec<u8>> {
    ultimate2026::x509::read_object(&read(p)?).map_err(|e| usage(&format!("{p}: {e}")))
}

fn priv_key(p: &str) -> R<PrivateKey> {
    PrivateKey::decode(&read_obj(p)?).map_err(|e| usage(&format!("{p}: {e}")))
}

fn pub_key(p: &str) -> R<PublicKey> {
    PublicKey::decode(&read_obj(p)?).map_err(|e| match e {
        Error::Unsupported(_) => Fail::Unsupported(format!("{p}: {e}")),
        e => usage(&format!("{p}: {e}")),
    })
}

/// Writes DER, or PEM with `--pem`.
fn write_der(a: &Args, p: &str, der: &[u8]) -> R<()> {
    if a.flag("--pem") {
        write(p, ultimate2026::x509::to_pem(der)?.as_bytes())
    } else {
        write(p, der)
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn anon_flags(spec: Option<&str>, n: usize) -> R<Vec<bool>> {
    let mut v = vec![false; n];
    if let Some(s) = spec {
        for x in s.split(',').filter(|x| !x.is_empty()) {
            let i: usize = x.trim().parse().map_err(|_| usage("--anon: bad index"))?;
            if i >= n {
                return Err(usage("--anon index out of range"));
            }
            v[i] = true;
        }
    }
    Ok(v)
}

// ------------------------------------------------------------------ stdio framing

fn send(frame: &[u8]) -> R<()> {
    let mut o = std::io::stdout().lock();
    o.write_all(&(frame.len() as u32).to_be_bytes())?;
    o.write_all(frame)?;
    o.flush()?;
    Ok(())
}

fn recv() -> R<Vec<u8>> {
    let mut i = std::io::stdin().lock();
    let mut h = [0u8; 4];
    i.read_exact(&mut h).map_err(|_| Fail::Check("peer closed the connection".into()))?;
    let n = u32::from_be_bytes(h) as usize;
    if n > 64 << 20 {
        return Err(Fail::Check("frame too large".into()));
    }
    let mut d = vec![0u8; n];
    i.read_exact(&mut d).map_err(|_| Fail::Check("truncated frame".into()))?;
    Ok(d)
}

fn report(path: &str, sid: &[u8], h: &[u8], received: &[u8], peer_uid: Option<&str>) -> R<()> {
    let mut s = format!(
        "{{\"session_id\": {}, \"h\": {}, \"received\": {}",
        json::quote(&hex(sid)),
        json::quote(&hex(h)),
        json::quote(&String::from_utf8_lossy(received))
    );
    if let Some(u) = peer_uid {
        s.push_str(&format!(", \"peer_user_id\": {}", json::quote(u)));
    }
    s.push('}');
    write(path, s.as_bytes())
}

// ------------------------------------------------------------------ commands

fn run(cmd: &str, a: &Args) -> R<()> {
    match cmd {
        "keygen" => {
            a.n(2)?;
            let profile = match a.pos[0].as_str() {
                "sig" => PROFILE_SIG_MAX,
                "kem" => PROFILE_KEM_MAX,
                "nike" => PROFILE_NIKE_MAX,
                "kem-eph" => PROFILE_KEM_EPH,
                _ => return Err(usage("keygen kind must be sig, kem, nike or kem-eph")),
            };
            write(&a.pos[1], &generate(profile)?.encode())
        }
        "pubkey" => {
            a.n(2)?;
            write(&a.pos[1], &priv_key(&a.pos[0])?.public.encode())
        }
        "fingerprint" => {
            a.n(1)?;
            out_hex(&fpr(&read(&a.pos[0])?));
            Ok(())
        }
        "sign" => {
            a.n(3)?;
            let sk = priv_key(&a.pos[0])?;
            let s = sig::sign(&sk, &read(&a.pos[1])?, &a.hex("--ctx")?)?;
            write(&a.pos[2], &s)
        }
        "verify" => {
            a.n(3)?;
            let pk = pub_key(&a.pos[0])?;
            match sig::verify_explain(&pk, &read(&a.pos[1])?, &read(&a.pos[2])?, &a.hex("--ctx")?)? {
                sig::Verdict::Valid => Ok(()),
                sig::Verdict::Invalid(why) => Err(Fail::Check(format!("invalid signature: {why}"))),
            }
        }
        "kem-encaps" => {
            a.n(2)?;
            let (ct, ms) = kem::encaps(&pub_key(&a.pos[0])?)?;
            write(&a.pos[1], &ct)?;
            out_hex(&ms);
            Ok(())
        }
        "kem-decaps" => {
            a.n(2)?;
            let sk = priv_key(&a.pos[0])?;
            let ms = kem::decaps(&sk, &read(&a.pos[1])?).map_err(|e| usage(&e.to_string()))?;
            out_hex(&ms);
            Ok(())
        }
        "encrypt" => {
            a.at_least(3)?;
            let pubs = a.pos[2..].iter().map(|p| pub_key(p)).collect::<R<Vec<_>>>()?;
            let chunk = a.int("--chunk")?.unwrap_or(enc::DEFAULT_CHUNK as u64);
            let chunk = u32::try_from(chunk).map_err(|_| usage("--chunk too large"))?;
            let anon = anon_flags(a.opt("--anon"), pubs.len())?;
            let c = enc::encrypt(&pubs, &read(&a.pos[1])?, &a.hex("--aad")?, chunk, &anon)?;
            write(&a.pos[0], &c)
        }
        "decrypt" => {
            a.n(3)?;
            let sk = priv_key(&a.pos[0])?;
            let pt = check(enc::decrypt(&sk, &read(&a.pos[1])?, &a.hex("--aad")?))?;
            write(&a.pos[2], &pt)
        }
        "signcrypt" => {
            a.at_least(4)?;
            let sender = priv_key(&a.pos[0])?;
            let pubs = a.pos[3..].iter().map(|p| pub_key(p)).collect::<R<Vec<_>>>()?;
            let anon = anon_flags(a.opt("--anon"), pubs.len())?;
            let c = enc::signcrypt(&sender, &pubs, &read(&a.pos[2])?, &a.hex("--aad")?, enc::DEFAULT_CHUNK, &anon)?;
            write(&a.pos[1], &c)
        }
        "decrypt-verify" => {
            a.n(4)?;
            let sk = priv_key(&a.pos[0])?;
            let sender = pub_key(&a.pos[1])?;
            let pt = check(enc::decrypt_verify(&sk, &read(&a.pos[2])?, &sender, &a.hex("--aad")?))?;
            write(&a.pos[3], &pt)
        }
        "nike" => {
            a.n(2)?;
            let sk = priv_key(&a.pos[0])?;
            // An unparsable or invalid peer key exits 2; a component error exits 1.
            let peer = pub_key(&a.pos[1])?;
            let (k, _) = check(nike::agree_parts(&sk, &peer, false))?;
            out_hex(&k);
            Ok(())
        }
        "bundle-create" => {
            a.n(5)?;
            let sk = priv_key(&a.pos[0])?;
            let b = Bundle::create(
                &sk,
                &pub_key(&a.pos[1])?,
                &pub_key(&a.pos[2])?,
                &a.pos[3],
                a.int("--created")?.unwrap_or_else(now),
                a.int("--expires")?.unwrap_or(0),
            )?;
            write(&a.pos[4], &b.raw)
        }
        "bundle-verify" => {
            a.n(1)?;
            let b = check(Bundle::decode(&read(&a.pos[0])?, a.int("--now")?.unwrap_or_else(now)))?;
            out_hex(&b.fingerprint());
            Ok(())
        }
        "protect" => {
            a.n(2)?;
            a.req("--pass")?;
            let test = a.flag("--test-params");
            let params = if test { protect::TEST_PARAMS } else { protect::MIN_PARAMS };
            let blob = protect::protect(&read(&a.pos[0])?, &a.hex("--pass")?, &params, test)?;
            write(&a.pos[1], &blob)
        }
        "unprotect" => {
            a.n(2)?;
            a.req("--pass")?;
            let pt = check(protect::unprotect(&read(&a.pos[0])?, &a.hex("--pass")?, a.flag("--test-mode")))?;
            write(&a.pos[1], &pt)
        }
        "hs-initiate" => {
            let t = a.int("--now")?.unwrap_or_else(now);
            let own = check(Bundle::decode(&read(a.req("--bundle")?)?, t))?;
            let peer = check(Bundle::decode(&read(a.req("--peer-bundle")?)?, t))?;
            let report_path = a.req("--report")?.to_string();
            let mut i = Initiator::new(
                own,
                priv_key(a.req("--sig-key")?)?,
                priv_key(a.req("--nike-key")?)?,
                peer,
                &a.hex("--prologue")?,
                None,
            )?;
            send(&check(i.write_msg1())?)?;
            check(i.read_msg2(&recv()?))?;
            send(&check(i.write_msg3(!a.flag("--cached")))?)?;
            let mut t = i.transport();
            send(&check(t.seal(format!("ping from {IMPL}").as_bytes(), false))?)?;
            let (reply, fin) = check(t.open(&recv()?))?;
            if !fin {
                return Err(Fail::Check("expected a final reply record".into()));
            }
            send(&check(t.seal(b"", true))?)?;
            let (_, _, sid) = i.st.split();
            report(&report_path, &sid, &i.st.h, &reply, None)
        }
        "hs-respond" => {
            let t = a.int("--now")?.unwrap_or_else(now);
            let own = check(Bundle::decode(&read(a.req("--bundle")?)?, t))?;
            let mut cache = HashMap::new();
            for kb in a.opts.get("--known-bundle").cloned().unwrap_or_default() {
                let b = check(Bundle::decode(&read(&kb)?, t))?;
                cache.insert(b.fingerprint().to_vec(), b.raw.clone());
            }
            let report_path = a.req("--report")?.to_string();
            let mut r = Responder::new(
                own,
                priv_key(a.req("--sig-key")?)?,
                priv_key(a.req("--kem-key")?)?,
                priv_key(a.req("--nike-key")?)?,
                &a.hex("--prologue")?,
                cache,
                t,
                None,
            )?;
            check(r.read_msg1(&recv()?))?;
            send(&check(r.write_msg2())?)?;
            let peer = check(r.read_msg3(&recv()?))?;
            let mut tr = r.transport();
            let (ping, fin) = check(tr.open(&recv()?))?;
            if fin {
                return Err(Fail::Check("ping must not be final".into()));
            }
            send(&check(tr.seal(format!("pong from {IMPL}").as_bytes(), true))?)?;
            let (last, fin) = check(tr.open(&recv()?))?;
            if !fin || !last.is_empty() {
                return Err(Fail::Check("expected the initiator's empty final record".into()));
            }
            let (_, _, sid) = r.st.split();
            report(&report_path, &sid, &r.st.h, &ping, Some(&peer.user_id))
        }
        "x509-selfsign" => {
            a.n(3)?;
            let sk = priv_key(&a.pos[0])?;
            let days = a.int("--days")?.unwrap_or(365) as u32;
            let c = x509::self_signed(&sk, &a.pos[1], days, a.flag("--ca"), a.int("--now")?.unwrap_or_else(now))?;
            write_der(a, &a.pos[2], &c)
        }
        "x509-issue" => {
            a.n(5)?;
            let ca_key = priv_key(&a.pos[0])?;
            let ca = read_obj(&a.pos[1])?;
            let pk = pub_key(&a.pos[2])?;
            let san: Vec<String> =
                a.opt("--san").map(|s| s.split(',').filter(|x| !x.is_empty()).map(String::from).collect()).unwrap_or_default();
            let days = a.int("--days")?.unwrap_or(365) as u32;
            let c = x509::issue(&ca_key, &ca, &pk, &a.pos[3], days, a.flag("--ca"), &san, a.int("--now")?.unwrap_or_else(now))?;
            write_der(a, &a.pos[4], &c)
        }
        "csr-create" => {
            a.n(3)?;
            let k = priv_key(&a.pos[0])?;
            let signer = match a.opt("--signing-key") {
                Some(p) => Some(priv_key(p)?),
                None => None,
            };
            let c = x509::csr_create(&k, signer.as_ref(), &a.pos[1])?;
            write_der(a, &a.pos[2], &c)
        }
        "x509-from-csr" => {
            a.n(4)?;
            let ca_key = priv_key(&a.pos[0])?;
            let ca = read_obj(&a.pos[1])?;
            let csr = read_obj(&a.pos[2])?;
            let days = a.int("--days")?.unwrap_or(365) as u32;
            let c = x509::issue_from_csr(&ca_key, &ca, &csr, days, a.int("--now")?.unwrap_or_else(now))?;
            write_der(a, &a.pos[3], &c)
        }
        "x509-show" => {
            a.n(1)?;
            let j = x509::parse_json(&read(&a.pos[0])?).map_err(|e| usage(&e.to_string()))?;
            println!("{j}");
            Ok(())
        }
        "x509-verify" => {
            a.n(1)?;
            let obj = read(&a.pos[0])?;
            let issuer = match a.opt("--issuer") {
                Some(p) => Some(read(p)?),
                None => None,
            };
            let v = check(x509::verify(&obj, issuer.as_deref(), a.int("--now")?.unwrap_or_else(now)))?;
            if !v.valid {
                return Err(Fail::Check(v.reason));
            }
            eprintln!("u26: valid");
            Ok(())
        }
        "pem" => {
            a.n(2)?;
            let data = read(&a.pos[0])?;
            if data.trim_ascii_start().starts_with(b"-----BEGIN ") {
                write(&a.pos[1], &x509::read_object(&data).map_err(|e| usage(&e.to_string()))?)
            } else {
                let text = match a.opt("--label") {
                    Some(l) => x509::pem_encode(l, &data),
                    None => x509::to_pem(&data).map_err(|e| usage(&e.to_string()))?,
                };
                write(&a.pos[1], text.as_bytes())
            }
        }
        "components" => {
            for id in ultimate2026::components::all_ids() {
                println!(
                    "0x{id:04x} {:<30} {}",
                    ultimate2026::components::name(id),
                    if ultimate2026::components::is_supported(id) { "supported" } else { "UNSUPPORTED" }
                );
            }
            Ok(())
        }
        _ => Err(usage(&format!("unknown command {cmd}"))),
    }
}

/// Options each command accepts (docs/cli.md); anything else exits 2.
fn check_options(cmd: &str, a: &Args) -> R<()> {
    let allowed: &[&str] = match cmd {
        "sign" | "verify" => &["--ctx"],
        "encrypt" => &["--aad", "--anon", "--chunk"],
        "signcrypt" => &["--aad", "--anon"],
        "decrypt" | "decrypt-verify" => &["--aad"],
        "bundle-create" => &["--created", "--expires"],
        "bundle-verify" => &["--now"],
        "protect" => &["--pass", "--test-params"],
        "unprotect" => &["--pass", "--test-mode"],
        "hs-initiate" => &["--bundle", "--sig-key", "--nike-key", "--peer-bundle", "--prologue", "--cached", "--now", "--report"],
        "x509-selfsign" => &["--days", "--ca", "--now", "--pem"],
        "x509-issue" => &["--days", "--ca", "--san", "--now", "--pem"],
        "csr-create" => &["--signing-key", "--pem"],
        "x509-from-csr" => &["--days", "--now", "--pem"],
        "x509-verify" => &["--issuer", "--now"],
        "pem" => &["--label"],
        "hs-respond" => &["--bundle", "--sig-key", "--kem-key", "--nike-key", "--known-bundle", "--prologue", "--now", "--report"],
        _ => &[],
    };
    for k in a.opts.keys().chain(a.flags.iter()) {
        if !allowed.contains(&k.as_str()) {
            return Err(usage(&format!("unknown option {k} for {cmd}")));
        }
    }
    Ok(())
}

const HELP: &str = "usage: u26 <command> ... (see docs/cli.md)
  keygen <sig|kem|nike|kem-eph> <out.key>     pubkey <in.key> <out.pub>     fingerprint <file>
  sign <key> <msg> <out.sig> [--ctx HEX]      verify <pub> <msg> <sig> [--ctx HEX]
  kem-encaps <pub> <out.ct>                    kem-decaps <key> <ct>
  encrypt <out> <msg> <pub>... [--aad HEX] [--anon I,J] [--chunk N]
  decrypt <key> <in> <out> [--aad HEX]
  signcrypt <sender.key> <out> <msg> <pub>... [--aad HEX] [--anon I,J]
  decrypt-verify <key> <sender.pub> <in> <out> [--aad HEX]
  nike <key> <peer.pub>
  bundle-create <sig.key> <kem.pub> <nike.pub> <user-id> <out> [--created T] [--expires T]
  bundle-verify <bundle> [--now T]
  protect <in> <out> --pass HEX [--test-params]      unprotect <in> <out> --pass HEX [--test-mode]
  hs-initiate --bundle B --sig-key K --nike-key K --peer-bundle B [--prologue HEX] [--cached] [--now T] --report OUT
  hs-respond --bundle B --sig-key K --kem-key K --nike-key K [--known-bundle B]... [--prologue HEX] [--now T] --report OUT
  vectors <dir> [part,part,...]                components
  x509-selfsign <sig.key> <subject> <out> [--days N] [--ca] [--now T] [--pem]
  x509-issue <ca.key> <ca.crt> <subject.pub> <subject> <out> [--days N] [--ca] [--san a,b] [--now T] [--pem]
  csr-create <key> <subject> <out> [--signing-key sig.key] [--pem]
  x509-from-csr <ca.key> <ca.crt> <csr> <out> [--days N] [--now T] [--pem]
  x509-show <cert|csr|crl>                    x509-verify <cert|csr|crl> [--issuer crt] [--now T]
  pem <in> <out> [--label L]                  (binary → PEM by object type, PEM → binary)";

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = argv.first().cloned() else {
        eprintln!("{HELP}");
        return ExitCode::from(2);
    };
    if cmd == "-h" || cmd == "--help" || cmd == "help" {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if cmd == "vectors" {
        let Some(dir) = argv.get(1) else {
            eprintln!("usage: u26 vectors <dir> [parts]");
            return ExitCode::from(2);
        };
        struct Dir<'a>(&'a Path);
        impl vectors::Files for Dir<'_> {
            fn read(&self, rel: &str) -> Vec<u8> {
                std::fs::read(self.0.join(rel)).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
            }
        }
        let t0 = std::time::Instant::now();
        let code = vectors::run(
            &Dir(Path::new(dir)),
            argv.get(2).map(|s| s.as_str()),
            &mut |l| println!("{l}"),
            &mut |l| eprintln!("{l} ({:.1} s)", t0.elapsed().as_secs_f64()),
        );
        return ExitCode::from(code as u8);
    }
    let res = parse_args(&argv[1..]).and_then(|a| {
        check_options(&cmd, &a)?;
        run(&cmd, &a)
    });
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Check(m)) => {
            eprintln!("u26: {m}");
            ExitCode::from(1)
        }
        Err(Fail::Unsupported(m)) => {
            eprintln!("u26: {m}");
            ExitCode::from(3)
        }
        Err(Fail::Usage(m)) => {
            eprintln!("u26: {m}");
            ExitCode::from(2)
        }
    }
}
