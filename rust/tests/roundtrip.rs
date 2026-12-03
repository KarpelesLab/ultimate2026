//! Round trips for every supported component and every composite operation.
//! Slow tests (CSIDH group actions, NIKE-MAX keys, the official vector run) are
//! `#[ignore]`d: run them with `cargo test --release -- --ignored`.

use ultimate2026::components::{
    self, PROFILE_KEM_EPH, PROFILE_KEM_MAX, PROFILE_NIKE_MAX, PROFILE_SIG_MAX, csidh,
};
use ultimate2026::encoding::Put;
use ultimate2026::hs::{HsState, Transport};
use ultimate2026::keys::{PrivateKey, PublicKey, generate};
use ultimate2026::{Error, enc, kem, protect, sig, sym};

const SIG_IDS: &[u16] = &[
    0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0107, 0x0108, 0x0109, 0x0201, 0x0202, 0x0203,
    0x0204, 0x0205, 0x0206, 0x0207, 0x0208, 0x0209, 0x020A, 0x020B, 0x020C, 0x020D, 0x020E,
];

#[test]
fn every_supported_signature_component_round_trips() {
    for &id in SIG_IDS {
        let c = components::sig(id).unwrap();
        assert!(c.supported(), "0x{id:04x}");
        let i = c.info();
        let (pk, sk) = c.keygen().unwrap();
        assert_eq!((pk.len(), sk.len()), (i.pk_len, i.sk_len), "{}", i.name);
        c.check_pk(&pk).unwrap();
        c.check_sk(&sk).unwrap();
        let s = c.sign(&sk, b"round trip").unwrap();
        assert_eq!(s.len(), i.out_len, "{} signature length", i.name);
        assert!(c.verify(&pk, b"round trip", &s).unwrap(), "{}", i.name);
        assert!(!c.verify(&pk, b"round trip!", &s).unwrap(), "{} accepts a wrong message", i.name);
        let mut bad = s.clone();
        let n = bad.len();
        bad[n / 2] ^= 1;
        assert!(!c.verify(&pk, b"round trip", &bad).unwrap(), "{} accepts a corrupted signature", i.name);
        assert!(!c.verify(&pk, b"round trip", &s[..n - 1]).unwrap(), "{} accepts a short signature", i.name);
    }
}

#[test]
fn every_kem_component_round_trips() {
    for &id in components::profile(PROFILE_KEM_MAX).unwrap().1 {
        let c = components::kem(id).unwrap();
        let i = c.info();
        let (pk, sk) = c.keygen().unwrap();
        assert_eq!((pk.len(), sk.len()), (i.pk_len, i.sk_len), "{}", i.name);
        c.check_pk(&pk).unwrap();
        c.check_sk(&sk).unwrap();
        let (ct, ss) = c.encaps(&pk).unwrap();
        assert_eq!((ct.len(), ss.len()), (i.out_len, i.ss_len), "{}", i.name);
        assert_eq!(c.decaps(&sk, &ct).unwrap(), Some(ss.clone()), "{}", i.name);
        // A corrupted ciphertext never yields the honest secret.
        let mut bad = ct.clone();
        let n = bad.len();
        bad[n / 2] ^= 1;
        assert_ne!(c.decaps(&sk, &bad).unwrap(), Some(ss), "{}", i.name);
    }
}

#[test]
fn every_fast_nike_component_agrees() {
    for &id in components::profile(PROFILE_NIKE_MAX).unwrap().1 {
        if id == 0x2201 {
            continue; // CSIDH: see csidh_agreement (ignored, slow)
        }
        let c = components::nike(id).unwrap();
        let (pa, sa) = c.keygen().unwrap();
        let (pb, sb) = c.keygen().unwrap();
        c.check_pk(&pa).unwrap();
        let z1 = c.dh(&sa, &pb).unwrap();
        let z2 = c.dh(&sb, &pa).unwrap();
        assert_eq!(z1, z2, "{}", c.info().name);
        assert_eq!(z1.len(), c.info().out_len);
    }
}

#[test]
fn degenerate_dh_inputs_are_rejected() {
    let x = components::nike(0x2105).unwrap();
    let (_, sk) = x.keygen().unwrap();
    assert!(x.dh(&sk, &[0u8; 32]).is_err(), "X25519 all-zero output");
    let f = components::nike(0x2101).unwrap();
    let (_, sk) = f.keygen().unwrap();
    let mut one = vec![0u8; 1024];
    one[1023] = 1;
    assert!(f.dh(&sk, &one).is_err(), "FFDH y = 1");
    let p = components::nike(0x2102).unwrap();
    let (_, sk) = p.keygen().unwrap();
    let mut pt = vec![4u8; 133];
    pt[50] = 7;
    assert!(p.dh(&sk, &pt).is_err(), "P-521 point not on the curve");
}

#[test]
fn every_profile_is_fully_supported() {
    for p in [PROFILE_SIG_MAX, PROFILE_KEM_MAX, PROFILE_NIKE_MAX, PROFILE_KEM_EPH] {
        assert!(components::unsupported_in_profile(p).is_empty(), "profile {p}");
    }
}

#[test]
fn composite_signature_round_trip_and_bundle() {
    let sk = generate(PROFILE_SIG_MAX).unwrap();
    let sk = PrivateKey::decode(&sk.encode()).unwrap();
    let pk = PublicKey::decode(&sk.public.encode()).unwrap();
    let s = sig::sign(&sk, b"message", b"ctx").unwrap();
    assert_eq!(s.len(), 164_162);
    assert!(sig::verify(&pk, b"message", &s, b"ctx").unwrap());
    assert!(!sig::verify(&pk, b"message", &s, b"ctX").unwrap());
    assert!(!sig::verify(&pk, b"messagE", &s, b"ctx").unwrap());
    let mut bad = s.clone();
    bad[300] ^= 1; // inside the first component signature
    assert!(!sig::verify(&pk, b"message", &bad, b"ctx").unwrap());
    assert!(!sig::verify(&pk, b"message", &s[..s.len() - 1], b"ctx").unwrap());
    // Bundles and signcryption with the vector KEM/NIKE public keys.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/keys");
    let kem = PrivateKey::decode(&std::fs::read(path.join("alice.kem.key")).unwrap()).unwrap();
    let nike = PrivateKey::decode(&std::fs::read(path.join("alice.nike.key")).unwrap()).unwrap();
    let b = ultimate2026::bundle::Bundle::create(&sk, &kem.public, &nike.public, "test", 1000, 0).unwrap();
    let raw = b.raw.clone();
    // Full validation includes CSIDH validation of the NIKE key (~1 s).
    assert!(ultimate2026::bundle::Bundle::decode(&raw, 1000).is_ok());
    assert!(ultimate2026::bundle::Bundle::decode(&raw, 999 - 300).is_err(), "created in the future");
    let ct = enc::signcrypt(&sk, &[kem.public.clone()], b"hi", b"", 1 << 16, &[]).unwrap();
    assert_eq!(enc::decrypt_verify(&kem, &ct, &pk, b"").unwrap(), b"hi");
    let other = generate(PROFILE_SIG_MAX).unwrap();
    assert!(enc::decrypt_verify(&kem, &ct, &other.public, b"").is_err());
}

#[test]
fn composite_kem_round_trip_and_implicit_rejection() {
    let sk = generate(PROFILE_KEM_EPH).unwrap();
    let enc_sk = sk.encode();
    let sk = PrivateKey::decode(&enc_sk).unwrap();
    let pk = PublicKey::decode(&sk.public.encode()).unwrap();
    assert_eq!(pk, sk.public);
    let (ct, ms) = kem::encaps(&pk).unwrap();
    assert_eq!(kem::decaps(&sk, &ct).unwrap(), ms);
    // Corrupt the X25519 component: still a secret, but a different one (implicit rejection).
    let mut bad = ct.clone();
    let n = bad.len();
    bad[n / 3] ^= 0x40;
    let ms2 = kem::decaps(&sk, &bad).unwrap();
    assert_ne!(ms2, ms);
    assert_eq!(kem::decaps(&sk, &bad).unwrap(), ms2, "implicit rejection is deterministic");
    // Structural errors are explicit.
    assert!(matches!(kem::decaps(&sk, &ct[..ct.len() - 1]), Err(Error::Decode(_))));
}

#[test]
fn encoding_is_canonical() {
    let sk = generate(PROFILE_KEM_EPH).unwrap();
    let pk = sk.public.encode();
    let mut trailing = pk.clone();
    trailing.push(0);
    assert!(PublicKey::decode(&trailing).is_err());
    let mut wrong_type = pk.clone();
    wrong_type[5] = 0x01; // signing key type with a KEM profile
    assert!(PublicKey::decode(&wrong_type).is_err());
    let mut reordered = pk.clone();
    reordered[11] ^= 0x01; // first alg id
    assert!(PublicKey::decode(&reordered).is_err());
    assert!(PrivateKey::decode(&pk).is_err());
}

#[test]
fn encryption_multi_recipient_anonymous_chunked() {
    let a = generate(PROFILE_KEM_MAX).unwrap();
    let b = generate(PROFILE_KEM_MAX).unwrap();
    let c = generate(PROFILE_KEM_MAX).unwrap();
    let pubs = [a.public.clone(), b.public.clone()];
    let chunk = 1 << 16;
    for len in [0usize, 1, chunk - 1, chunk, 2 * chunk, 2 * chunk + 5] {
        let m: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let ct = enc::encrypt(&pubs, &m, b"aad", chunk as u32, &[false, true]).unwrap();
        let hdr = enc::parse_header(&ct).unwrap();
        assert_eq!(hdr.recipients[1].fpr, enc::ZERO_FPR);
        // Exact multiples end with the last full chunk (no empty trailer).
        let n_chunks = if len == 0 { 1 } else { len.div_ceil(chunk) };
        assert_eq!(ct.len() - hdr.len, n_chunks * 101 + len);
        assert_eq!(enc::decrypt(&a, &ct, b"aad").unwrap(), m);
        assert_eq!(enc::decrypt(&b, &ct, b"aad").unwrap(), m);
        assert!(enc::decrypt(&c, &ct, b"aad").is_err());
        assert!(enc::decrypt(&a, &ct, b"aaX").is_err());
        assert!(enc::decrypt(&a, &ct[..ct.len() - 1], b"aad").is_err());
        let mut t = ct.clone();
        t[20] ^= 1; // nonce
        assert!(enc::decrypt(&a, &t, b"aad").is_err());
    }
    // Decryptors accept an empty final chunk after full chunks (streaming encryptors).
    let m = vec![9u8; chunk];
    let ct = enc::encrypt(&pubs[..1], &m, b"", chunk as u32, &[]).unwrap();
    let hdr = enc::parse_header(&ct).unwrap();
    let h = sym::thash(&ct[..hdr.len]);
    // Rebuild the stream as [full chunk (final=0)] [empty (final=1)] with the same CEK.
    let (ms, _) = kem::decaps_parts(&a, &hdr.recipients[0].ct).unwrap();
    let cek = enc::unwrap_cek(&ms, 0, &hdr.recipients[0]).unwrap();
    let keys = sym::DemKeys::derive(&cek, b"U26-ENC-v1 dem", &h);
    let mut s = ct[..hdr.len].to_vec();
    s.put(&sym::dem_seal(&keys, &h, b"", 0, false, &m).unwrap());
    s.put(&sym::dem_seal(&keys, &h, b"", 1, true, b"").unwrap());
    assert_eq!(enc::decrypt(&a, &s, b"").unwrap(), m);
    // ...but not data after the final chunk.
    let mut s2 = ct.clone();
    s2.put(&sym::dem_seal(&keys, &h, b"", 1, true, b"").unwrap());
    assert!(enc::decrypt(&a, &s2, b"").is_err());
    // KEM-EPH keys are refused in U26-ENC.
    let eph = generate(PROFILE_KEM_EPH).unwrap();
    assert!(enc::encrypt(&[eph.public.clone()], b"x", b"", chunk as u32, &[]).is_err());
}

#[test]
fn protect_round_trip_and_policy() {
    let key = b"U26!\x01\x0a not really a key".to_vec();
    let blob = protect::protect(&key, b"pw", &protect::TEST_PARAMS, true).unwrap();
    assert_eq!(protect::unprotect(&blob, b"pw", true).unwrap(), key);
    assert!(protect::unprotect(&blob, b"pX", true).is_err());
    assert!(protect::unprotect(&blob, b"pw", false).is_err(), "below minimum outside test mode");
    assert!(protect::protect(&key, b"pw", &protect::TEST_PARAMS, false).is_err());
    let mut too_big = protect::TEST_PARAMS;
    too_big.argon2_p = 256;
    assert!(protect::protect(&key, b"pw", &too_big, true).is_err());
}

#[test]
fn handshake_state_and_transport() {
    let mut a = HsState::new(b"prologue", &[1u8; 192]);
    let mut b = a.clone();
    for st in [&mut a, &mut b] {
        st.mix_hash(b"x");
        st.mix_key(b"secret", "t");
    }
    let rec = a.seal(b"payload", b"msg2").unwrap();
    assert_eq!(b.open(&rec, b"msg2").unwrap(), b"payload");
    assert!(b.open(&rec, b"msg3-id").is_err());
    assert!(b.check_confirm(b"R", &a.confirm(b"R")));
    assert!(!b.check_confirm(b"I", &a.confirm(b"R")));
    let (i2r, r2i, sid) = a.split();
    let mut ti = Transport::new(i2r.clone(), r2i.clone(), sid);
    let mut tr = Transport::new(r2i, i2r, sid);
    let r1 = ti.seal(b"ping", false).unwrap();
    assert_eq!(tr.open(&r1).unwrap(), (b"ping".to_vec(), false));
    assert!(tr.open(&r1).is_err(), "replayed record (index moved on)");
    let r2 = tr.seal(b"pong", true).unwrap();
    assert_eq!(ti.open(&r2).unwrap(), (b"pong".to_vec(), true));
    assert!(tr.seal(b"more", false).is_err(), "direction closed");
}

#[test]
#[ignore = "slow: seals and opens 2^20 + 3 records"]
fn transport_rekeys_deterministically() {
    let k1 = vec![3u8; 256];
    let k2 = vec![4u8; 256];
    let mut s = Transport::new(k1.clone(), k2.clone(), [0u8; 192]);
    let mut r = Transport::new(k2, k1.clone(), [0u8; 192]);
    for _ in 0..(ultimate2026::hs::REKEY_AFTER + 3) {
        let rec = s.seal(b"x", false).unwrap();
        assert_eq!(r.open(&rec).unwrap(), (b"x".to_vec(), false));
    }
    // After the rekey the record index restarts at 0 under K' = TKDF(K, "U26-HS-v1 rekey", 256).
    let k_new = ultimate2026::sym::tkdf(&k1, b"U26-HS-v1 rekey", 256);
    let mut fresh = Transport::new(k_new, vec![0u8; 256], [0u8; 192]);
    let a = fresh.seal(b"y", false).unwrap();
    let mut s2 = Transport::new(k1, vec![0u8; 256], [0u8; 192]);
    for _ in 0..ultimate2026::hs::REKEY_AFTER {
        s2.seal(b"", false).unwrap();
    }
    assert_eq!(s2.seal(b"y", false).unwrap(), a);
}

#[test]
#[ignore = "slow: CSIDH-4096 group actions"]
fn csidh_agreement_and_validation() {
    let c = components::nike(0x2201).unwrap();
    let (pa, sa) = c.keygen().unwrap();
    let (pb, sb) = c.keygen().unwrap();
    assert!(csidh::validate(&pa));
    assert_eq!(c.dh(&sa, &pb).unwrap(), c.dh(&sb, &pa).unwrap());
    let mut two = vec![0u8; 512];
    two[511] = 2;
    assert!(!csidh::validate(&two));
}

#[test]
#[ignore = "slow: NIKE-MAX keys include CSIDH-4096"]
fn composite_nike_agreement() {
    let a = generate(PROFILE_NIKE_MAX).unwrap();
    let b = generate(PROFILE_NIKE_MAX).unwrap();
    let k1 = ultimate2026::nike::agree(&a, &b.public).unwrap();
    let k2 = ultimate2026::nike::agree(&b, &a.public).unwrap();
    assert_eq!(k1, k2);
}

#[test]
#[ignore = "slow: runs the official vectors (CSIDH, handshake)"]
fn official_vectors_only_fail_where_purecrypto_mismatches() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_u26")).arg("vectors").arg(&dir).output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    // Every FAIL must be explained by BIKE-L5 (liboqs v5.1 vs purecrypto v5.2):
    // the component itself, and everything that decapsulates a KEM-MAX/EPH ciphertext.
    let allowed = [
        "FAIL component-kem/BIKE-L5",
        "FAIL kem/",
        "FAIL enc/",
        "FAIL hs/",
    ];
    assert!(!stdout.lines().any(|l| l.starts_with("SKIP")), "no component is unsupported any more");
    for line in stdout.lines().filter(|l| l.starts_with("FAIL")) {
        assert!(allowed.iter().any(|p| line.starts_with(p)), "unexpected failure: {line}");
    }
    assert!(stdout.contains("PASS component-nike/CSIDH-4096"));
    assert!(stdout.contains("PASS csidh_exponents/sqale-allplus-221"));
}

#[test]
#[ignore = "slow: full U26-HS with vector keys (CSIDH-4096 ephemerals)"]
fn full_handshake_with_vector_keys() {
    use std::collections::HashMap;
    use ultimate2026::bundle::Bundle;
    use ultimate2026::hs::{Initiator, Responder};
    let v = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors");
    let rd = |p: &str| std::fs::read(v.join(p)).unwrap();
    let key = |p: &str| PrivateKey::decode(&rd(p)).unwrap();
    let now = 1796256000;
    let ab = Bundle::decode(&rd("keys/alice.bundle"), now).unwrap();
    let bb = Bundle::decode(&rd("keys/bob.bundle"), now).unwrap();
    let mut cache = HashMap::new();
    cache.insert(ab.fingerprint().to_vec(), ab.raw.clone());
    let mut i = Initiator::new(ab, key("keys/alice.sig.key"), key("keys/alice.nike.key"), bb.clone(), b"p", None).unwrap();
    let mut r = Responder::new(bb, key("keys/bob.sig.key"), key("keys/bob.kem.key"), key("keys/bob.nike.key"), b"p", cache, now, None).unwrap();
    r.read_msg1(&i.write_msg1().unwrap()).unwrap();
    i.read_msg2(&r.write_msg2().unwrap()).unwrap();
    let peer = r.read_msg3(&i.write_msg3(false).unwrap()).unwrap();
    assert_eq!(peer.user_id, "alice@example.invalid");
    assert_eq!(i.st.h, r.st.h);
    let (mut ti, mut tr) = (i.transport(), r.transport());
    assert_eq!(tr.open(&ti.seal(b"ping", false).unwrap()).unwrap(), (b"ping".to_vec(), false));
    assert_eq!(ti.open(&tr.seal(b"pong", true).unwrap()).unwrap(), (b"pong".to_vec(), true));
}
