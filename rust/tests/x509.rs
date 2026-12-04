//! docs/x509.md: U26 certificates, CSRs, PEM; parsing and verifying ordinary certificates.

use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use ultimate2026::components::{PROFILE_KEM_EPH, PROFILE_SIG_MAX};
use ultimate2026::keys::{PrivateKey, generate};
use ultimate2026::rng::Rng;
use ultimate2026::vectors::json;
use ultimate2026::x509;

const NOW: u64 = 1796256000;

fn vector_key(name: &str) -> PrivateKey {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/keys").join(name);
    PrivateKey::decode(&std::fs::read(p).unwrap()).unwrap()
}

#[test]
fn oid_encoding_round_trips_big_arcs() {
    let body = x509::oid_sig_max();
    assert_eq!(x509::oid_to_string(&body), "1.3.6.1.4.1.67969.5.2.1");
    assert_eq!(x509::oid_to_string(&x509::oid_body(&[1, 2, 840, 113549, 1, 1, 11])), "1.2.840.113549.1.1.11");
    assert_eq!(x509::oid_sig_max(), [0x2b, 6, 1, 4, 1, 0x84, 0x93, 0x01, 5, 2, 1]);
    let uuid_arc = x509::oid_body(&[2, 25, 332549669295168493833769873238809946114, 1]);
    assert_eq!(x509::oid_to_string(&uuid_arc), "2.25.332549669295168493833769873238809946114.1");
    assert_eq!(x509::oid_name("1.3.6.1.4.1.67969.5.2.10"), Some("id-u26-at-signing-key"));
}

#[test]
fn names_round_trip() {
    let n = x509::encode_name("CN=U26 Test CA, O=Example\\, Inc., C=FR").unwrap();
    assert_eq!(x509::name_to_string(&n).unwrap(), "CN=U26 Test CA,O=Example\\, Inc.,C=FR");
    assert!(x509::encode_name("XX=1").is_err());
}

#[test]
fn u26_ca_csr_issue_verify_chain() {
    let ca_key = vector_key("alice.sig.key");
    let ca = x509::self_signed(&ca_key, "CN=U26 Root,O=Example", 3650, true, NOW).unwrap();
    let v = x509::verify(&ca, None, NOW + 10).unwrap();
    assert!(v.valid, "{}", v.reason);
    let info = json::parse(&x509::parse_json(&ca).unwrap()).unwrap();
    assert_eq!(info.str("kind"), "certificate");
    assert_eq!(info.str("subject"), "CN=U26 Root,O=Example");
    assert_eq!(info.get("publicKey").unwrap().get("u26").unwrap().str("profileName"), "U26-SIG-MAX");
    assert_eq!(info.get("signatureAlgorithm").unwrap().str("name"), "id-u26-sig-max");

    // KEM leaf through a CSR signed by the subject's signing key.
    let kem = vector_key("bob.kem.key");
    let bob_sig = vector_key("bob.sig.key");
    let csr = x509::csr_create(&kem, Some(&bob_sig), "CN=bob,O=Example").unwrap();
    let cv = x509::verify(&csr, None, NOW).unwrap();
    assert!(cv.valid, "{}", cv.reason);
    let cj = json::parse(&x509::parse_json(&csr).unwrap()).unwrap();
    assert_eq!(cj.str("kind"), "csr");
    assert_eq!(cj.arr("attributes")[0].str("name"), "id-u26-at-signing-key");

    let leaf = x509::issue_from_csr(&ca_key, &ca, &csr, 365, NOW).unwrap();
    let lv = x509::verify(&leaf, Some(&ca), NOW + 100).unwrap();
    assert!(lv.valid, "{}", lv.reason);
    let lj = json::parse(&x509::parse_json(&leaf).unwrap()).unwrap();
    assert_eq!(lj.str("issuer"), "CN=U26 Root,O=Example");
    let ku = lj.arr("extensions").iter().find(|e| e.str("name") == "keyUsage").unwrap();
    assert_eq!(ku.arr("value").iter().map(|x| x.as_str()).collect::<Vec<_>>(), vec!["keyEncipherment"]);

    // Failures.
    assert_eq!(x509::verify(&leaf, Some(&ca), NOW + 400 * 86400).unwrap().reason, "expired");
    assert_eq!(x509::verify(&leaf, None, NOW + 100).unwrap().reason, "issuer name mismatch");
    let mut tampered = leaf.clone();
    let pos = tampered.windows(3).position(|w| w == b"bob").unwrap();
    tampered[pos] = b'B';
    let tv = x509::verify(&tampered, Some(&ca), NOW + 100).unwrap();
    assert!(!tv.valid && tv.reason.starts_with("signature invalid"), "{}", tv.reason);
    // A leaf cannot issue.
    let fake = x509::verify(&leaf, Some(&leaf), NOW).unwrap();
    assert!(!fake.valid);
    // CA certificates must hold signing keys; a KEM key cannot be a CA.
    assert!(x509::issue(&ca_key, &ca, &kem.public, "CN=x", 1, true, &[], NOW).is_err());
    // A CSR with a tampered subject fails.
    let mut bad_csr = csr.clone();
    let pos = bad_csr.windows(3).position(|w| w == b"bob").unwrap();
    bad_csr[pos] = b'B';
    assert!(x509::issue_from_csr(&ca_key, &ca, &bad_csr, 10, NOW).is_err());
    // Issuing with a key that does not match the CA certificate fails.
    assert!(x509::issue(&bob_sig, &ca, &kem.public, "CN=x", 1, false, &[], NOW).is_err());
}

#[test]
fn san_and_direct_issue() {
    let ca_key = vector_key("alice.sig.key");
    let ca = x509::self_signed(&ca_key, "CN=Root", 10, true, NOW).unwrap();
    let nike = vector_key("bob.nike.key");
    let san = vec!["example.org".to_string(), "a@example.org".into(), "192.0.2.1".into(), "https://x.test/".into()];
    let c = x509::issue(&ca_key, &ca, &nike.public, "CN=nike", 30, false, &san, NOW).unwrap();
    assert!(x509::verify(&c, Some(&ca), NOW).unwrap().valid);
    let j = json::parse(&x509::parse_json(&c).unwrap()).unwrap();
    let s = j.arr("extensions").iter().find(|e| e.str("name") == "subjectAltName").unwrap();
    let v: Vec<&str> = s.arr("value").iter().map(|x| x.as_str()).collect();
    assert_eq!(v, ["DNS:example.org", "email:a@example.org", "IP:192.0.2.1", "URI:https://x.test/"]);
}

#[test]
fn pem_labels_and_raw_input() {
    let k = vector_key("alice.nike.key");
    let pem = x509::to_pem(&k.public.encode()).unwrap();
    assert!(pem.starts_with("-----BEGIN U26 PUBLIC KEY-----"));
    assert_eq!(x509::read_object(pem.as_bytes()).unwrap(), k.public.encode());
    assert_eq!(x509::read_object(&k.public.encode()).unwrap(), k.public.encode());
    // Label and header must agree.
    let wrong = x509::pem_encode("U26 PRIVATE KEY", &k.public.encode());
    assert!(x509::read_object(wrong.as_bytes()).is_err());
    let two = format!("{pem}{}", x509::to_pem(&k.encode()).unwrap());
    let blocks = x509::pem_decode(&two).unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[1].0, "U26 PRIVATE KEY");
    let eph = generate(PROFILE_KEM_EPH).unwrap();
    assert_eq!(x509::label_for(&eph.public.encode()).unwrap(), "U26 PUBLIC KEY");
    let _ = PROFILE_SIG_MAX;
}

#[test]
fn standard_ecdsa_certificate_parses_and_verifies() {
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut Rng);
    let signer = CertSigner::Ecdsa(&key);
    let name = DistinguishedName::common_name("example.com").with_organization("Example");
    let validity = Validity::new(Time::from_unix(NOW - 10), Time::from_unix(NOW + 86400));
    let cert = Certificate::self_signed_general(&signer, &name, &validity, 7, true, &["example.com"]).unwrap();
    let der = cert.to_der().to_vec();
    let j = json::parse(&x509::parse_json(&der).unwrap()).unwrap();
    assert_eq!(j.str("kind"), "certificate");
    assert_eq!(j.get("publicKey").unwrap().str("curve"), "prime256v1");
    assert_eq!(j.get("signatureAlgorithm").unwrap().str("name"), "ecdsa-with-SHA256");
    let v = x509::verify(&der, None, NOW).unwrap();
    assert!(v.valid, "{}", v.reason);
    // PEM input works too.
    let v = x509::verify(cert.to_pem().as_bytes(), None, NOW).unwrap();
    assert!(v.valid, "{}", v.reason);
    let mut bad = der.clone();
    let n = bad.len();
    bad[n - 5] ^= 1;
    assert!(!x509::verify(&bad, None, NOW).unwrap().valid);
}
