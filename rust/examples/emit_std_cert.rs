//! Prints a self-signed ECDSA P-256 certificate made with purecrypto (test fixture).
use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use purecrypto::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
fn main() {
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut ultimate2026::rng::Rng);
    let name = DistinguishedName::common_name("purecrypto test").with_organization("Example");
    let v = Validity::new(Time::from_unix(1_700_000_000), Time::from_unix(4_000_000_000));
    let c = Certificate::self_signed_general(&CertSigner::Ecdsa(&key), &name, &v, 42, true, &["example.com"]).unwrap();
    print!("{}", c.to_pem());
}
