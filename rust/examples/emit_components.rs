//! Emits component signatures / ciphertexts made by this implementation with the
//! vector keys, for verification by another implementation (reverse interop).
use ultimate2026::encoding::hex;
fn main() {
    let root = std::env::args().nth(1).unwrap();
    let key = |n: &str| ultimate2026::keys::PrivateKey::decode(&std::fs::read(format!("{root}/keys/{n}.key")).unwrap()).unwrap();
    let (s, k) = (key("alice.sig"), key("alice.kem"));
    let msg = b"U26 reverse interop message";
    let mut out = String::from("{\"msg\": \"") + &hex(msg) + "\", \"sig\": [";
    let mut first = true;
    for (a, sk) in &s.parts {
        let c = ultimate2026::components::sig(*a).unwrap();
        if !c.supported() { continue; }
        let sg = c.sign(sk, msg).unwrap();
        if !first { out.push(','); } first = false;
        out += &format!("{{\"alg\": {a}, \"sig\": \"{}\"}}", hex(&sg));
    }
    out += "], \"kem\": [";
    first = true;
    for (a, pk) in &k.public.parts {
        let c = ultimate2026::components::kem(*a).unwrap();
        let (ct, ss) = c.encaps(pk).unwrap();
        if !first { out.push(','); } first = false;
        out += &format!("{{\"alg\": {a}, \"ct\": \"{}\", \"ss\": \"{}\"}}", hex(&ct), hex(&ss));
    }
    out += "]}";
    println!("{out}");
}
