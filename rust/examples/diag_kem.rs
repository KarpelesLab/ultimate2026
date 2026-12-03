//! Diagnostic: decapsulate the kem.json vector, substitute the BIKE-L5 shared
//! secret given on the command line (from liboqs), and recombine.
use ultimate2026::encoding::{Reader, hex, unhex};
fn main() {
    let bike_ss = unhex(&std::env::args().nth(1).expect("bike ss hex")).unwrap();
    let sk = ultimate2026::keys::PrivateKey::decode(&std::fs::read("../vectors/keys/alice.kem.key").unwrap()).unwrap();
    let ct = std::fs::read("../vectors/data/kem-alice.ct").unwrap();
    let mut r = Reader::new(&ct);
    let parts = ultimate2026::kem::parse_ct(&mut r, sk.profile()).unwrap();
    let (_, mut items) = ultimate2026::kem::decaps_parts(&sk, &parts).unwrap();
    for it in items.iter_mut() {
        if it.0 == 0x1206 {
            println!("rust BIKE ss {}", hex(&it.2));
            it.2 = bike_ss.clone();
        }
    }
    println!("ms {}", hex(&ultimate2026::kem::combine(sk.profile(), &sk.public.fingerprint(), &items)));
}
