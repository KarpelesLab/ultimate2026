//! Emits freshly generated component key pairs (for reverse interop of key formats).
use ultimate2026::encoding::hex;
fn main() {
    let mut out = String::from("{\"sig\": [");
    let mut first = true;
    for a in [0x0101u16,0x0102,0x0103,0x0104,0x0105,0x0106,0x0107,0x0108,0x0109,0x0201,0x0202,0x0203,0x0204,0x0205,0x0206,0x0207,0x020D,0x020E] {
        let (pk, sk) = ultimate2026::components::sig(a).unwrap().keygen().unwrap();
        if !first { out.push(','); } first = false;
        out += &format!("{{\"alg\": {a}, \"pk\": \"{}\", \"sk\": \"{}\"}}", hex(&pk), hex(&sk));
    }
    out += "], \"kem\": [";
    first = true;
    for a in [0x1101u16,0x1102,0x1103,0x1104,0x1105,0x1106,0x1107,0x1108,0x1201,0x1202,0x1203,0x1204,0x1205,0x1206,0x1207] {
        let (pk, sk) = ultimate2026::components::kem(a).unwrap().keygen().unwrap();
        if !first { out.push(','); } first = false;
        out += &format!("{{\"alg\": {a}, \"pk\": \"{}\", \"sk\": \"{}\"}}", hex(&pk), hex(&sk));
    }
    out += "]}";
    println!("{out}");
}
