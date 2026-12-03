# Computes the U26-KEM master secrets of enc.json / hs.json with the Python reference
# (liboqs), for examples/diag_vectors.rs. Run from the repository root:
#   PYTHONPATH=python python/.venv/bin/python rust/examples/liboqs_overrides.py /tmp/overrides.json
#   (cd rust && cargo run --release --example diag_vectors -- ../vectors /tmp/overrides.json)
import sys, json
sys.path.insert(0, "python")
from u26.keys import PrivateKey
from u26 import kem, enc, hs
V = "vectors/"
def key(p): return PrivateKey.decode(open(V+p,"rb").read())
out = {"enc": {}, "hs": {}}
for f in ["enc-single","enc-empty","enc-multi","enc-exact"]:
    data = open(V+f"data/{f}.u26","rb").read()
    hdr,_ = enc.parse_header(data)
    for who in ["alice","bob"]:
        sk = key(f"keys/{who}.kem.key")
        for j, rc in enumerate(hdr["recipients"]):
            out["enc"][f"{f}/{who}/{j}"] = kem.decaps(sk, rc.ct).hex()
data = open(V+"data/signcrypt.u26","rb").read()
hdr,_ = enc.parse_header(data)
for who in ["alice","bob"]:
    sk = key(f"keys/{who}.kem.key")
    for j, rc in enumerate(hdr["recipients"]):
        out["enc"][f"signcrypt/{who}/{j}"] = kem.decaps(sk, rc.ct).hex()
m1 = open(V+"data/hs-msg1.bin","rb").read(); m2 = open(V+"data/hs-msg2.bin","rb").read()
_,_,ct_s = hs._parse(m1,1,3); _,ct_e,_ = hs._parse(m2,2,3)
out["hs"]["static"] = kem.decaps(key("keys/bob.kem.key"), ct_s).hex()
out["hs"]["eph"] = kem.decaps(key("data/hs-ek_i.key"), ct_e).hex()
json.dump(out, open(sys.argv[1] if len(sys.argv) > 1 else "overrides.json", "w"))
print(len(out["enc"]))
