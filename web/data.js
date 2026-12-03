// Component registry for the site (SPEC.md v0.2, §3). Sizes in bytes.

export const FAMILIES = {
  factoring:   { name: "Factoring",               pq: false },
  ffdl:        { name: "Finite-field logarithms", pq: false },
  ec:          { name: "Elliptic curves",         pq: false },
  pairing:     { name: "Pairings",                pq: false },
  lattice:     { name: "Lattices",                pq: true },
  hash:        { name: "Hash functions",          pq: true },
  symmetric:   { name: "Block ciphers",           pq: true },
  multivariate:{ name: "Multivariate",            pq: true },
  code:        { name: "Codes",                   pq: true },
  isogeny:     { name: "Isogenies",               pq: true },
};

// [id, name, family, pk, sig]
export const SIG = [
  [0x0101, "RSA-4096-PSS", "factoring", 512, 512],
  [0x0102, "ECDSA P-521", "ec", 133, 132],
  [0x0103, "ECDSA brainpoolP512r1", "ec", 129, 128],
  [0x0104, "Ed448", "ec", 57, 114],
  [0x0105, "Ed25519", "ec", 32, 64],
  [0x0106, "BIP-340 secp256k1", "ec", 32, 64],
  [0x0107, "SM2", "ec", 65, 64],
  [0x0108, "GOST R 34.10-2012", "ec", 128, 128],
  [0x0109, "BLS12-381", "pairing", 48, 96],
  [0x0201, "ML-DSA-87", "lattice", 2592, 4627],
  [0x0202, "Falcon-1024", "lattice", 1793, 1280],
  [0x0203, "SLH-DSA-SHAKE-256s", "hash", 64, 29792],
  [0x0204, "SLH-DSA-SHA2-256s", "hash", 64, 29792],
  [0x0205, "FAEST-256s", "symmetric", 48, 16626],
  [0x0206, "FAEST-EM-256s", "symmetric", 64, 14554],
  [0x0207, "MAYO-5", "multivariate", 5554, 964],
  [0x0208, "UOV OV-V", "multivariate", 446992, 275],
  [0x0209, "SNOVA V-K", "multivariate", 1216, 896],
  [0x020A, "QR-UOV", "multivariate", 58516, 807],
  [0x020B, "MQOM", "multivariate", 104, 10836],
  [0x020C, "SDitH", "code", 132, 15147],
  [0x020D, "CROSS", "code", 106, 36454],
  [0x020E, "SQIsign", "isogeny", 169, 406],
];

// [id, name, family, pk, ct]
export const KEM = [
  [0x1101, "RSA-4096-KEM", "factoring", 512, 512],
  [0x1102, "ffdhe8192", "ffdl", 1024, 1024],
  [0x1103, "DH P-521", "ec", 133, 133],
  [0x1104, "DH brainpoolP512r1", "ec", 129, 129],
  [0x1105, "X448", "ec", 56, 56],
  [0x1106, "X25519", "ec", 32, 32],
  [0x1107, "DH SM2", "ec", 65, 65],
  [0x1108, "DH GOST 512", "ec", 128, 128],
  [0x1201, "ML-KEM-1024", "lattice", 1568, 1568],
  [0x1202, "FrodoKEM-1344", "lattice", 21520, 21696],
  [0x1203, "NTRU-HPS-4096-821", "lattice", 1230, 1230],
  [0x1204, "sntrup1277", "lattice", 2067, 1847],
  [0x1205, "HQC-5", "code", 7237, 14421],
  [0x1206, "BIKE-L5", "code", 5122, 5154],
  [0x1207, "Classic McEliece", "code", 1357824, 208],
];

// [id, name, family, pk]
export const NIKE = [
  [0x2101, "ffdhe8192", "ffdl", 1024],
  [0x2102, "P-521", "ec", 133],
  [0x2103, "brainpoolP512r1", "ec", 129],
  [0x2104, "X448", "ec", 56],
  [0x2105, "X25519", "ec", 32],
  [0x2106, "SM2", "ec", 65],
  [0x2107, "GOST 512", "ec", 128],
  [0x2201, "CSIDH-4096", "isogeny", 512],
];

export const OBJECTS = {
  "sig-pk":  { label: "Signing public key", rows: SIG,  col: 3, total: 518698 },
  "sig":     { label: "Signature",          rows: SIG,  col: 4, total: 164162 },
  "kem-pk":  { label: "Encryption public key", rows: KEM, col: 3, total: 1398747 },
  "kem-ct":  { label: "Encrypted message overhead", rows: KEM, col: 4, total: 48647 },
  "nike-pk": { label: "Key-agreement public key", rows: NIKE, col: 3, total: 2137 },
};

export const hex = (n) => "0x" + n.toString(16).padStart(4, "0");
export const bytes = (n) =>
  n >= 1e6 ? (n / 1e6).toFixed(2) + " MB" : n >= 1e4 ? (n / 1e3).toFixed(1) + " KB" : n.toLocaleString("en-US") + " B";
