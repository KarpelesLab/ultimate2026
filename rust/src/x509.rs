//! U26 in X.509 and PEM (docs/x509.md): U26 SubjectPublicKeyInfo and
//! signatures in certificates, CSRs and CRLs; PEM labels for U26 objects; and a
//! parser / verifier that also handles ordinary certificates (RSA, ECDSA,
//! EdDSA, ML-DSA, ...) through purecrypto.
//!
//! The library has no clock: issuing and verifying take `now` (Unix seconds).

use std::fmt::Write as _;

use purecrypto::der::{
    self, Reader as Der, encode_bit_string, encode_boolean, encode_context, encode_integer, encode_octet_string,
    encode_oid, encode_sequence, encode_string, encode_tlv, tag,
};

use crate::components::{Kind, PROFILE_KEM_MAX, PROFILE_NIKE_MAX, PROFILE_SIG_MAX};
use crate::encoding::{MAGIC, hex, obj};
use crate::error::{Error, Result};
use crate::keys::{PrivateKey, PublicKey, display_id};
use crate::rng::random_array;
use crate::sig;
use crate::vectors::json::quote;

// ------------------------------------------------------------------ OIDs

/// `id-u26 ::= 1.3.6.1.4.1.67969.5.2` (Karpeles Lab Inc PEN 67969, products arc .5, ultimate2026 .2).
pub const ID_U26: &[u128] = &[1, 3, 6, 1, 4, 1, 67969, 5, 2];
/// Dotted form of [`ID_U26`].
pub const ID_U26_DOTTED: &str = "1.3.6.1.4.1.67969.5.2";

pub const CTX_CERT: &[u8] = b"U26-X509-v1 certificate";
pub const CTX_CSR: &[u8] = b"U26-X509-v1 csr";
pub const CTX_CRL: &[u8] = b"U26-X509-v1 crl";
pub const CTX_OCSP: &[u8] = b"U26-X509-v1 ocsp";

/// Encodes an OID body from arcs (arcs may exceed 64 bits, as UUID arcs do).
pub fn oid_body(arcs: &[u128]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut put = |mut v: u128| {
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        tmp.reverse();
        out.extend_from_slice(&tmp);
    };
    put(arcs[0] * 40 + arcs[1]);
    for &a in &arcs[2..] {
        put(a);
    }
    out
}

fn u26_oid(n: u128) -> Vec<u8> {
    let mut arcs = ID_U26.to_vec();
    arcs.push(n);
    oid_body(&arcs)
}

/// OID body of `id-u26-sig-max` (key and signature algorithm).
pub fn oid_sig_max() -> Vec<u8> {
    u26_oid(1)
}
pub fn oid_kem_max() -> Vec<u8> {
    u26_oid(2)
}
pub fn oid_nike_max() -> Vec<u8> {
    u26_oid(3)
}
pub fn oid_at_signing_key() -> Vec<u8> {
    u26_oid(10)
}

fn profile_oid(profile: u16) -> Option<Vec<u8>> {
    match profile {
        PROFILE_SIG_MAX => Some(oid_sig_max()),
        PROFILE_KEM_MAX => Some(oid_kem_max()),
        PROFILE_NIKE_MAX => Some(oid_nike_max()),
        _ => None,
    }
}

/// Dotted-decimal form of an OID body (arbitrary-size arcs).
pub fn oid_to_string(body: &[u8]) -> String {
    // Collect sub-identifiers as decimal strings with a tiny bignum.
    let mut subids: Vec<Vec<u32>> = Vec::new(); // base 1e9 limbs, little-endian
    let mut cur: Vec<u32> = vec![0];
    for &b in body {
        // cur = cur * 128 + (b & 0x7f)
        let mut carry = (b & 0x7f) as u64;
        for l in cur.iter_mut() {
            let t = *l as u64 * 128 + carry;
            *l = (t % 1_000_000_000) as u32;
            carry = t / 1_000_000_000;
        }
        if carry > 0 {
            cur.push(carry as u32);
        }
        if b & 0x80 == 0 {
            subids.push(std::mem::replace(&mut cur, vec![0]));
        }
    }
    let dec = |v: &[u32]| {
        let mut s = format!("{}", v[v.len() - 1]);
        for l in v[..v.len() - 1].iter().rev() {
            let _ = write!(s, "{l:09}");
        }
        s
    };
    let mut parts = Vec::new();
    if let Some(first) = subids.first() {
        // First sub-identifier = 40·a + b (a ≤ 2).
        if first.len() == 1 && first[0] < 80 {
            parts.push(format!("{}", first[0] / 40));
            parts.push(format!("{}", first[0] % 40));
        } else {
            parts.push("2".into());
            let mut v = first.clone();
            // subtract 80
            let mut borrow = 80u64;
            for l in v.iter_mut() {
                let x = *l as u64 + 1_000_000_000 - borrow;
                *l = (x % 1_000_000_000) as u32;
                borrow = if x < 1_000_000_000 { 1 } else { 0 };
                if borrow == 0 {
                    break;
                }
            }
            while v.len() > 1 && *v.last().unwrap() == 0 {
                v.pop();
            }
            parts.push(dec(&v));
        }
    }
    for s in subids.iter().skip(1) {
        parts.push(dec(s));
    }
    parts.join(".")
}

/// Friendly names of common OIDs.
pub fn oid_name(dotted: &str) -> Option<&'static str> {
    if let Some(rest) = dotted.strip_prefix(ID_U26_DOTTED) {
        return match rest {
            ".1" => Some("id-u26-sig-max"),
            ".2" => Some("id-u26-kem-max"),
            ".3" => Some("id-u26-nike-max"),
            ".10" => Some("id-u26-at-signing-key"),
            _ => None,
        };
    }
    Some(match dotted {
        "1.2.840.113549.1.1.1" => "rsaEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.2.1" => "ecPublicKey",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.2.840.10045.3.1.7" => "prime256v1",
        "1.3.132.0.34" => "secp384r1",
        "1.3.132.0.35" => "secp521r1",
        "1.3.132.0.10" => "secp256k1",
        "1.3.101.110" => "X25519",
        "1.3.101.111" => "X448",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "2.16.840.1.101.3.4.4.1" => "ML-KEM-512",
        "2.16.840.1.101.3.4.4.2" => "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3" => "ML-KEM-1024",
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "STREET",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "title",
        "2.5.4.42" => "GN",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "1.2.840.113549.1.9.14" => "extensionRequest",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        "2.5.29.14" => "subjectKeyIdentifier",
        "2.5.29.15" => "keyUsage",
        "2.5.29.17" => "subjectAltName",
        "2.5.29.18" => "issuerAltName",
        "2.5.29.19" => "basicConstraints",
        "2.5.29.20" => "cRLNumber",
        "2.5.29.30" => "nameConstraints",
        "2.5.29.31" => "cRLDistributionPoints",
        "2.5.29.32" => "certificatePolicies",
        "2.5.29.35" => "authorityKeyIdentifier",
        "2.5.29.37" => "extKeyUsage",
        "1.3.6.1.5.5.7.1.1" => "authorityInfoAccess",
        "1.3.6.1.4.1.11129.2.4.2" => "ctPrecertificateSCTs",
        "1.3.6.1.5.5.7.3.1" => "serverAuth",
        "1.3.6.1.5.5.7.3.2" => "clientAuth",
        "1.3.6.1.5.5.7.3.3" => "codeSigning",
        "1.3.6.1.5.5.7.3.4" => "emailProtection",
        "1.3.6.1.5.5.7.3.8" => "timeStamping",
        "1.3.6.1.5.5.7.3.9" => "OCSPSigning",
        _ => return None,
    })
}

/// Attribute type (short name) → OID arcs, for building names.
fn attr_oid(name: &str) -> Option<&'static [u128]> {
    Some(match name.to_ascii_uppercase().as_str() {
        "CN" => &[2, 5, 4, 3],
        "SN" => &[2, 5, 4, 4],
        "SERIALNUMBER" => &[2, 5, 4, 5],
        "C" => &[2, 5, 4, 6],
        "L" => &[2, 5, 4, 7],
        "ST" => &[2, 5, 4, 8],
        "STREET" => &[2, 5, 4, 9],
        "O" => &[2, 5, 4, 10],
        "OU" => &[2, 5, 4, 11],
        "TITLE" => &[2, 5, 4, 12],
        "GN" => &[2, 5, 4, 42],
        "EMAILADDRESS" | "E" => &[1, 2, 840, 113549, 1, 9, 1],
        "DC" => &[0, 9, 2342, 19200300, 100, 1, 25],
        "UID" => &[0, 9, 2342, 19200300, 100, 1, 1],
        _ => return None,
    })
}

// ------------------------------------------------------------------ DER helpers

fn derr(e: der::Error) -> Error {
    Error::Decode(format!("DER: {e:?}"))
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    encode_sequence(&parts.concat())
}

fn alg_id(oid: &[u8]) -> Vec<u8> {
    encode_sequence(&encode_oid(oid))
}

/// `SubjectPublicKeyInfo` for a U26 public key.
pub fn spki(pk: &PublicKey) -> Result<Vec<u8>> {
    let oid = profile_oid(pk.profile).ok_or_else(|| Error::param("only MAX-profile keys go into certificates"))?;
    Ok(seq(&[&alg_id(&oid), &encode_bit_string(&pk.encode())]))
}

// ------------------------------------------------------------------ names (RFC 4514)

/// Splits an RFC 4514 string on unescaped `sep`.
fn split_unescaped(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut esc = false;
    for c in s.chars() {
        if esc {
            cur.push('\\');
            cur.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == sep {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    if esc {
        cur.push('\\');
    }
    out.push(cur);
    out
}

fn unescape(v: &str) -> Result<String> {
    let mut out = Vec::new();
    let b = v.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            if i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
                out.push(u8::from_str_radix(&v[i + 1..i + 3], 16).unwrap());
                i += 3;
            } else {
                out.push(b[i + 1]);
                i += 2;
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::param("name value is not UTF-8"))
}

/// Encodes an RFC 4514 string (most significant RDN last, e.g. `CN=a,O=b,C=FR`)
/// as a DER `Name`. Multi-valued RDNs use `+`.
pub fn encode_name(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    let mut rdns = Vec::new();
    if !s.is_empty() {
        for rdn in split_unescaped(s, ',').iter().rev() {
            let mut atvs = Vec::new();
            for atv in split_unescaped(rdn, '+') {
                let (k, v) = atv
                    .split_once('=')
                    .ok_or_else(|| Error::param(format!("name component {atv:?} has no '='")))?;
                let k = k.trim();
                let v = unescape(v.trim())?;
                let oid = attr_oid(k).ok_or_else(|| Error::param(format!("unknown name attribute {k}")))?;
                let ty = match k.to_ascii_uppercase().as_str() {
                    "C" => tag::PRINTABLE_STRING,
                    "EMAILADDRESS" | "E" | "DC" => tag::IA5_STRING,
                    _ => tag::UTF8_STRING,
                };
                atvs.push(seq(&[&encode_oid(&oid_body(oid)), &encode_string(ty, &v)]));
            }
            atvs.sort();
            rdns.push(encode_tlv(tag::SET, &atvs.concat()));
        }
    }
    Ok(encode_sequence(&rdns.concat()))
}

fn escape_value(v: &str) -> String {
    let mut o = String::new();
    let n = v.chars().count();
    for (i, c) in v.chars().enumerate() {
        let special = matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=')
            || (i == 0 && (c == '#' || c == ' '))
            || (i + 1 == n && c == ' ');
        if special {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

fn string_value(t: u8, v: &[u8]) -> Option<String> {
    match t {
        0x0c | 0x13 | 0x16 | 0x12 | 0x1a => String::from_utf8(v.to_vec()).ok(),
        0x14 => Some(v.iter().map(|&b| b as char).collect()),
        0x1e => {
            if v.len() % 2 != 0 {
                return None;
            }
            let u: Vec<u16> = v.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16(&u).ok()
        }
        _ => None,
    }
}

/// RFC 4514 string of a DER `Name`.
pub fn name_to_string(name_der: &[u8]) -> Result<String> {
    let mut r = Der::new(name_der);
    let mut name = r.read_sequence().map_err(derr)?;
    let mut rdns = Vec::new();
    while !name.is_empty() {
        let (t, set) = name.read_any().map_err(derr)?;
        if t != tag::SET {
            return Err(Error::decode("RDN is not a SET"));
        }
        let mut sr = Der::new(set);
        let mut atvs = Vec::new();
        while !sr.is_empty() {
            let mut atv = sr.read_sequence().map_err(derr)?;
            let oid = oid_to_string(atv.read_oid().map_err(derr)?);
            let elem = atv.read_element().map_err(derr)?;
            let (t, v) = Der::new(elem).read_any().map_err(derr)?;
            let key = oid_name(&oid).map(str::to_string).unwrap_or(oid);
            let val = match string_value(t, v) {
                Some(s) => escape_value(&s),
                None => format!("#{}", hex(elem)),
            };
            atvs.push(format!("{key}={val}"));
        }
        rdns.push(atvs.join("+"));
    }
    rdns.reverse();
    Ok(rdns.join(","))
}

// ------------------------------------------------------------------ time

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// ISO 8601 UTC string of a Unix time.
pub fn iso_time(t: i64) -> String {
    let (y, m, d) = civil_from_days(t.div_euclid(86400));
    let s = t.rem_euclid(86400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

/// RFC 5280 time: UTCTime for 1950–2049, GeneralizedTime otherwise.
fn encode_time(t: i64) -> Vec<u8> {
    let (y, m, d) = civil_from_days(t.div_euclid(86400));
    let s = t.rem_euclid(86400);
    let hms = format!("{:02}{:02}{:02}Z", s / 3600, s / 60 % 60, s % 60);
    if (1950..2050).contains(&y) {
        encode_string(tag::UTC_TIME, &format!("{:02}{m:02}{d:02}{hms}", y % 100))
    } else {
        encode_string(tag::GENERALIZED_TIME, &format!("{y:04}{m:02}{d:02}{hms}"))
    }
}

fn parse_time(t: u8, v: &[u8]) -> Result<i64> {
    let s = std::str::from_utf8(v).map_err(|_| Error::decode("bad time"))?;
    let num = |a: usize, b: usize| -> Result<i64> {
        s.get(a..b).and_then(|x| x.parse::<i64>().ok()).ok_or_else(|| Error::decode("bad time"))
    };
    let (y, rest) = match t {
        tag::UTC_TIME if s.len() == 13 => {
            let yy = num(0, 2)?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, 2)
        }
        tag::GENERALIZED_TIME if s.len() == 15 => (num(0, 4)?, 4),
        _ => return Err(Error::decode("unsupported time format")),
    };
    if !s.ends_with('Z') {
        return Err(Error::decode("time is not UTC"));
    }
    let (mo, d, h, mi, se) =
        (num(rest, rest + 2)?, num(rest + 2, rest + 4)?, num(rest + 4, rest + 6)?, num(rest + 6, rest + 8)?, num(rest + 8, rest + 10)?);
    Ok(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se)
}

// ------------------------------------------------------------------ extensions

/// keyUsage bits (bit 0 = digitalSignature … bit 8 = decipherOnly).
pub mod ku {
    pub const DIGITAL_SIGNATURE: u16 = 1 << 0;
    pub const CONTENT_COMMITMENT: u16 = 1 << 1;
    pub const KEY_ENCIPHERMENT: u16 = 1 << 2;
    pub const DATA_ENCIPHERMENT: u16 = 1 << 3;
    pub const KEY_AGREEMENT: u16 = 1 << 4;
    pub const KEY_CERT_SIGN: u16 = 1 << 5;
    pub const CRL_SIGN: u16 = 1 << 6;
    pub const ENCIPHER_ONLY: u16 = 1 << 7;
    pub const DECIPHER_ONLY: u16 = 1 << 8;
    pub const NAMES: [&str; 9] = [
        "digitalSignature",
        "contentCommitment",
        "keyEncipherment",
        "dataEncipherment",
        "keyAgreement",
        "keyCertSign",
        "cRLSign",
        "encipherOnly",
        "decipherOnly",
    ];
}

/// keyUsage bits allowed for a U26 key of this kind (docs/x509.md).
pub fn allowed_key_usage(kind: Kind) -> u16 {
    match kind {
        Kind::Sig => ku::DIGITAL_SIGNATURE | ku::CONTENT_COMMITMENT | ku::KEY_CERT_SIGN | ku::CRL_SIGN,
        Kind::Kem => ku::KEY_ENCIPHERMENT,
        Kind::Nike => ku::KEY_AGREEMENT,
    }
}

fn encode_key_usage(bits: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; 2];
    for i in 0..9 {
        if bits & (1 << i) != 0 {
            bytes[i / 8] |= 0x80 >> (i % 8);
        }
    }
    while bytes.len() > 1 && *bytes.last().unwrap() == 0 {
        bytes.pop();
    }
    let last = *bytes.last().unwrap();
    let unused = if last == 0 { 0 } else { last.trailing_zeros() as u8 };
    let mut content = vec![unused];
    content.extend_from_slice(&bytes);
    encode_tlv(tag::BIT_STRING, &content)
}

fn decode_bits(content: &[u8]) -> Result<u16> {
    let (_, bytes) = content.split_first().ok_or_else(|| Error::decode("empty BIT STRING"))?;
    let mut bits = 0u16;
    for i in 0..(bytes.len() * 8).min(16) {
        if bytes[i / 8] & (0x80 >> (i % 8)) != 0 {
            bits |= 1 << i;
        }
    }
    Ok(bits)
}

fn extension(oid: &[u128], critical: bool, value: &[u8]) -> Vec<u8> {
    let o = encode_oid(&oid_body(oid));
    let crit = if critical { encode_boolean(true) } else { Vec::new() };
    seq(&[&o, &crit, &encode_octet_string(value)])
}

/// `SKI = SHA-256(subjectPublicKey)[0:20]` (RFC 7093 §2 method 1).
fn key_id(pk_bits: &[u8]) -> Vec<u8> {
    purecrypto::hash::sha256(pk_bits)[..20].to_vec()
}

/// SAN entries: `@` → rfc822Name, `://` → URI, an IP address → iPAddress, else dNSName.
fn encode_san(names: &[String]) -> Result<Vec<u8>> {
    let mut items = Vec::new();
    for n in names {
        if let Ok(ip) = n.parse::<std::net::IpAddr>() {
            let b = match ip {
                std::net::IpAddr::V4(a) => a.octets().to_vec(),
                std::net::IpAddr::V6(a) => a.octets().to_vec(),
            };
            items.push(encode_tlv(0x87, &b));
        } else if n.contains("://") {
            items.push(encode_tlv(0x86, n.as_bytes()));
        } else if n.contains('@') {
            items.push(encode_tlv(0x81, n.as_bytes()));
        } else if !n.is_empty() && n.is_ascii() {
            items.push(encode_tlv(0x82, n.as_bytes()));
        } else {
            return Err(Error::param(format!("bad subjectAltName {n:?}")));
        }
    }
    Ok(encode_sequence(&items.concat()))
}

// ------------------------------------------------------------------ parsing

/// What a DER structure is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjKind {
    Certificate,
    Csr,
    Crl,
}

impl ObjKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ObjKind::Certificate => "certificate",
            ObjKind::Csr => "csr",
            ObjKind::Crl => "crl",
        }
    }
    pub fn pem_label(self) -> &'static str {
        match self {
            ObjKind::Certificate => "CERTIFICATE",
            ObjKind::Csr => "CERTIFICATE REQUEST",
            ObjKind::Crl => "X509 CRL",
        }
    }
}

/// One extension.
#[derive(Debug, Clone)]
pub struct Ext {
    pub oid: String,
    pub critical: bool,
    pub value: Vec<u8>,
}

/// A parsed certificate, CSR or CRL (raw slices are copied).
#[derive(Debug, Clone)]
pub struct Parsed {
    pub kind: ObjKind,
    pub der: Vec<u8>,
    pub tbs: Vec<u8>,
    pub version: u32,
    pub serial: Vec<u8>,
    pub inner_sig_alg: Vec<u8>,
    pub sig_alg: Vec<u8>,
    pub signature: Vec<u8>,
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub spki: Vec<u8>,
    pub extensions: Vec<Ext>,
    /// CSR attributes: (oid, raw values SET content).
    pub attributes: Vec<(String, Vec<u8>)>,
    /// CRL: number of revoked entries.
    pub revoked: usize,
}

fn alg_oid(alg_der: &[u8]) -> Result<String> {
    let mut r = Der::new(alg_der);
    let mut s = r.read_sequence().map_err(derr)?;
    Ok(oid_to_string(s.read_oid().map_err(derr)?))
}

fn alg_has_params(alg_der: &[u8]) -> bool {
    let mut r = Der::new(alg_der);
    match r.read_sequence() {
        Ok(mut s) => {
            let _ = s.read_oid();
            !s.is_empty()
        }
        Err(_) => true,
    }
}

fn parse_exts(content: &[u8]) -> Result<Vec<Ext>> {
    let mut r = Der::new(content);
    let mut list = r.read_sequence().map_err(derr)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut e = list.read_sequence().map_err(derr)?;
        let oid = oid_to_string(e.read_oid().map_err(derr)?);
        let critical = if e.peek_tag() == Some(tag::BOOLEAN) { e.read_boolean().map_err(derr)? } else { false };
        let value = e.read_octet_string().map_err(derr)?.to_vec();
        out.push(Ext { oid, critical, value });
    }
    Ok(out)
}

/// Accepts PEM (first block) or raw DER/binary.
pub fn input_bytes(input: &[u8]) -> Result<Vec<u8>> {
    let trimmed = input.trim_ascii_start();
    if trimmed.starts_with(b"-----BEGIN ") {
        let text = std::str::from_utf8(input).map_err(|_| Error::decode("PEM is not text"))?;
        let blocks = pem_decode(text)?;
        let (label, der) = blocks.into_iter().next().ok_or_else(|| Error::decode("no PEM block"))?;
        check_label(&label, &der)?;
        return Ok(der);
    }
    Ok(input.to_vec())
}

/// Parses a certificate, CSR or CRL (DER or PEM).
pub fn parse(input: &[u8]) -> Result<Parsed> {
    let der = input_bytes(input)?;
    let mut top = Der::new(&der);
    let mut outer = top.read_sequence().map_err(derr)?;
    top.finish().map_err(derr)?;
    let tbs = outer.read_element().map_err(derr)?.to_vec();
    let sig_alg = outer.read_element().map_err(derr)?.to_vec();
    let signature = outer.read_bit_string().map_err(derr)?.to_vec();
    outer.finish().map_err(derr)?;

    let mut tr = Der::new(&tbs);
    let mut t = tr.read_sequence().map_err(derr)?;
    // Collect top-level element tags of the TBS to tell the kinds apart.
    let mut probe = Der::new(&tbs);
    let mut ps = probe.read_sequence().map_err(derr)?;
    let mut tags = Vec::new();
    while !ps.is_empty() {
        tags.push(ps.read_any().map_err(derr)?.0);
    }
    let kind = if tags.first() == Some(&0xA0) {
        ObjKind::Certificate
    } else if tags.len() == 4 && tags[0] == tag::INTEGER && tags[3] == 0xA0 {
        ObjKind::Csr
    } else if tags.iter().any(|&x| x == tag::UTC_TIME || x == tag::GENERALIZED_TIME) {
        ObjKind::Crl
    } else {
        ObjKind::Certificate
    };

    let mut p = Parsed {
        kind,
        der: der.clone(),
        tbs: tbs.clone(),
        version: 1,
        serial: Vec::new(),
        inner_sig_alg: Vec::new(),
        sig_alg,
        signature,
        issuer: Vec::new(),
        subject: Vec::new(),
        not_before: None,
        not_after: None,
        spki: Vec::new(),
        extensions: Vec::new(),
        attributes: Vec::new(),
        revoked: 0,
    };
    match kind {
        ObjKind::Certificate => {
            if t.peek_tag() == Some(0xA0) {
                let (_, v) = t.read_any().map_err(derr)?;
                let ver = Der::new(v).read_integer_bytes().map_err(derr)?;
                p.version = ver.last().copied().unwrap_or(0) as u32 + 1;
            }
            p.serial = t.read_integer_bytes().map_err(derr)?.to_vec();
            p.inner_sig_alg = t.read_element().map_err(derr)?.to_vec();
            p.issuer = t.read_element().map_err(derr)?.to_vec();
            let mut val = t.read_sequence().map_err(derr)?;
            let (ta, va) = val.read_any().map_err(derr)?;
            let (tb, vb) = val.read_any().map_err(derr)?;
            p.not_before = Some(parse_time(ta, va)?);
            p.not_after = Some(parse_time(tb, vb)?);
            p.subject = t.read_element().map_err(derr)?.to_vec();
            p.spki = t.read_element().map_err(derr)?.to_vec();
            while !t.is_empty() {
                let (tg, v) = t.read_any().map_err(derr)?;
                if tg == 0xA3 {
                    p.extensions = parse_exts(v)?;
                }
            }
        }
        ObjKind::Csr => {
            let ver = t.read_integer_bytes().map_err(derr)?;
            p.version = ver.last().copied().unwrap_or(0) as u32 + 1;
            p.subject = t.read_element().map_err(derr)?.to_vec();
            p.spki = t.read_element().map_err(derr)?.to_vec();
            let (_, attrs) = t.read_any().map_err(derr)?;
            let mut ar = Der::new(attrs);
            while !ar.is_empty() {
                let mut a = ar.read_sequence().map_err(derr)?;
                let oid = oid_to_string(a.read_oid().map_err(derr)?);
                let (st, vals) = a.read_any().map_err(derr)?;
                if st != tag::SET {
                    return Err(Error::decode("attribute values are not a SET"));
                }
                if oid == "1.2.840.113549.1.9.14" {
                    // extensionRequest: SET { Extensions }
                    p.extensions = parse_exts(Der::new(vals).read_element().map_err(derr)?)?;
                }
                p.attributes.push((oid, vals.to_vec()));
            }
        }
        ObjKind::Crl => {
            if t.peek_tag() == Some(tag::INTEGER) {
                let ver = t.read_integer_bytes().map_err(derr)?;
                p.version = ver.last().copied().unwrap_or(0) as u32 + 1;
            }
            p.inner_sig_alg = t.read_element().map_err(derr)?.to_vec();
            p.issuer = t.read_element().map_err(derr)?.to_vec();
            let (ta, va) = t.read_any().map_err(derr)?;
            p.not_before = Some(parse_time(ta, va)?);
            if matches!(t.peek_tag(), Some(tag::UTC_TIME) | Some(tag::GENERALIZED_TIME)) {
                let (tb, vb) = t.read_any().map_err(derr)?;
                p.not_after = Some(parse_time(tb, vb)?);
            }
            while !t.is_empty() {
                let (tg, v) = t.read_any().map_err(derr)?;
                if tg == tag::SEQUENCE {
                    let mut rr = Der::new(v);
                    while !rr.is_empty() {
                        rr.read_element().map_err(derr)?;
                        p.revoked += 1;
                    }
                } else if tg == 0xA0 {
                    p.extensions = parse_exts(v)?;
                }
            }
        }
    }
    let _ = tr;
    Ok(p)
}

impl Parsed {
    /// The extension with this dotted OID.
    pub fn ext(&self, oid: &str) -> Option<&Ext> {
        self.extensions.iter().find(|e| e.oid == oid)
    }
    /// `(cA, pathLen)` from basicConstraints.
    pub fn basic_constraints(&self) -> Result<Option<(bool, Option<u64>)>> {
        let Some(e) = self.ext("2.5.29.19") else { return Ok(None) };
        let mut r = Der::new(&e.value);
        let mut s = r.read_sequence().map_err(derr)?;
        let ca = if s.peek_tag() == Some(tag::BOOLEAN) { s.read_boolean().map_err(derr)? } else { false };
        let path = if s.peek_tag() == Some(tag::INTEGER) {
            Some(s.read_integer_bytes().map_err(derr)?.iter().fold(0u64, |a, &b| (a << 8) | b as u64))
        } else {
            None
        };
        Ok(Some((ca, path)))
    }
    pub fn key_usage(&self) -> Result<Option<u16>> {
        let Some(e) = self.ext("2.5.29.15") else { return Ok(None) };
        let (t, v) = Der::new(&e.value).read_any().map_err(derr)?;
        if t != tag::BIT_STRING {
            return Err(Error::decode("keyUsage is not a BIT STRING"));
        }
        Ok(Some(decode_bits(v)?))
    }
    /// The SPKI algorithm OID (dotted).
    pub fn spki_oid(&self) -> Result<String> {
        let mut r = Der::new(&self.spki);
        let mut s = r.read_sequence().map_err(derr)?;
        alg_oid(s.read_element().map_err(derr)?)
    }
    /// The subjectPublicKey bits.
    pub fn spki_bits(&self) -> Result<Vec<u8>> {
        spki_bits(&self.spki)
    }
    /// The enclosed U26 public key, if the SPKI is a U26 one (structural decode only).
    pub fn u26_key(&self) -> Result<Option<PublicKey>> {
        u26_key_from_spki(&self.spki, false)
    }
    /// The `id-u26-at-signing-key` attribute's SPKI (CSRs).
    pub fn signing_key_attr(&self) -> Result<Option<Vec<u8>>> {
        let want = oid_to_string(&oid_at_signing_key());
        match self.attributes.iter().find(|(o, _)| *o == want) {
            Some((_, vals)) => Ok(Some(Der::new(vals).read_element().map_err(derr)?.to_vec())),
            None => Ok(None),
        }
    }
}

fn spki_bits(spki: &[u8]) -> Result<Vec<u8>> {
    let mut r = Der::new(spki);
    let mut s = r.read_sequence().map_err(derr)?;
    s.read_element().map_err(derr)?;
    Ok(s.read_bit_string().map_err(derr)?.to_vec())
}

/// Decodes the U26 key inside a U26 SPKI (`None` for other algorithms). With
/// `validate`, the key is fully validated (SPEC §10.6) and the OID must match.
pub fn u26_key_from_spki(spki: &[u8], validate: bool) -> Result<Option<PublicKey>> {
    let mut r = Der::new(spki);
    let mut s = r.read_sequence().map_err(derr)?;
    let alg = s.read_element().map_err(derr)?;
    let oid = alg_oid(alg)?;
    let profile = if oid == oid_to_string(&oid_sig_max()) {
        PROFILE_SIG_MAX
    } else if oid == oid_to_string(&oid_kem_max()) {
        PROFILE_KEM_MAX
    } else if oid == oid_to_string(&oid_nike_max()) {
        PROFILE_NIKE_MAX
    } else {
        return Ok(None);
    };
    if alg_has_params(alg) {
        return Err(Error::decode("U26 AlgorithmIdentifier must have no parameters"));
    }
    let bits = s.read_bit_string().map_err(derr)?;
    let pk = if validate { PublicKey::decode(bits)? } else { PublicKey::decode_unvalidated(bits, None)? };
    if pk.profile != profile {
        return Err(Error::decode("SPKI OID does not match the key profile"));
    }
    Ok(Some(pk))
}

// ------------------------------------------------------------------ building

fn random_serial() -> Vec<u8> {
    let mut s: [u8; 16] = random_array();
    s[0] = (s[0] & 0x7f) | 0x40;
    s.to_vec()
}

fn sign_structure(key: &PrivateKey, tbs: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    if key.profile() != PROFILE_SIG_MAX {
        return Err(Error::param("structures are signed with a U26-SIG-MAX key"));
    }
    let s = sig::sign(key, tbs, ctx)?;
    Ok(seq(&[tbs, &alg_id(&oid_sig_max()), &encode_bit_string(&s)]))
}

struct TbsInput<'a> {
    issuer_name: &'a [u8],
    subject_name: &'a [u8],
    subject_pk: &'a PublicKey,
    issuer_key_bits: &'a [u8],
    is_ca: bool,
    san: &'a [String],
    now: u64,
    days: u32,
}

fn build_tbs(i: &TbsInput<'_>) -> Result<Vec<u8>> {
    let kind = i.subject_pk.kind();
    if i.is_ca && kind != Kind::Sig {
        return Err(Error::param("CA certificates must hold U26-SIG-MAX keys"));
    }
    if i.days == 0 {
        return Err(Error::param("days must be at least 1"));
    }
    let spki_der = spki(i.subject_pk)?;
    let pk_bits = i.subject_pk.encode();
    let nb = i.now as i64;
    let na = nb + i.days as i64 * 86400;
    let usage = match kind {
        Kind::Sig if i.is_ca => ku::KEY_CERT_SIGN | ku::CRL_SIGN | ku::DIGITAL_SIGNATURE,
        Kind::Sig => ku::DIGITAL_SIGNATURE | ku::CONTENT_COMMITMENT,
        Kind::Kem => ku::KEY_ENCIPHERMENT,
        Kind::Nike => ku::KEY_AGREEMENT,
    };
    let bc = if i.is_ca { encode_sequence(&encode_boolean(true)) } else { encode_sequence(&[]) };
    let mut exts = vec![
        extension(&[2, 5, 29, 19], true, &bc),
        extension(&[2, 5, 29, 15], true, &encode_key_usage(usage)),
        extension(&[2, 5, 29, 14], false, &encode_octet_string(&key_id(&pk_bits))),
        extension(&[2, 5, 29, 35], false, &encode_sequence(&encode_tlv(0x80, &key_id(i.issuer_key_bits)))),
    ];
    if !i.san.is_empty() {
        exts.push(extension(&[2, 5, 29, 17], false, &encode_san(i.san)?));
    }
    Ok(seq(&[
        &encode_context(0, &encode_integer(&[2])),
        &encode_integer(&random_serial()),
        &alg_id(&oid_sig_max()),
        i.issuer_name,
        &seq(&[&encode_time(nb), &encode_time(na)]),
        i.subject_name,
        &spki_der,
        &encode_context(3, &encode_sequence(&exts.concat())),
    ]))
}

/// A self-signed certificate for a U26-SIG-MAX key (a CA if `is_ca`).
pub fn self_signed(sig_key: &PrivateKey, subject: &str, days: u32, is_ca: bool, now: u64) -> Result<Vec<u8>> {
    if sig_key.kind() != Kind::Sig {
        return Err(Error::param("a self-signed certificate needs a U26-SIG-MAX key"));
    }
    let name = encode_name(subject)?;
    let bits = sig_key.public.encode();
    let tbs = build_tbs(&TbsInput {
        issuer_name: &name,
        subject_name: &name,
        subject_pk: &sig_key.public,
        issuer_key_bits: &bits,
        is_ca,
        san: &[],
        now,
        days,
    })?;
    sign_structure(sig_key, &tbs, CTX_CERT)
}

fn check_ca(ca_key: &PrivateKey, ca_cert: &[u8]) -> Result<Parsed> {
    let ca = parse(ca_cert)?;
    if ca.kind != ObjKind::Certificate {
        return Err(Error::param("caCert is not a certificate"));
    }
    if ca.basic_constraints()?.map(|b| b.0) != Some(true) {
        return Err(Error::param("caCert is not a CA certificate"));
    }
    let ca_pk = ca.u26_key()?.ok_or_else(|| Error::param("caCert does not hold a U26 key"))?;
    if ca_pk != ca_key.public {
        return Err(Error::param("caKey does not match caCert"));
    }
    Ok(ca)
}

/// Issues a certificate for any U26 MAX-profile public key.
#[allow(clippy::too_many_arguments)]
pub fn issue(
    ca_key: &PrivateKey,
    ca_cert: &[u8],
    subject_pk: &PublicKey,
    subject: &str,
    days: u32,
    is_ca: bool,
    san: &[String],
    now: u64,
) -> Result<Vec<u8>> {
    let ca = check_ca(ca_key, ca_cert)?;
    issue_with_name(ca_key, &ca, subject_pk, &encode_name(subject)?, days, is_ca, san, now)
}

#[allow(clippy::too_many_arguments)]
fn issue_with_name(
    ca_key: &PrivateKey,
    ca: &Parsed,
    subject_pk: &PublicKey,
    subject_name: &[u8],
    days: u32,
    is_ca: bool,
    san: &[String],
    now: u64,
) -> Result<Vec<u8>> {
    subject_pk.validate()?;
    let issuer_bits = ca_key.public.encode();
    let tbs = build_tbs(&TbsInput {
        issuer_name: &ca.subject,
        subject_name,
        subject_pk,
        issuer_key_bits: &issuer_bits,
        is_ca,
        san,
        now,
        days,
    })?;
    sign_structure(ca_key, &tbs, CTX_CERT)
}

/// A CSR. `key` is the subject's private key; for a KEM or NIKE key,
/// `signing_key` (U26-SIG-MAX, same subject) signs and is carried in the
/// `id-u26-at-signing-key` attribute.
pub fn csr_create(key: &PrivateKey, signing_key: Option<&PrivateKey>, subject: &str) -> Result<Vec<u8>> {
    let name = encode_name(subject)?;
    let (signer, attrs) = match key.kind() {
        Kind::Sig => (key, Vec::new()),
        _ => {
            let s = signing_key.ok_or_else(|| Error::param("a KEM or NIKE CSR needs a signing key"))?;
            if s.profile() != PROFILE_SIG_MAX {
                return Err(Error::param("the signing key must be U26-SIG-MAX"));
            }
            let attr = seq(&[&encode_oid(&oid_at_signing_key()), &encode_tlv(tag::SET, &spki(&s.public)?)]);
            (s, attr)
        }
    };
    let info = seq(&[&encode_integer(&[0]), &name, &spki(&key.public)?, &encode_context(0, &attrs)]);
    sign_structure(signer, &info, CTX_CSR)
}

/// Verifies a CSR, then issues a certificate for its key and subject.
pub fn issue_from_csr(ca_key: &PrivateKey, ca_cert: &[u8], csr: &[u8], days: u32, now: u64) -> Result<Vec<u8>> {
    let ca = check_ca(ca_key, ca_cert)?;
    let req = parse(csr)?;
    if req.kind != ObjKind::Csr {
        return Err(Error::param("not a CSR"));
    }
    let v = verify(csr, None, now)?;
    if !v.valid {
        return Err(Error::crypto(format!("CSR rejected: {}", v.reason)));
    }
    let pk = u26_key_from_spki(&req.spki, true)?.ok_or_else(|| Error::param("only U26 keys can be certified here"))?;
    issue_with_name(ca_key, &ca, &pk, &req.subject, days, false, &[], now)
}

// ------------------------------------------------------------------ verification

/// Result of [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub valid: bool,
    pub reason: String,
}

fn bad(r: impl Into<String>) -> Result<Verdict> {
    Ok(Verdict { valid: false, reason: r.into() })
}

/// Verifies a certificate (against `issuer`, or itself if `None`), a CSR (no
/// issuer) or a CRL (against `issuer`). Structural errors in the input are
/// `Err`; everything else is a verdict with a reason.
pub fn verify(object: &[u8], issuer: Option<&[u8]>, now: u64) -> Result<Verdict> {
    let o = parse(object)?;
    let iss = match issuer {
        Some(b) => Some(parse(b)?),
        None => None,
    };
    let now = now as i64;
    if !o.inner_sig_alg.is_empty() && o.inner_sig_alg != o.sig_alg {
        return bad("signature algorithm mismatch between TBS and outer structure");
    }
    let ctx = match o.kind {
        ObjKind::Certificate => CTX_CERT,
        ObjKind::Csr => CTX_CSR,
        ObjKind::Crl => CTX_CRL,
    };
    // Who signed it?
    let signer_spki: Vec<u8> = match o.kind {
        ObjKind::Csr => {
            if iss.is_some() {
                return bad("a CSR is verified without an issuer");
            }
            match u26_key_from_spki(&o.spki, true) {
                Err(e) => return bad(format!("invalid subject public key: {e}")),
                Ok(Some(pk)) if pk.kind() != Kind::Sig => match o.signing_key_attr()? {
                    Some(s) => s,
                    None => return bad("KEM/NIKE CSR without id-u26-at-signing-key attribute"),
                },
                Ok(_) => o.spki.clone(),
            }
        }
        ObjKind::Certificate | ObjKind::Crl => {
            let i = match (&iss, o.kind) {
                (Some(i), _) => i,
                (None, ObjKind::Certificate) => &o,
                (None, _) => return bad("a CRL needs its issuer certificate"),
            };
            if i.kind != ObjKind::Certificate {
                return bad("issuer is not a certificate");
            }
            if i.subject != o.issuer {
                return bad("issuer name mismatch");
            }
            if let (Some(nb), Some(na)) = (o.not_before, o.not_after) {
                if o.kind == ObjKind::Certificate {
                    if now < nb {
                        return bad("not yet valid");
                    }
                    if now > na {
                        return bad("expired");
                    }
                }
            }
            if o.kind == ObjKind::Crl && o.not_after.is_some_and(|na| now > na) {
                return bad("CRL is past its nextUpdate");
            }
            let self_signed = issuer.is_none() || i.der == o.der;
            if !self_signed || o.kind == ObjKind::Crl {
                if i.basic_constraints()?.map(|b| b.0) != Some(true) && o.kind == ObjKind::Certificate {
                    return bad("issuer is not a CA");
                }
                if let Some(k) = i.key_usage()? {
                    let need = if o.kind == ObjKind::Crl { ku::CRL_SIGN } else { ku::KEY_CERT_SIGN };
                    if k & need == 0 {
                        return bad("issuer keyUsage does not allow this signature");
                    }
                }
            }
            if o.kind == ObjKind::Certificate {
                // docs/x509.md rules for U26 subject keys.
                match u26_key_from_spki(&o.spki, true) {
                    Err(e) => return bad(format!("invalid subject public key: {e}")),
                    Ok(Some(pk)) => {
                        let Some(k) = o.key_usage()? else { return bad("U26 certificate without keyUsage") };
                        if k & !allowed_key_usage(pk.kind()) != 0 {
                            return bad("keyUsage inconsistent with the key type");
                        }
                        if o.basic_constraints()?.map(|b| b.0) == Some(true) && pk.kind() != Kind::Sig {
                            return bad("CA certificate must hold a U26-SIG-MAX key");
                        }
                    }
                    Ok(None) => {}
                }
            }
            i.spki.clone()
        }
    };
    // The signature itself.
    let sig_oid = alg_oid(&o.sig_alg)?;
    if sig_oid == oid_to_string(&oid_sig_max()) {
        if alg_has_params(&o.sig_alg) {
            return bad("U26 signatureAlgorithm must have no parameters");
        }
        let pk = match u26_key_from_spki(&signer_spki, true) {
            Ok(Some(pk)) if pk.profile == PROFILE_SIG_MAX => pk,
            Ok(_) => return bad("signer key is not a U26-SIG-MAX key"),
            Err(e) => return bad(format!("invalid signer key: {e}")),
        };
        return match sig::verify_explain(&pk, &o.tbs, &o.signature, ctx)? {
            sig::Verdict::Valid => Ok(Verdict { valid: true, reason: "ok".into() }),
            sig::Verdict::Invalid(r) => bad(format!("signature invalid: {r}")),
        };
    }
    // Any other algorithm: purecrypto.
    use purecrypto::x509::{AnyPublicKey, Error as XErr, SignatureAlgorithmIdentifier};
    let Ok(key) = AnyPublicKey::from_spki_der(&signer_spki) else {
        return bad(format!("unsupported algorithm (signer key {})", spki_alg_name(&signer_spki)));
    };
    let alg = match SignatureAlgorithmIdentifier::from_der(&o.sig_alg) {
        Ok(a) => a,
        Err(_) => return bad(format!("unsupported algorithm ({sig_oid})")),
    };
    match key.verify(&alg, &o.tbs, &o.signature) {
        Ok(()) => Ok(Verdict { valid: true, reason: "ok".into() }),
        Err(XErr::UnsupportedAlgorithm) => bad(format!(
            "unsupported algorithm ({})",
            oid_name(&sig_oid).map(str::to_string).unwrap_or(sig_oid)
        )),
        Err(_) => bad("signature invalid"),
    }
}

fn spki_alg_name(spki: &[u8]) -> String {
    let oid = Der::new(spki)
        .read_sequence()
        .ok()
        .and_then(|mut s| s.read_element().ok().and_then(|a| alg_oid(a).ok()))
        .unwrap_or_else(|| "?".into());
    oid_name(&oid).map(str::to_string).unwrap_or(oid)
}

// ------------------------------------------------------------------ JSON

fn json_alg(alg_der: &[u8]) -> String {
    let oid = alg_oid(alg_der).unwrap_or_else(|_| "?".into());
    let name = oid_name(&oid).unwrap_or("unknown");
    format!("{{\"name\":{},\"oid\":{}}}", quote(name), quote(&oid))
}

fn json_spki(spki: &[u8]) -> String {
    let mut out = String::from("{");
    let (oid, params, bits) = match Der::new(spki).read_sequence() {
        Ok(mut s) => {
            let alg = s.read_element().unwrap_or_default();
            let bits = s.read_bit_string().map(<[u8]>::to_vec).unwrap_or_default();
            let mut a = Der::new(alg);
            let (oid, params) = match a.read_sequence() {
                Ok(mut x) => {
                    let o = x.read_oid().map(oid_to_string).unwrap_or_default();
                    let p = x.read_element().map(<[u8]>::to_vec).ok();
                    (o, p)
                }
                Err(_) => (String::new(), None),
            };
            (oid, params, bits)
        }
        Err(_) => (String::new(), None, Vec::new()),
    };
    let _ = write!(
        out,
        "\"algorithm\":{{\"name\":{},\"oid\":{}}},\"keyBytes\":{}",
        quote(oid_name(&oid).unwrap_or("unknown")),
        quote(&oid),
        bits.len()
    );
    if let Ok(Some(pk)) = u26_key_from_spki(spki, false) {
        let _ = write!(
            out,
            ",\"u26\":{{\"kind\":{},\"profile\":{},\"profileName\":{},\"displayId\":{},\"components\":{}}}",
            quote(pk.kind().as_str()),
            pk.profile,
            quote(crate::components::profile_name(pk.profile)),
            quote(&display_id(&bits)),
            pk.parts.len()
        );
    } else if oid == "1.2.840.113549.1.1.1" {
        if let Ok(mut s) = Der::new(&bits).read_sequence() {
            if let Ok(n) = s.read_unsigned_integer_bytes() {
                let lead = n.iter().position(|&b| b != 0).unwrap_or(n.len());
                let nb = &n[lead..];
                let b = nb.len() * 8 - nb.first().map(|x| x.leading_zeros() as usize).unwrap_or(8);
                let _ = write!(out, ",\"rsaBits\":{b}");
            }
        }
    } else if oid == "1.2.840.10045.2.1" {
        if let Some(p) = params {
            if let Ok(o) = Der::new(&p).read_oid() {
                let c = oid_to_string(o);
                let _ = write!(out, ",\"curve\":{}", quote(oid_name(&c).unwrap_or(&c)));
            }
        }
    }
    out.push('}');
    out
}

fn json_general_names(v: &[u8]) -> String {
    let mut items = Vec::new();
    if let Ok(mut s) = Der::new(v).read_sequence() {
        while let Ok((t, c)) = s.read_any() {
            let item = match t {
                0x81 => format!("email:{}", String::from_utf8_lossy(c)),
                0x82 => format!("DNS:{}", String::from_utf8_lossy(c)),
                0x86 => format!("URI:{}", String::from_utf8_lossy(c)),
                0x87 => match c.len() {
                    4 => format!("IP:{}", std::net::Ipv4Addr::new(c[0], c[1], c[2], c[3])),
                    16 => format!("IP:{}", std::net::Ipv6Addr::from(<[u8; 16]>::try_from(c).unwrap())),
                    _ => format!("IP:{}", hex(c)),
                },
                0xA4 => format!("DirName:{}", name_to_string(c).unwrap_or_default()),
                _ => format!("[{}]:{}", t & 0x1f, hex(c)),
            };
            items.push(quote(&item));
        }
    }
    format!("[{}]", items.join(","))
}

fn json_ext(p: &Parsed, e: &Ext) -> String {
    let name = oid_name(&e.oid).unwrap_or("unknown");
    let value = match e.oid.as_str() {
        "2.5.29.19" => match p.basic_constraints() {
            Ok(Some((ca, pl))) => format!(
                "{{\"cA\":{ca},\"pathLen\":{}}}",
                pl.map(|x| x.to_string()).unwrap_or_else(|| "null".into())
            ),
            _ => "null".into(),
        },
        "2.5.29.15" => match p.key_usage() {
            Ok(Some(k)) => format!(
                "[{}]",
                (0..9).filter(|i| k & (1 << i) != 0).map(|i| quote(ku::NAMES[i])).collect::<Vec<_>>().join(",")
            ),
            _ => "null".into(),
        },
        "2.5.29.37" => {
            let mut v = Vec::new();
            if let Ok(mut s) = Der::new(&e.value).read_sequence() {
                while let Ok(o) = s.read_oid() {
                    let d = oid_to_string(o);
                    v.push(quote(oid_name(&d).unwrap_or(&d)));
                }
            }
            format!("[{}]", v.join(","))
        }
        "2.5.29.17" | "2.5.29.18" => json_general_names(&e.value),
        "2.5.29.14" => match Der::new(&e.value).read_octet_string() {
            Ok(k) => quote(&hex(k)),
            Err(_) => "null".into(),
        },
        "2.5.29.35" => {
            let mut kid = None;
            if let Ok(mut s) = Der::new(&e.value).read_sequence() {
                while let Ok((t, c)) = s.read_any() {
                    if t == 0x80 {
                        kid = Some(hex(c));
                    }
                }
            }
            format!("{{\"keyIdentifier\":{}}}", kid.map(|k| quote(&k)).unwrap_or_else(|| "null".into()))
        }
        _ => quote(&hex(&e.value[..e.value.len().min(64)])),
    };
    format!(
        "{{\"name\":{},\"oid\":{},\"critical\":{},\"value\":{}}}",
        quote(name),
        quote(&e.oid),
        e.critical,
        value
    )
}

/// Parses a certificate / CSR / CRL (DER or PEM) into a JSON object.
pub fn parse_json(input: &[u8]) -> Result<String> {
    let p = parse(input)?;
    let mut o = String::from("{");
    let name_str = |n: &[u8]| -> String {
        if n.is_empty() {
            "null".into()
        } else {
            quote(&name_to_string(n).unwrap_or_else(|e| format!("<{e}>")))
        }
    };
    let _ = write!(o, "\"kind\":{},\"version\":{}", quote(p.kind.as_str()), p.version);
    if !p.serial.is_empty() {
        let _ = write!(o, ",\"serial\":{}", quote(&hex(&p.serial)));
    }
    let _ = write!(o, ",\"subject\":{},\"issuer\":{}", name_str(&p.subject), name_str(&p.issuer));
    if let Some(nb) = p.not_before {
        let (a, b) = if p.kind == ObjKind::Crl { ("thisUpdate", "nextUpdate") } else { ("notBefore", "notAfter") };
        let na = p.not_after.map(|t| quote(&iso_time(t))).unwrap_or_else(|| "null".into());
        let nau = p.not_after.map(|t| t.to_string()).unwrap_or_else(|| "null".into());
        let _ = write!(
            o,
            ",\"validity\":{{\"{a}\":{},\"{b}\":{na},\"{a}Unix\":{nb},\"{b}Unix\":{nau}}}",
            quote(&iso_time(nb))
        );
    }
    if !p.spki.is_empty() {
        let _ = write!(o, ",\"publicKey\":{}", json_spki(&p.spki));
    }
    let _ = write!(o, ",\"signatureAlgorithm\":{}", json_alg(&p.sig_alg));
    let exts: Vec<String> = p.extensions.iter().map(|e| json_ext(&p, e)).collect();
    let _ = write!(o, ",\"extensions\":[{}]", exts.join(","));
    if p.kind == ObjKind::Csr {
        let attrs: Vec<String> = p
            .attributes
            .iter()
            .map(|(oid, vals)| {
                let mut a = format!("{{\"name\":{},\"oid\":{}", quote(oid_name(oid).unwrap_or("unknown")), quote(oid));
                if *oid == oid_to_string(&oid_at_signing_key()) {
                    if let Ok(e) = Der::new(vals).read_element() {
                        let _ = write!(a, ",\"publicKey\":{}", json_spki(e));
                    }
                }
                a.push('}');
                a
            })
            .collect();
        let _ = write!(o, ",\"attributes\":[{}]", attrs.join(","));
    }
    if p.kind == ObjKind::Crl {
        let _ = write!(o, ",\"revokedCount\":{}", p.revoked);
    }
    let _ = write!(
        o,
        ",\"sizes\":{{\"total\":{},\"tbs\":{},\"publicKeyInfo\":{},\"signature\":{}}}",
        p.der.len(),
        p.tbs.len(),
        p.spki.len(),
        p.signature.len()
    );
    let fp = |b: &[u8]| quote(&hex(&purecrypto::hash::sha256(b)));
    let _ = write!(o, ",\"fingerprints\":{{\"sha256\":{}", fp(&p.der));
    if !p.spki.is_empty() {
        let _ = write!(o, ",\"publicKeySha256\":{}", fp(&p.spki));
    }
    o.push_str("}}");
    Ok(o)
}

// ------------------------------------------------------------------ PEM

/// PEM encoding (RFC 7468, 64-column base64).
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    der::pem_encode(label, der)
}

/// Every PEM block in `text`: `(label, bytes)`.
pub fn pem_decode(text: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + 11..];
        let end_label = after.find("-----").ok_or_else(|| Error::decode("unterminated PEM header"))?;
        let label = after[..end_label].to_string();
        let body_start = &after[end_label + 5..];
        let end_marker = format!("-----END {label}-----");
        let end = body_start.find(&end_marker).ok_or_else(|| Error::decode(format!("missing END {label}")))?;
        let b64: String = body_start[..end].chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = der::base64_decode(&b64).map_err(|_| Error::decode("bad base64 in PEM"))?;
        out.push((label, bytes));
        rest = &body_start[end + end_marker.len()..];
    }
    if out.is_empty() {
        return Err(Error::decode("no PEM block found"));
    }
    Ok(out)
}

/// The PEM label for a U26 object type (docs/x509.md).
pub fn u26_label(obj_type: u8) -> Option<&'static str> {
    Some(match obj_type {
        obj::SIG_PUB | obj::KEM_PUB | obj::NIKE_PUB => "U26 PUBLIC KEY",
        obj::SIG_PRIV | obj::KEM_PRIV | obj::NIKE_PRIV => "U26 PRIVATE KEY",
        obj::PROTECTED => "U26 ENCRYPTED PRIVATE KEY",
        obj::SIGNATURE => "U26 SIGNATURE",
        obj::ENC_MSG => "U26 MESSAGE",
        obj::BUNDLE => "U26 BUNDLE",
        _ => return None,
    })
}

/// The PEM label an object should carry: from the U26 header, or the standard
/// label for a certificate / CSR / CRL.
pub fn label_for(object: &[u8]) -> Result<&'static str> {
    if object.len() >= 6 && object[..4] == MAGIC[..] {
        return u26_label(object[5]).ok_or_else(|| Error::param("this U26 object type has no PEM label"));
    }
    Ok(parse(object)?.kind.pem_label())
}

/// PEM text of any U26 object or X.509 structure.
pub fn to_pem(object: &[u8]) -> Result<String> {
    Ok(pem_encode(label_for(object)?, object))
}

/// Checks that a PEM label agrees with the bytes it wraps.
pub fn check_label(label: &str, bytes: &[u8]) -> Result<()> {
    let is_u26 = label.starts_with("U26 ");
    if is_u26 {
        if bytes.len() < 6 || bytes[..4] != MAGIC[..] || u26_label(bytes[5]) != Some(label) {
            return Err(Error::decode(format!("PEM label {label} does not match the object header")));
        }
    } else if let Ok(p) = parse(bytes) {
        if matches!(label, "CERTIFICATE" | "CERTIFICATE REQUEST" | "X509 CRL") && p.kind.pem_label() != label {
            return Err(Error::decode(format!("PEM label {label} does not match a {}", p.kind.as_str())));
        }
    }
    Ok(())
}

/// Reads an object given as PEM (first block, label checked) or raw binary.
pub fn read_object(input: &[u8]) -> Result<Vec<u8>> {
    input_bytes(input)
}
