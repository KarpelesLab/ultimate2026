//! SPEC §2.1 / §4: byte encodings and the common object header.

use crate::error::{Error, Result};

/// `"U26!"`.
pub const MAGIC: &[u8; 4] = b"U26!";
/// Object format version.
pub const VERSION: u8 = 0x01;

/// Object types (SPEC §4).
pub mod obj {
    pub const SIG_PUB: u8 = 0x01;
    pub const SIG_PRIV: u8 = 0x02;
    pub const KEM_PUB: u8 = 0x03;
    pub const KEM_PRIV: u8 = 0x04;
    pub const SIGNATURE: u8 = 0x05;
    pub const ENC_MSG: u8 = 0x06;
    pub const BUNDLE: u8 = 0x07;
    pub const PROTECTED: u8 = 0x08;
    pub const NIKE_PUB: u8 = 0x09;
    pub const NIKE_PRIV: u8 = 0x0A;
    pub const HS_MSG: u8 = 0x0B;
}

/// `Header = "U26!" || u8(1) || u8(type)`.
pub fn header(obj_type: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(6);
    v.extend_from_slice(MAGIC);
    v.push(VERSION);
    v.push(obj_type);
    v
}

/// Append helpers (big-endian integers, `bytes(x) = u32(len) || x`).
pub trait Put {
    fn put_u8(&mut self, v: u8);
    fn put_u16(&mut self, v: u16);
    fn put_u32(&mut self, v: u32);
    fn put_u64(&mut self, v: u64);
    fn put(&mut self, b: &[u8]);
    fn put_lbytes(&mut self, b: &[u8]);
}

impl Put for Vec<u8> {
    fn put_u8(&mut self, v: u8) {
        self.push(v);
    }
    fn put_u16(&mut self, v: u16) {
        self.extend_from_slice(&v.to_be_bytes());
    }
    fn put_u32(&mut self, v: u32) {
        self.extend_from_slice(&v.to_be_bytes());
    }
    fn put_u64(&mut self, v: u64) {
        self.extend_from_slice(&v.to_be_bytes());
    }
    fn put(&mut self, b: &[u8]) {
        self.extend_from_slice(b);
    }
    fn put_lbytes(&mut self, b: &[u8]) {
        self.put_u32(u32::try_from(b.len()).expect("field longer than 2^32-1 bytes"));
        self.extend_from_slice(b);
    }
}

/// `bytes(x)` as a fresh vector.
pub fn lbytes(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + b.len());
    v.put_lbytes(b);
    v
}

/// Strict sequential parser: every read is bounds checked, [`Reader::end`]
/// rejects trailing data.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(Error::decode("truncated input"));
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    pub fn take_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take_array()?))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take_array()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take_array()?))
    }
    pub fn lbytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    /// Reads and checks a header of the given type.
    pub fn header(&mut self, obj_type: u8) -> Result<()> {
        let t = self.any_header()?;
        if t != obj_type {
            return Err(Error::decode(format!(
                "wrong object type 0x{t:02x}, expected 0x{obj_type:02x}"
            )));
        }
        Ok(())
    }
    /// Reads a header and returns its type.
    pub fn any_header(&mut self) -> Result<u8> {
        if self.take(4)? != MAGIC {
            return Err(Error::decode("bad magic"));
        }
        if self.u8()? != VERSION {
            return Err(Error::decode("unsupported version"));
        }
        self.u8()
    }
    pub fn end(&self) -> Result<()> {
        if self.pos != self.data.len() {
            return Err(Error::decode("trailing bytes"));
        }
        Ok(())
    }
}

/// XORs `b` into `a` (equal lengths).
pub fn xor_into(a: &mut [u8], b: &[u8]) {
    assert_eq!(a.len(), b.len(), "xor length mismatch");
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= *y;
    }
}

/// Constant-time equality of two byte strings (length is public).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    // Avoid an early exit and keep the comparison branch-free.
    core::hint::black_box(d) == 0
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * b.len());
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Parses hex (either case). Errors on odd length or bad digits.
pub fn unhex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(Error::decode("odd-length hex"));
    }
    let d = |c: u8| -> Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(Error::decode("bad hex digit")),
        }
    };
    s.as_bytes().chunks(2).map(|p| Ok((d(p[0])? << 4) | d(p[1])?)).collect()
}
