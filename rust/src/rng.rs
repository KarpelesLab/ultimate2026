//! SPEC §2.1: `rng(n)`.
//!
//! Native builds draw from purecrypto's `OsRng` (getrandom(2) on Linux). On
//! `wasm32-unknown-unknown` with the `wasm` feature, entropy comes from the
//! browser's `crypto.getRandomValues` through wasm-bindgen, so the module needs
//! no extra host import; without the `wasm` feature, purecrypto's own wasm
//! backend is used (it imports `purecrypto.random_get` from the embedder).

use purecrypto::rng::{CryptoRng, RngCore};

/// The CSPRNG handed to every purecrypto primitive.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rng;

#[cfg(not(all(target_arch = "wasm32", feature = "wasm")))]
impl RngCore for Rng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        purecrypto::rng::OsRng.fill_bytes(dest)
    }
}

#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
mod js {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen(inline_js = "export function u26_fill(buf) { \
        const c = globalThis.crypto; \
        for (let o = 0; o < buf.length; o += 65536) { \
            c.getRandomValues(buf.subarray(o, Math.min(buf.length, o + 65536))); \
        } }")]
    extern "C" {
        pub fn u26_fill(buf: &mut [u8]);
    }
}

#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
impl RngCore for Rng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if dest.is_empty() {
            return;
        }
        // Poison, fill, then make sure the host wrote something: a silent
        // no-op glue must not hand out zero keys.
        dest.fill(0xA5);
        js::u26_fill(dest);
        if dest.len() >= 16 && dest.iter().all(|&b| b == 0xA5) {
            panic!("u26: crypto.getRandomValues did not fill the buffer");
        }
    }
}

impl CryptoRng for Rng {}

/// `rng(n)`.
pub fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    Rng.fill_bytes(&mut v);
    v
}

/// `rng(N)` into a fixed array.
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut v = [0u8; N];
    Rng.fill_bytes(&mut v);
    v
}

