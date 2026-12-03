//! ultimate2026 (U26): composite public-key schemes where the whole assembly
//! survives as long as any one component algorithm does (SPEC.md v0.2).
//!
//! Built on purecrypto (pure Rust). Components purecrypto does not implement
//! are registered but return [`Error::Unsupported`]; see `COMPAT.md`.
//!
//! The library does no I/O and reads no clock (time is passed in), so it builds
//! for `wasm32-unknown-unknown`; the `wasm` feature adds a wasm-bindgen API.

pub mod bundle;
pub mod components;
pub mod enc;
pub mod encoding;
pub mod error;
pub mod hs;
pub mod kem;
pub mod keys;
pub mod nike;
pub mod protect;
pub mod rng;
pub mod sig;
pub mod sym;
pub mod vectors;
pub mod x509;

#[cfg(feature = "wasm")]
pub mod wasm;

pub use error::{Error, Result};
pub use keys::{PrivateKey, PublicKey, fpr, generate};
