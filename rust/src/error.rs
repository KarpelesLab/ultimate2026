//! Error type shared by every U26 operation.

use core::fmt;

/// Everything that can go wrong in U26.
///
/// The variants separate the three outcomes the interop contract (docs/cli.md)
/// distinguishes: malformed input ([`Error::Decode`], [`Error::Param`]), a failed
/// cryptographic check ([`Error::Crypto`], [`Error::Component`]) and a component
/// this build cannot run ([`Error::Unsupported`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Malformed or non-canonical encoding (SPEC §1 principle 6).
    Decode(String),
    /// A component listed in the registry has no implementation in purecrypto
    /// at the pinned revision. Carries the component's `alg_id`.
    Unsupported(u16),
    /// A component primitive failed (invalid key, degenerate output, ...).
    Component { alg: u16, msg: String },
    /// A cryptographic check failed: bad signature, failed decryption, rejected
    /// bundle, failed handshake.
    Crypto(String),
    /// Invalid parameter supplied by the caller.
    Param(String),
}

impl Error {
    pub(crate) fn decode(msg: impl Into<String>) -> Self {
        Error::Decode(msg.into())
    }
    pub(crate) fn crypto(msg: impl Into<String>) -> Self {
        Error::Crypto(msg.into())
    }
    pub(crate) fn param(msg: impl Into<String>) -> Self {
        Error::Param(msg.into())
    }
    pub(crate) fn comp(alg: u16, msg: impl Into<String>) -> Self {
        Error::Component { alg, msg: msg.into() }
    }

    /// True for [`Error::Unsupported`].
    pub fn is_unsupported(&self) -> bool {
        matches!(self, Error::Unsupported(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Decode(m) => write!(f, "decode error: {m}"),
            Error::Unsupported(a) => write!(
                f,
                "unsupported component 0x{a:04x} ({}): not available in purecrypto",
                crate::components::name(*a)
            ),
            Error::Component { alg, msg } => {
                write!(f, "component 0x{alg:04x} ({}): {msg}", crate::components::name(*alg))
            }
            Error::Crypto(m) => write!(f, "{m}"),
            Error::Param(m) => write!(f, "invalid parameter: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// Result alias.
pub type Result<T> = core::result::Result<T, Error>;
