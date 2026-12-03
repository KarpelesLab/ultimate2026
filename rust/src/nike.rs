//! SPEC §7.1: U26-NIKE static non-interactive key agreement.

use crate::components::{self, Kind};
use crate::encoding::Put;
use crate::error::{Error, Result};
use crate::keys::{PrivateKey, PublicKey};
use crate::sym::tkdf;

/// `NIKE(SK_self, PK_peer)` → 64 bytes. Validates `peer` completely unless
/// `validate_peer` is false (the caller already did, e.g. on decode).
pub fn agree_parts(sk: &PrivateKey, peer: &PublicKey, validate_peer: bool) -> Result<(Vec<u8>, Vec<(u16, Vec<u8>)>)> {
    if sk.kind() != Kind::Nike || peer.kind() != Kind::Nike {
        return Err(Error::param("NIKE requires NIKE keys"));
    }
    if sk.profile() != peer.profile {
        return Err(Error::crypto("NIKE profile mismatch"));
    }
    components::require_supported(sk.profile())?;
    if validate_peer {
        peer.validate().map_err(|e| Error::crypto(format!("peer key rejected: {e}")))?;
    }
    let mut zs = Vec::with_capacity(sk.parts.len());
    for ((a, sk_i), (a_p, pk_i)) in sk.parts.iter().zip(&peer.parts) {
        if a != a_p {
            return Err(Error::crypto("NIKE component mismatch"));
        }
        let c = components::nike(*a).expect("registered");
        let z = c.dh_prevalidated(sk_i, pk_i).map_err(|e| match e {
            Error::Unsupported(x) => Error::Unsupported(x),
            e => Error::crypto(format!("{e}")),
        })?;
        zs.push((*a, z));
    }
    let f_self = sk.public.fingerprint();
    let f_peer = peer.fingerprint();
    let (lo, hi) = if f_self <= f_peer { (f_self, f_peer) } else { (f_peer, f_self) };
    let mut t = Vec::new();
    t.put(b"U26-NIKE-v1");
    t.put_u16(sk.profile());
    t.put(&lo);
    t.put(&hi);
    for (a, z) in &zs {
        t.put_u16(*a);
        t.put_lbytes(z);
    }
    Ok((tkdf(&t, b"U26-NIKE-v1 combine", 64), zs))
}

/// `NIKE(SK_self, PK_peer)` with full peer validation.
pub fn agree(sk: &PrivateKey, peer: &PublicKey) -> Result<Vec<u8>> {
    agree_parts(sk, peer, true).map(|(k, _)| k)
}
