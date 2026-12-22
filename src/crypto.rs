//! crypto.rs — the single cryptography boundary for the agent.
//!
//! Every primitive Warden relies on for authentication lives behind this
//! module so the implementation can be replaced without touching protocol,
//! policy or transport code. The backend is `ring`, an audited Rust
//! implementation pinned through `Cargo.lock`:
//!
//! * detached Ed25519 verification for cloud policy bundles, remote commands
//!   and key rotations (`ring::signature::ED25519`).
//!
//! TLS is likewise confined to [`crate::tls`], which uses `rustls` with the same
//! `ring` provider. No bespoke cryptographic primitive is implemented here:
//! hand-written signature or record-layer code is not a hardening step, and the
//! daemon no longer links the host's `libssl`/`libcrypto`.
//!
//! Safety contract: private keys never enter this module (Ed25519 verification
//! uses public keys only); every failure path returns `false`, never a partial
//! or optimistic verification.

use ring::signature::{UnparsedPublicKey, ED25519};

/// Decode a hexadecimal string into raw bytes, rejecting odd lengths or non-hex digits.
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let bytes = s.trim().as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Verify a detached Ed25519 signature (64-byte hex) over `msg` against a 32-byte
/// Ed25519 public key (hex) using `ring`.
pub fn verify_ed25519_hex(pub_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let Some(pub_bytes) = decode_hex(pub_hex) else {
        return false;
    };
    let Some(sig_bytes) = decode_hex(sig_hex) else {
        return false;
    };
    if pub_bytes.len() != 32 || sig_bytes.len() != 64 {
        return false;
    }
    UnparsedPublicKey::new(&ED25519, pub_bytes.as_slice())
        .verify(msg, sig_bytes.as_slice())
        .is_ok()
}
