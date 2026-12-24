//! crypto.rs — Ed25519 verification boundary for the agent.
//!
//! Warden's cryptographic primitives come from the pinned audited `ring`
//! crate rather than hand-written implementations: this module owns detached
//! Ed25519 verification (`ring::signature::ED25519`), [`crate::hmac`] preserves
//! the SHA-256/HMAC-SHA256 compatibility surface over `ring::digest` and
//! `ring::hmac`, and [`crate::tls`] uses `rustls` with the same `ring` provider.
//! No bespoke cryptographic primitive remains in the daemon, and it does not
//! link the host's `libssl`/`libcrypto`.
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
