//! hmac.rs — compatibility boundary for SHA-256 and HMAC-SHA256 over `ring`.
//!
//! Warden authenticates heartbeat beats and audit-chain records so an attacker
//! who reads a collector URL or audit file cannot forge a "still alive" ping or
//! rewrite history. Those primitives are provided by the pinned audited `ring`
//! crate (the same provider used by [`crate::crypto`] and [`crate::tls`]); this
//! module preserves the existing public API and wire bytes for callers.
//!
//! `zeroize` is used for caller-owned key/pad buffers. Ring owns its internal
//! digest/HMAC contexts and does not document a zeroization guarantee for them,
//! so this wrapper makes no claim that ring's internal state is wiped on drop.
//!
//! This is a MAC for liveness authentication and tamper evidence, not
//! confidentiality — the beat body is not secret, only its origin and freshness
//! are. A monotonic sequence number inside the signed body gives the off-box
//! verifier replay detection.

use ring::digest::{Context, SHA256};
use ring::hmac::{self, HMAC_SHA256};
use zeroize::Zeroize;

/// SHA-256 of `msg`. 32-byte digest.
pub fn sha256(msg: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&SHA256, msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Streaming SHA-256 hasher (FIPS-180-4) for hashing executables in bounded
/// fixed-size chunks without loading whole binaries into memory.
///
/// The internal context is owned by `ring`; `Clone` snapshots the streaming
/// state and `Debug` deliberately prints no internal state.
#[derive(Clone)]
pub struct Sha256Hasher {
    ctx: Context,
}

impl std::fmt::Debug for Sha256Hasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sha256Hasher")
            .field("algorithm", &"SHA-256")
            .finish_non_exhaustive()
    }
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            ctx: Context::new(&SHA256),
        }
    }

    pub fn update(&mut self, input: &[u8]) {
        self.ctx.update(input);
    }

    pub fn finalize(self) -> [u8; 32] {
        let digest = self.ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

/// Zeroize a caller-owned buffer before it is dropped or reused.
///
/// Delegates to the pinned `zeroize` crate, which uses volatile writes and a
/// compiler fence so the optimizer cannot elide the wipe on dead storage.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.zeroize();
}

/// Constant-time byte-slice equality to prevent timing side-channels when
/// verifying authentication tags or shared tokens.
#[allow(deprecated)] // ring exposes its constant-time slice compare through this alias.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    ring::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// HMAC-SHA256(key, msg) per RFC 2104. 32-byte tag.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(HMAC_SHA256, key);
    let tag = hmac::sign(&key, msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Constant-time verification of an HMAC-SHA256 tag.
#[allow(dead_code)]
pub fn verify_hmac_sha256(key: &[u8], msg: &[u8], expected_tag: &[u8; 32]) -> bool {
    let key = hmac::Key::new(HMAC_SHA256, key);
    hmac::verify(&key, msg, expected_tag).is_ok()
}

/// Lowercase hex of a byte slice — the wire form for the beat's MAC + fields.
pub fn hex(bytes: &[u8]) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_answers() {
        // NIST FIPS-180-4 examples.
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn streaming_matches_one_shot_across_chunk_boundaries() {
        let data: Vec<u8> = (0..300u32).map(|i| (i * 37) as u8).collect();
        for len in [0usize, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 300] {
            let expected = sha256(&data[..len]);
            for chunk in [1usize, 7, 32, 63, 64, 65, 256] {
                let mut hasher = Sha256Hasher::new();
                for part in data[..len].chunks(chunk) {
                    hasher.update(part);
                }
                assert_eq!(
                    hasher.finalize(),
                    expected,
                    "len={len} chunk={chunk} streaming SHA-256 must match one-shot"
                );
            }
        }
    }

    #[test]
    fn clone_and_debug_preserve_streaming_state_without_leaking_it() {
        let mut original = Sha256Hasher::new();
        original.update(b"shared prefix");
        let clone = original.clone();
        let mut original = original;
        original.update(b"-one");
        let mut clone = clone;
        clone.update(b"-two");
        assert_eq!(original.finalize(), sha256(b"shared prefix-one"));
        assert_eq!(clone.finalize(), sha256(b"shared prefix-two"));

        let debug = format!("{:?}", Sha256Hasher::new());
        assert!(debug.contains("Sha256Hasher"));
        assert!(debug.contains("SHA-256"));
    }

    #[test]
    fn hmac_sha256_rfc4231_vectors() {
        // RFC 4231 test case 1: key = 0x0b*20, data = "Hi There".
        let key = [0x0bu8; 20];
        assert_eq!(
            hex(&hmac_sha256(&key, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 test case 2: key = "Jefe", data = "what do ya want for nothing?".
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hmac_handles_a_key_longer_than_the_block() {
        // RFC 4231 test case 6 key: 131 bytes of 0xaa — exercises the key-hash path.
        let key = [0xaau8; 131];
        assert_eq!(
            hex(&hmac_sha256(
                &key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn ct_eq_and_verify_hmac_reject_tampering() {
        let key = b"warden-heartbeat-key";
        let msg = b"seq=42&host=node-1";
        let tag = hmac_sha256(key, msg);
        assert!(verify_hmac_sha256(key, msg, &tag));
        assert!(ct_eq(&tag, &tag));

        for index in [0usize, 15, 31] {
            let mut flipped = tag;
            flipped[index] ^= 0x01;
            assert!(!verify_hmac_sha256(key, msg, &flipped));
            assert!(!ct_eq(&tag, &flipped));
        }
        assert!(!verify_hmac_sha256(b"wrong-key", msg, &tag));
        assert!(!ct_eq(&tag, &tag[..31]));
        assert!(!ct_eq(&tag[..31], &tag));
    }

    #[test]
    fn zeroize_bytes_clears_caller_owned_buffer() {
        let mut secret = [0x5au8; 48];
        zeroize_bytes(&mut secret);
        assert!(secret.iter().all(|&b| b == 0));
    }
}
