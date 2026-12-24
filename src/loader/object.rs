//! object.rs - compile-time embedded eBPF CO-RE object identity helpers.

use aya::include_bytes_aligned;

/// The CO-RE object, baked in at compile time. Rebuilt by the Makefile's
/// `clang -target bpf` step before every `cargo build`.
pub(super) static WARDEN_OBJ: &[u8] =
    include_bytes_aligned!(concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/warden.bpf.o"));

/// The embedded object bytes. Exposed so the privileged broker verifies the
/// exact object the core was built from before loading anything into the kernel.
pub fn obj_bytes() -> &'static [u8] {
    WARDEN_OBJ
}

/// Length of the embedded object — surfaced by `--check` as a wiring smoke test
/// that doesn't require kernel privileges.
pub fn obj_len() -> usize {
    WARDEN_OBJ.len()
}

/// FNV-1a/64 over the embedded object, printed by `--doctor` and `--version`.
///
/// Length alone cannot tell two builds of the same file apart, and §51 of the
/// report shows why that matters here: a comment-only edit to `bpf/warden.bpf.c`
/// changes the object's bytes (DWARF line info) while leaving its size exactly as it
/// was — 1 211 600 for a long run of builds, 1 216 656 from the W2K-29 exe-inode stamp
/// onward. A digest is the cheapest way for an operator to answer "WHICH object
/// is in this binary" without loading anything. Not a security hash — it
/// distinguishes builds, it does not authenticate them.
pub fn obj_fingerprint() -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in WARDEN_OBJ {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
