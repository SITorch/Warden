#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use warden::cloud_sync::{
    compute_bundle_digest, decode_hex, parse_rfc3339_unix, verify_ed25519_hex,
};

#[derive(Arbitrary, Debug)]
struct CloudSyncFuzzInput<'a> {
    hex_str: &'a str,
    ts_str: &'a str,
    pub_hex: &'a str,
    sig_hex: &'a str,
    msg: &'a [u8],
    digest_version: u64,
    digest_items: Vec<&'a str>,
}

fuzz_target!(|input: CloudSyncFuzzInput<'_>| {
    let _ = decode_hex(input.hex_str);
    let _ = parse_rfc3339_unix(input.ts_str);
    let _ = verify_ed25519_hex(input.pub_hex, input.msg, input.sig_hex);
    let items: Vec<String> = input
        .digest_items
        .iter()
        .take(32)
        .map(|s| (*s).to_string())
        .collect();
    let _ = compute_bundle_digest(input.digest_version, &items);
});
