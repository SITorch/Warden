#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use warden::cloud_sync::{compute_bundle_digest, parse_rfc3339_unix};
use warden::crypto::{decode_hex, verify_ed25519_hex};

#[derive(Arbitrary, Debug)]
struct CloudSyncFuzzInput<'a> {
    hex_str: &'a str,
    ts_str: &'a str,
    pub_hex: &'a str,
    sig_hex: &'a str,
    msg: &'a [u8],
    tenant_id: &'a str,
    version: i64,
    scope_type: &'a str,
    scope_id: &'a str,
    rules_toml: &'a str,
    ioc_csv: &'a str,
    raw_exceptions_json: &'a str,
}

fuzz_target!(|input: CloudSyncFuzzInput<'_>| {
    let _ = decode_hex(input.hex_str);
    let _ = parse_rfc3339_unix(input.ts_str);
    let _ = verify_ed25519_hex(input.pub_hex, input.msg, input.sig_hex);
    let _ = compute_bundle_digest(
        input.tenant_id,
        input.version,
        input.scope_type,
        input.scope_id,
        input.rules_toml,
        input.ioc_csv,
        input.raw_exceptions_json,
    );
});
