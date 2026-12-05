#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use warden::dpi_meta::{
    analyze_dns_domain, analyze_tls_threat, decode_dpi_frame, extract_domains_from_cmdline,
    parse_dns_message, parse_tls_client_hello,
};

#[derive(Arbitrary, Debug)]
struct DpiFuzzInput<'a> {
    raw_tls: &'a [u8],
    raw_dns: &'a [u8],
    raw_frame: &'a [u8],
    now_ns: u64,
    domain: &'a str,
    cmdline: &'a str,
}

fuzz_target!(|input: DpiFuzzInput<'_>| {
    if let Some(hello) = parse_tls_client_hello(input.raw_tls) {
        let _ = analyze_tls_threat(&hello);
    }
    let _ = parse_dns_message(input.raw_dns);
    let _ = decode_dpi_frame(input.raw_frame, input.now_ns);
    let _ = analyze_dns_domain(input.domain);
    let _ = extract_domains_from_cmdline(input.cmdline);
});
