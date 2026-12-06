#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use warden::config::{classify_uplink, url_host, Config};
use warden::egress::compile_cidr_key;

#[derive(Arbitrary, Debug)]
struct ConfigEgressInput<'a> {
    raw_toml: &'a str,
    page_size: u32,
    url: &'a str,
    cidr: &'a str,
    cgroup_id: u64,
}

fuzz_target!(|input: ConfigEgressInput<'_>| {
    if let Ok(cfg) = toml::from_str::<Config>(input.raw_toml) {
        let _ = cfg.validate();
        let _ = cfg.runtime.effective_ring_bytes(input.page_size);
        let _ = cfg.runtime.ring_size_problem(input.page_size);
    }
    let _ = url_host(input.url);
    let _ = classify_uplink(input.url);
    let _ = compile_cidr_key(input.cidr, input.cgroup_id);
});
