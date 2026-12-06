#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use warden::binary_provenance::{
    decode_vfs_cap_xattr, parse_elf_build_id, parse_ima_measurement_line,
};
use warden::cloud_ai_defense::analyze_cloud_ai_file_access;
use warden::detect::ProcessInfo;
use warden::enterprise_guard::analyze_web_enterprise_threat;
use warden::fleet_context::{enrich_k8s_workload_from_env_bytes, parse_container_context};
use warden::ioc_engine::IocEngine;

#[derive(Arbitrary, Debug)]
struct BinaryEnterpriseInput<'a> {
    raw_elf: &'a [u8],
    raw_xattr: &'a [u8],
    ima_line: &'a str,
    cgroup: &'a str,
    raw_environ: &'a [u8],
    path: &'a str,
    comm: &'a str,
    ioc_lines: &'a str,
    ioc_json: &'a str,
    query_ip: &'a str,
    query_domain: &'a str,
    query_ja4: &'a str,
    query_sha256: &'a str,
}

fuzz_target!(|input: BinaryEnterpriseInput<'_>| {
    // 1. Binary ELF Note & Kernel VFS Capability xattr parsers
    let _ = parse_elf_build_id(input.raw_elf);
    let _ = decode_vfs_cap_xattr(input.raw_xattr);
    let _ = parse_ima_measurement_line(input.ima_line);

    // 2. K8s / Container cgroup & /proc/<pid>/environ parser
    if let Some(mut ctx) = parse_container_context(input.cgroup) {
        enrich_k8s_workload_from_env_bytes(&mut ctx, input.raw_environ);
    }

    // 3. Enterprise Web-Tier & Cloud/AI Sandbox Defense
    let _ = analyze_web_enterprise_threat(input.path, input.comm);
    let proc_info = ProcessInfo {
        pid: 4242,
        ppid: 1,
        uid: 1000,
        comm: input.comm.to_string(),
        exe: Some(input.path.to_string()),
        cmdline: Some(input.ima_line.to_string()),
        cgroup: Some(input.cgroup.to_string()),
        starttime: Some(12345),
    };
    let _ = analyze_cloud_ai_file_access(input.path, &proc_info, &[]);

    // 4. IOC Engine (text feed, JSON feed, CIDR/IP/Domain/JA4/SHA256 matching)
    let mut ioc = IocEngine::new();
    let _ = ioc.load_feed_lines("fuzz-feed", input.ioc_lines);
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(input.ioc_json) {
        let _ = ioc.load_json_iocs("fuzz-json", &val);
    }
    let _ = ioc.match_ip(input.query_ip);
    let _ = ioc.match_domain(input.query_domain);
    let _ = ioc.match_ja4(input.query_ja4);
    let _ = ioc.match_sha256(input.query_sha256);
});
