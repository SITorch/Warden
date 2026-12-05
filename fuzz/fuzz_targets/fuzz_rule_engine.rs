#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use warden::detect::{FindingType, ProcessInfo};
use warden::rule_engine::CustomRuleEngine;

#[derive(Arbitrary, Debug)]
struct RuleFuzzInput<'a> {
    toml_pack: &'a str,
    event_type: &'a str,
    comm: &'a str,
    exe: &'a str,
    cmdline: &'a str,
    dst_ip: Option<&'a str>,
    dst_port: Option<u16>,
    path: Option<&'a str>,
    pid: u32,
    uid: u32,
}

fuzz_target!(|input: RuleFuzzInput<'_>| {
    let mut engine = CustomRuleEngine::with_builtin_pack();
    let _ = engine.load_toml(input.toml_pack);

    let proc_info = ProcessInfo {
        pid: input.pid,
        ppid: 1,
        uid: input.uid,
        comm: input.comm.to_string(),
        exe: Some(input.exe.to_string()),
        cmdline: Some(input.cmdline.to_string()),
        cwd: None,
        container_id: None,
    };

    let _ = engine.evaluate(
        FindingType::ExecSuspicious,
        input.event_type,
        &proc_info,
        input.dst_ip,
        input.dst_port,
        input.path,
        None,
    );
});
