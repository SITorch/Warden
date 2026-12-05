#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use warden::bridge::timens_offsets_are_nonzero;
use warden::c2::{C2Detector, ConnectSample};
use warden::config::C2Rules;
use warden::net_snap::{parse_table, Table};

#[derive(Arbitrary, Debug)]
struct NetParsersFuzzInput<'a> {
    proc_net_table: &'a str,
    table_sel: u8,
    timens_body: &'a str,
    samples: Vec<(u64, u32, &'a str, Option<u16>)>,
}

fuzz_target!(|input: NetParsersFuzzInput<'_>| {
    let table = match input.table_sel % 5 {
        0 => Table::Tcp,
        1 => Table::Tcp6,
        2 => Table::Udp,
        3 => Table::Udp6,
        _ => Table::Unix,
    };
    let _ = parse_table(input.proc_net_table, table);
    let _ = timens_offsets_are_nonzero(input.timens_body);

    let mut detector = C2Detector::new(C2Rules::default());
    for (ts_ns, pid, dest, port) in input.samples.iter().take(16) {
        let sample = ConnectSample {
            ts_ns: *ts_ns,
            pid: *pid,
            starttime: Some(42),
            destination: (*dest).to_string(),
            port: *port,
        };
        let _ = detector.observe(&sample, Some(0.0));
    }
});
