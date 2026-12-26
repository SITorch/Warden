#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use warden::enterprise_guard::{AlertBudgetController, ExceptionEngine, ExceptionRule};
use warden::taint::{TaintSource, TaintTracker};

#[derive(Arbitrary, Debug)]
enum TaintOp<'a> {
    Mark { pid: u32, start: Option<u64>, comm: &'a str, rwx: bool, detail: &'a str, ts: u64 },
    Fork { parent: u32, pstart: Option<u64>, child: u32, cstart: Option<u64>, ts: u64 },
    Exit { pid: u32 },
    Connect { pid: u32, start: Option<u64>, uid: u32, comm: &'a str, dest: &'a str, ts: u64 },
    Drain,
}

#[derive(Arbitrary, Debug)]
struct StateMachineInput<'a> {
    ops: Vec<TaintOp<'a>>,
    per_key_limit: u16,
    global_limit: u16,
    rules_json: &'a str,
}

fuzz_target!(|input: StateMachineInput<'_>| {
    let mut tracker = TaintTracker::new();
    for op in input.ops.iter().take(64) {
        match op {
            TaintOp::Mark { pid, start, comm, rwx, detail, ts } => {
                let src = if *rwx {
                    TaintSource::InMemoryRwxStaging
                } else {
                    TaintSource::SensitiveInodeAccess
                };
                tracker.mark_tainted_anchored(*pid, *start, comm, src, (*detail).to_string(), *ts);
            }
            TaintOp::Fork { parent, pstart, child, cstart, ts } => {
                tracker.on_fork_anchored(*parent, *pstart, *child, *cstart, *ts);
            }
            TaintOp::Exit { pid } => tracker.on_exit(*pid, None),
            TaintOp::Connect { pid, start, uid, comm, dest, ts } => {
                tracker.on_connect_anchored(*pid, *start, *uid, comm, dest, *ts);
            }
            TaintOp::Drain => {
                let _ = tracker.drain();
            }
        }
    }
    let _ = tracker.drain();

    let _budget = AlertBudgetController::new(input.per_key_limit as usize, input.global_limit as usize);
    if let Ok(rules) = serde_json::from_str::<Vec<ExceptionRule>>(input.rules_json) {
        let eng = ExceptionEngine::from_rules(rules);
        let _ = eng.suppressed_total();
    }
});
