#!/usr/bin/env python3
"""Write and verify the W2K-43 mutation-gate table.

Every row is `id \t file \t line \t from \t to \t claim \t expected verdict`.
This script checks that `from` occurs exactly once on `file:line` in the current
tree, so a gate whose anchor drifted is caught here rather than reported as a
green run.

The last column is data, not a comment: `p0p_w2k43_gates.sh` compares each
verdict against it, which is what makes a *declared* green gate (the two startup
terms only a live host with two daemons can decide) different from an
undeclared one. A row without it cannot be judged.

A `to` must compile. The first sweep wrote `let basis = Some(PeerBasis::...)`
for keep_basis, which changes the function's return type, so the run measured
nothing and the harness reported NO-RUN rather than a verdict about the tests.

usage: p0p_w2k43_gate_table.py [--write]     (default: verify only)
"""
import sys

GATES = [
    # id, file, line, from, to, claim, expected verdict
    ("basis_guard", "src/procscan.rs", 430,
     "ours.exe_id.is_some()", "true",
     "two unreadable identities must not compare equal", "red-ok"),
    ("basis_equality", "src/procscan.rs", 430,
     "ours.exe_id == theirs.exe_id", "ours.exe_id != theirs.exe_id",
     "the same (dev,ino) is what proves the same file", "red-ok"),
    ("basis_tier", "src/procscan.rs", 431,
     "return Some(PeerBasis::SameExecutable);", "return Some(PeerBasis::SameNameOnly);",
     "a proven match is never demoted to a name match", "red-ok"),
    ("names_comm_half", "src/procscan.rs", 443,
     "same_name(&ours.comm, &theirs.comm) || ", "",
     "the comm half alone can carry a name match", "red-ok"),
    ("names_base_half", "src/procscan.rs", 443,
     " || same_name(&ours.exe_base, &theirs.exe_base)", "",
     "the exe basename half alone can carry a name match", "red-ok"),
    ("same_name_empty", "src/procscan.rs", 468,
     "!a.is_empty() && a == b", "a == b",
     "a blank name is not a name", "red-ok"),
    ("same_name_eq", "src/procscan.rs", 468,
     "!a.is_empty() && a == b", "!a.is_empty()",
     "the two names must actually be equal", "red-ok"),
    ("base_reduce", "src/procscan.rs", 455,
     "basename(exe_identity(exe))", "basename(exe)",
     "the deleted marker is reduced before names are compared", "red-ok"),
    ("exe_id_follows", "src/procscan.rs", 418,
     'fs::metadata(format!("/proc/{pid}/exe"))',
     'fs::symlink_metadata(format!("/proc/{pid}/exe"))',
     "the identity is the binary's inode, not the procfs symlink's", "red-ok"),
    ("self_exclusion", "src/procscan.rs", 604,
     "if pid == me {", "if false {",
     "the walk never names the process doing the walk", "red-ok"),
    ("keep_basis", "src/procscan.rs", 567,
     "let basis = peer_basis(ours, theirs)?;", "let basis = PeerBasis::SameNameOnly;",
     "the walk applies the basis rule, not a blanket match", "red-ok"),
    ("keep_argv_missing", "src/procscan.rs", 568,
     "let args = their_args?;", "let args = their_args.unwrap_or_default();",
     "a process with no readable argv is not counted as a sensor", "red-ok"),
    ("keep_filter", "src/procscan.rs", 569,
     "if cmdline_is_inspection(args) {", "if false {",
     "an inspection mode is never counted as a second agent", "red-ok"),
    ("flag_bare", "src/procscan.rs", 508,
     "a.as_str() == *flag", "false",
     "the flag on its own is an inspection mode", "red-ok"),
    ("flag_eq_form", "src/procscan.rs", 508,
     'a.starts_with(&format!("{flag}="))', "false",
     "the --flag=value spelling is an inspection mode", "red-ok"),
    ("flag_substring", "src/procscan.rs", 508,
     "a.as_str() == *flag ||", "a.contains(*flag) ||",
     "a flag is an argument, not a substring of one", "red-ok"),
    ("notice_count", "src/procscan.rs", 665,
     "let total = peers.len() + observer_is_agent as usize;", "let total = peers.len();",
     "an agent counts itself in the total it reports", "red-ok"),
    ("notice_threshold", "src/procscan.rs", 666,
     "if total < 2 {", "if total < 3 {",
     "two live instances are already the finding", "red-ok"),
    ("notice_self_mention", "src/procscan.rs", 670,
     "let who = if observer_is_agent {", "let who = if false {",
     "an agent names itself inside the count it prints", "red-ok"),
    ("phrase_tier", "src/procscan.rs", 402,
     '"the same executable file (dev/ino match)",',
     '"the same name only; identity NOT verified",',
     "the provable basis keeps the words it earned", "red-ok"),
    ("listing_exe", "src/procscan.rs", 632,
     'p.exe.as_deref().unwrap_or("UNREADABLE"),', 'p.exe.as_deref().unwrap_or("-"),',
     "an unreadable exe is labelled unreadable", "red-ok"),
    ("listing_comm", "src/procscan.rs", 633,
     'p.comm.as_deref().unwrap_or("UNREADABLE"),', 'p.comm.as_deref().unwrap_or("-"),',
     "an unreadable comm is labelled unreadable", "red-ok"),
    ("seam_flag", "src/procscan.rs", 651,
     "peer_notice(peers, this_process_is_agent())", "peer_notice(peers, false)",
     "the startup seam measures its own kind instead of assuming it", "red-ok"),
    ("doc_notice_call", "src/doctor.rs", 424,
     "crate::procscan::peer_notice(peers, observer_is_agent)",
     "crate::procscan::peer_notice(&[], observer_is_agent)",
     "two agents get the pair sentence in the doctor report", "red-ok"),
    ("doc_seen_empty", "src/doctor.rs", 427,
     "let seen = if peers.is_empty() {", "let seen = if false {",
     "an empty scan is said as none found", "red-ok"),
    ("doc_seen_count", "src/doctor.rs", 430,
     'format!("{}: {}", peers.len(), crate::procscan::peer_listing(peers))',
     'format!("none: {}", crate::procscan::peer_listing(peers))',
     "a count of one is printed as one, with the peer listed", "red-ok"),
    ("doc_seam_flag", "src/doctor.rs", 452,
     "peer_line(peers, crate::procscan::this_process_is_agent())",
     "peer_line(peers, false)",
     "the doctor seam measures its own kind instead of assuming it", "red-ok"),
    ("doc_line_in_report", "src/doctor.rs", 579,
     "lines.push(doctor_peer_line(&peers));", "lines.push(String::new());",
     "--doctor answers the co-residency question at all", "red-ok"),
    ("main_warn_site", "src/main.rs", 401,
     "warn_if_peer_instance();", "drop(warn_if_peer_instance);",
     "the startup path asks the question", "GREEN-BAD: live VM proof"),
    ("main_scan_site", "src/main.rs", 420,
     "if let Some(notice) = procscan::peer_warning(&procscan::peer_instances()) {",
     "if let Some(notice) = None::<String> {",
     "the startup warning reads the live scan", "GREEN-BAD: live VM proof"),
]


def main() -> int:
    write = "--write" in sys.argv
    out = "scratch/p0p_w2k43_gates.tsv"
    bad = []
    cache = {}
    for gid, path, line_no, old, new, claim, expect in GATES:
        if path not in cache:
            with open(path, encoding="utf-8") as fh:
                cache[path] = fh.readlines()
        text = cache[path][line_no - 1]
        hits = text.count(old)
        if hits != 1:
            bad.append(f"{gid}: {path}:{line_no} has {hits} occurrences of {old!r}")
            bad.append(f"    actual: {text.rstrip()}")
        if "\t" in old or "\t" in new or "\t" in claim:
            bad.append(f"{gid}: tab inside a field")

    if bad:
        print("ANCHOR ERRORS:")
        print("\n".join(bad))
        return 1

    if write:
        with open(out, "w", encoding="utf-8") as fh:
            for gid, path, line_no, old, new, claim, expect in GATES:
                # The expectation travels with the gate. A harness that has to guess it
                # cannot tell the two declared GREEN-BAD rows from an accidental one,
                # which is the only difference that makes a green gate a finding.
                fh.write("\t".join([gid, path, str(line_no), old, new, claim, expect]) + "\n")
        print(f"wrote {len(GATES)} gates to {out}; all anchors match")
    else:
        print(f"{len(GATES)} anchors verified against the current tree")
        by_expect = {}
        for g in GATES:
            by_expect[g[6]] = by_expect.get(g[6], 0) + 1
        for k, v in sorted(by_expect.items()):
            print(f"  expected {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
