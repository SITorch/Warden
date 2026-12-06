#!/usr/bin/env python3
"""Write and verify the Stage 13 (kernel exe-inode stamp) mutation-gate table.

Every row is `id \t file \t line \t from \t to \t claim \t expected verdict`.
`from` must occur exactly once on `file:line` in the current tree, so a gate whose
anchor drifted is caught here rather than reported as a green run.

What is under test, in four blocks:
  * `inode_matches_any_path` and its three answers — the whole point of the stage is
    that `None` is not `Some(false)`, so both the deny path and the no-basis path are
    gated, in both directions.
  * the `judge_bpf` wiring — the precedence over a readable exe, the two flags read
    off the verdict, and the four places the numbers reach the operator.
  * the wire fold in `events.rs` — `cap_old`/`cap_new` are per-kind scratch slots that
    other kinds already use, and `ino == 0` is a claim of absence, and the `st_dev`
    re-encoding is half of a comparison whose other half is a kernel `s_dev`.
  * `--explain` — the same two numbers must be re-enterable, or the verdict the agent
    prints cannot be interrogated.

The last column is data, not a comment. The three `bpf/warden.bpf.c` rows are declared
GREEN-BAD up front: `cargo test` does not compile the BPF object (`make bpf` does, and
the `.o` is what ships), so no unit run can ever see a change to the hook. Their
deciders are the live VM witness cases — the stamped `dev`/`ino` equal to
`to_kernel_dev(stat(loader))` on every unreadable-exe load (D2), and zero tell on an
object that never stamped (D1/D5). A row that comes back green and is NOT declared here
is a finding about the tests.

usage: p0r_stage13_gate_table.py [--write]     (default: verify only)
"""
import sys

GATES = [
    # id, file, line, from, to, claim, expected verdict
    # --- inode_matches_any_path: three answers, and the third is not a verdict ---
    ("imap_none_is_not_deny", "src/detect.rs", 306,
     "any_resolved.then_some(false)", "Some(false)",
     "an unconfigured or unresolvable list is not a conviction", "red-ok"),
    ("imap_always_none", "src/detect.rs", 306,
     "any_resolved.then_some(false)", "None",
     "a resolved-but-different file must be able to convict", "red-ok"),
    ("imap_any_resolved", "src/detect.rs", 301,
     "any_resolved = true;", "any_resolved = false;",
     "a path that stat()ed is a comparison that happened", "red-ok"),
    ("imap_eq_never", "src/detect.rs", 302,
     "if candidate == id {", "if false {",
     "the authorised inode has to be recognised as itself", "red-ok"),
    ("imap_match_denies", "src/detect.rs", 303,
     "return Some(true);", "return Some(false);",
     "a match is Some(true), never a deny", "red-ok"),
    ("imap_unresolved_zero", "src/detect.rs", 298,
     "let Some(candidate) = ExeIdentity::of_path(path) else {",
     "let Some(candidate) = ExeIdentity::of_path(path).or(Some(ExeIdentity { dev: 0, ino: 0 })) else {",
     "a path that cannot be stat()ed contributes no inode", "red-ok"),

    # --- judge_bpf: precedence, the two flags, and what reaches the operator ---
    ("kernel_exe_precedence", "src/detect.rs", 2020,
     "identity_unreadable.then_some(e.actor_exe_file).flatten()", "e.actor_exe_file",
     "the stamp never overrules a readable exe", "red-ok"),
    ("verdict_true_pass", "src/detect.rs", 2029,
     "matches!(inode_verdict, Some(Some(true)))", "matches!(inode_verdict, Some(Some(false)))",
     "an authorised file clears the load", "red-ok"),
    ("stranger_flag", "src/detect.rs", 2032,
     "matches!(inode_verdict, Some(Some(false)))", "matches!(inode_verdict, Some(Some(true)))",
     "the conviction flag reads the deny answer", "red-ok"),
    ("name_cannot_outrank", "src/detect.rs", 2048,
     " && !loader_live && !kernel_named_the_stranger {", " && !loader_live {",
     "an allowlisted comm does not clear a load whose file the kernel named", "red-ok"),
    ("summary_tell_arm", "src/detect.rs", 2066,
     "None if kernel_named_the_stranger => format!(", "None if false => format!(",
     "the summary quotes the file it judged", "red-ok"),
    ("reason_kernel_arm", "src/detect.rs", 2080,
     '"bpf_loader_kernel_named_exe_not_authorized"', '"bpf_loader_not_allowlisted"',
     "the kernel-named conviction says so by name", "red-ok"),
    ("detail_dev_slot", "src/detect.rs", 2093,
     '"loader_exe_dev": kernel_exe.map(|id| id.dev),', '"loader_exe_dev": kernel_exe.map(|id| id.ino),',
     "the dev number goes in the dev field", "red-ok"),
    ("detail_ino_slot", "src/detect.rs", 2094,
     '"loader_exe_ino": kernel_exe.map(|id| id.ino),', '"loader_exe_ino": kernel_exe.map(|id| id.dev),',
     "the ino number goes in the ino field", "red-ok"),
    ("comm_allowlisted_honest", "src/detect.rs", 2095,
     '"comm_allowlisted": name_allowed,', '"comm_allowlisted": false,',
     "the finding admits whether a name was on the list", "red-ok"),
    ("auth_basis_kernel", "src/detect.rs", 2100,
     '"kernel-captured executable file (dev/ino of mm->exe_file at load time)"',
     '"name-only: the executable could not be read"',
     "the basis is the kernel's file, not a name", "red-ok"),
    ("how_to_inum", "src/detect.rs", 2113,
     "-xdev -inum <ino>", "-xdev --format=%i",
     "the operator gets a command that can find the file", "red-ok"),

    # --- events.rs: the wire fold, and the encoding the comparison needs ---
    ("fold_kind_guard", "src/events.rs", 827,
     "kind == Kind::BpfLoad && raw.cap_new != 0", "raw.cap_new != 0",
     "the exe pair is BPFLOAD's, not every kind's", "red-ok"),
    ("fold_zero_ino", "src/events.rs", 827,
     "kind == Kind::BpfLoad && raw.cap_new != 0", "kind == Kind::BpfLoad",
     "an inode of 0 is the no-claim encoding", "red-ok"),
    ("fold_dev_slot", "src/events.rs", 829,
     "dev: raw.cap_old,", "dev: raw.cap_new,",
     "the device is read from cap_old", "red-ok"),
    ("fold_ino_slot", "src/events.rs", 830,
     "ino: raw.cap_new,", "ino: raw.cap_old,",
     "the inode is read from cap_new", "red-ok"),
    ("of_path_encoding", "src/events.rs", 622,
     "crate::guard::to_kernel_dev(meta.st_dev())", "meta.st_dev()",
     "of_path re-encodes st_dev into the kernel's s_dev form", "red-ok"),
    ("of_path_follows", "src/events.rs", 620,
     "let meta = std::fs::metadata(path).ok()?;",
     "let meta = std::fs::symlink_metadata(path).ok()?;",
     "a pinned path is followed to the file it names", "red-ok"),

    # --- --explain: the numbers must be re-enterable, both directions ---
    ("explain_ino_gate", "src/explain.rs", 487,
     "(ino != 0).then_some(ExeIdentity { dev, ino })", "Some(ExeIdentity { dev, ino })",
     "a pasted pair whose inode is zero is no claim", "red-ok"),
    ("explain_probe_drop", "src/explain.rs", 1207,
     "ev.actor_exe_file.is_some(),", "false,",
     "the drop-the-claim probe is offered when there is a claim to drop", "red-ok"),
    ("explain_probe_stamp", "src/explain.rs", 1217,
     "ev.actor_exe_file.is_none() && !cfg.bpf_rules.allow_loader_exes.is_empty(),", "false,",
     "the stamp-the-configured-path probe is offered when nothing is claimed", "red-ok"),
    ("explain_probe_real_inode", "src/explain.rs", 1228,
     "s.ev.actor_exe_file = names.iter().find_map(|n| ExeIdentity::of_path(n));",
     "s.ev.actor_exe_file = Some(ExeIdentity { dev: 1, ino: 1 });",
     "the probe stamps the real inode of a configured path, not a number it invented", "red-ok"),

    # --- the hook itself: no unit run compiles bpf/*.c, the VM witness decides ---
    ("bpf_call_site", "bpf/warden.bpf.c", 1541,
     "fill_exe_inode(e);", "/* fill_exe_inode(e); */",
     "the BPFLOAD record is stamped inside the hook", "GREEN-BAD: live VM proof (D2)"),
    ("bpf_ino_zero_guard", "bpf/warden.bpf.c", 394,
     "if (ino == 0)", "if (0 == 1)",
     "no address space leaves a zero pair, not inode zero", "GREEN-BAD: live VM proof (D1)"),
    ("bpf_dev_stamp", "bpf/warden.bpf.c", 397,
     "e->cap_old = BPF_CORE_READ(exe, f_inode, i_sb, s_dev);", "e->cap_old = 0;",
     "the device is stamped beside the inode", "GREEN-BAD: live VM proof (D2)"),
]


def main() -> int:
    write = "--write" in sys.argv
    out = "scratch/p0r_stage13_gates.tsv"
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
