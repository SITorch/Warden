#!/usr/bin/env bash
# Stage 12 mutation gates.
#
# Every term the new signal/ptrace vocabulary rests on is flipped one at a time
# and the counted suite must go red. A gate that stays green means no test
# decides on that term, which is a finding about the tests, not a pass.
#
# usage: p0m_stage12_gates.sh [FIRST LAST]   (1-based gate range; default: all)
#
# Two things changed on 2026-11-06, both for a reason:
#   * the run command is `cargo test --locked --no-fail-fast`, not `cargo test --bin warden`.
#     The first gate sweep used the bin-only form, which never compiles tests/*.rs — so
#     `tests/signal_delivery_abi.rs` was still asserting the pre-stage-12 string
#     `wants_kill: !self_directed && lethal` and nothing noticed until a full run.
#     That is §۸۵'s structural blindness reproduced inside my own harness, and the
#     gate numbers below are the full-target ones, not the 488 unit ones.
#   * the second sweep ran all-targets but reported every gate as GREEN-BAD while naming
#     the tests that had just failed. Cause: `awk -F'[ ;]'` on
#     "test result: FAILED. 487 passed; 1 failed" — the delimiter is the REGEX space-or-
#     semicolon, so the two adjacent delimiters in "; " produce an empty field, $6 is that
#     empty field instead of the failed count, and f summed zero on every run. A green
#     harness that only ever says "0 failed" is worse than no harness: it makes red gates
#     look like findings about the tests. The counts now come from one anchored sed, and
#     a gate is red only on a nonzero failed count, with NO-RUN kept separate from both
#     because a mutation that breaks compilation proves nothing about what the tests decide.
#   * every line anchor after src/detect.rs:446 moved by 13 (and by 20 past the wants_kill
#     block) when the pid-0 arm landed, so all 25 gates are re-run from scratch and the
#     anchors are re-checked by gate_mutate.py, which aborts a gate whose `from` text does
#     not match rather than mutating the wrong line.
set -u
cd "$(dirname "$0")/.." || exit 1
SRC=src/detect.rs
BAK=scratch/.detect.rs.gatebak
OUT=scratch/p0m_stage12_gates_out.txt
FROM="${1:-1}"
TO="${2:-999}"

# counts_of <cargo output> -> "<passed> <failed> <ignored>"
# Anchored sed, not a field split: cargo's line is
#   test result: ok. 488 passed; 0 failed; 1 ignored; 0 measured; ...
#   test result: FAILED. 5 passed; 2 failed; 0 ignored; 0 measured; ...
# and every attempt to cut it on [ ;] inserts an empty field wherever "; " appears —
# which is exactly how the second sweep came to report "0 failed" on a run that had just
# named its failing tests. The status word is lowercase on a green line and uppercase on
# a red one, so it is matched case-insensitively; a pattern that only fitted FAILED would
# drop every green target's count and make a passing baseline look like a non-run.
counts_of() {
  printf '%s\n' "$1" \
    | sed -n 's/^test result: [A-Za-z]*\. \([0-9]*\) passed; \([0-9]*\) failed; \([0-9]*\) ignored.*/\1 \2 \3/p' \
    | awk '{p+=$1; f+=$2; i+=$3} END{print p+0, f+0, i+0}'
}

# id <TAB> line <TAB> from <TAB> to <TAB> what the gate claims
read -r -d '' GATES <<'EOF'
init_pid	1055	e.actor_pid == 1	e.actor_pid == 2	pid 1 is the service manager whose teardown is authorized
kill_arming	992	libc::SIGKILL | libc::SIGTERM | libc::SIGSTOP | libc::SIGQUIT | libc::SIGABRT	libc::SIGKILL | libc::SIGTERM | libc::SIGQUIT | libc::SIGABRT	SIGSTOP stays on the responder's arm list
effect_inert	407	libc::SIGCHLD | libc::SIGCONT | libc::SIGURG | libc::SIGWINCH	libc::SIGCHLD | libc::SIGCONT | libc::SIGURG	SIGWINCH cannot take the target out of service
effect_freeze	402	libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU	libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU	SIGSTOP freezes rather than terminates
sev_effect	1066	} else if effect.stops_the_target() {	} else if true {	an inert number is not a takedown attempt
summary_effect	1141	} else if effect.stops_the_target() {	} else if false {	a stopping number is worded as a takedown
reason_effect	1103	if effect.stops_the_target() {	if true {		the verdict names an inert poke inert
own_reload_sig	1048	sig as i32 == libc::SIGHUP	sig as i32 == libc::SIGINT	only SIGHUP is the agent's reload handler
own_reload_pid	1048	e.target_pid == self.self_pid	e.target_pid == self.self_pid + 1	the reload pass is the agent's own pid only
self_directed	1041	e.actor_pid == e.target_pid &&	e.actor_pid == e.target_pid + 1 &&	actor == target is the self-termination shape
sender_class	1041	&& delivery.actor_names_the_sender();	&& true;	a class that names no sender cannot prove self-termination
identity_note	442	identity NOT verified	identity VERIFIED	 an unreadable exe is labelled unreadable
wk_self	1191	wants_kill: !self_directed	wants_kill: true		a self-termination never arms the responder
wk_reload	1192	&& !own_reload	&& true			a reload request never arms the responder
wk_init	1193	&& !init_controlled	&& true			a unit teardown never arms the responder
attach_severity	1299	let severity = if is_attach {	let severity = if false {		an ATTACH earns High
attach_reason	1263	let (reason, note) = if is_attach {	let (reason, note) = if false {	an ATTACH is named as an ATTACH
rv_exe	1259	proc.exe.is_some()	true			a reader needs its executable read to be demoted
rv_cgroup	1260	proc.cgroup.is_some()	true			a reader needs its cgroup read to be demoted
rv_needles	1261	!self.cfg.app.cgroup_contains.is_empty()	true			demotion needs a declared app cgroup
rv_inapp	1262	!self.actor_in_app_cgroup(&proc)	true			an in-app reader is never routine
routine_attach	1298	reader_verified && !is_attach	reader_verified		the demotion never applies to an ATTACH
unverified_branch	1274	} else if proc.exe.is_none() || proc.cgroup.is_none() {	} else if false {	unreadable identity keeps Medium
pidzero_role	453	0 => format!(	2 => format!(	pid 0 is not init and must not be called it
init_role	454	1 => format!(	3 => format!(	pid 1 is named as init, the basis service_control claims
EOF

total=0
printf '# stage12 mutation gates\n' >"$OUT"

# One clean counted run before any mutation, with the same parser the gates are judged by.
base=$(cargo test --locked --no-fail-fast 2>&1)
read -r bp bf bi < <(counts_of "$base")
printf '# baseline (unmutated, all targets): %s passed / %s failed / %s ignored\n' "$bp" "$bf" "$bi" >>"$OUT"
if [ "$bp" = 0 ]; then
  printf 'the parser matched nothing in a run that had just compiled — see the counts_of comment\n'
  printf 'PARSER-MATCHED-NOTHING\t-\t-\t-\t-\n' >>"$OUT"
  exit 1
fi
if [ "$bf" != 0 ]; then
  printf 'baseline is red — nothing below is trustworthy\n'
  printf 'BASELINE-RED\t-\t-\t%s\t-\n' "$bf" >>"$OUT"
  exit 1
fi
printf 'gate\tline\tverdict\tcounts\tfailing tests\n' >>"$OUT"

while IFS=$'\t' read -r id line from to claim; do
  [ -z "${id:-}" ] && continue
  [ "$id" = "id" ] && continue
  total=$((total + 1))
  if [ "$total" -lt "$FROM" ] || [ "$total" -gt "$TO" ]; then
    printf '%-18s skipped (%s)\n' "$id" "$claim"
    continue
  fi
  cp -p "$SRC" "$BAK" || exit 1
  if ! python3 scratch/gate_mutate.py "$SRC" "$line" "$from" "$to"; then
    cp "$BAK" "$SRC"
    touch "$SRC"
    printf '%-18s MUTATE-ABORT — anchor did not match\n' "$id"
    printf '%s\t%s\tMUTATE-ABORT\t-\n' "$id" "$line" >>"$OUT"
    continue
  fi
  out=$(cargo test --locked --no-fail-fast 2>&1)
  read -r p f i < <(counts_of "$out")
  fails=$(printf '%s\n' "$out" | sed -n '/^failures:$/,/^test result/p' | grep -E '^    [a-z_]' | tr -s ' ' | paste -sd, -)
  cp "$BAK" "$SRC"
  # Cargo fingerprints by mtime: restoring the preserved original mtime lets the
  # mutated test binary be reused, so the restored file must be touched forward.
  touch "$SRC"
  # NO-RUN and red are not the same thing. A mutation that fails to compile leaves the
  # suite unmeasured; only a run that got as far as reporting results can say whether a
  # test decides on the term.
  if [ "$p" = 0 ] && [ "$f" = 0 ]; then
    verdict=NO-RUN
  elif [ "$f" -gt 0 ]; then
    verdict=red-ok
  else
    verdict=GREEN-BAD
  fi
  if [ -z "$fails" ] && [ "$verdict" = red-ok ]; then
    verdict=red-unexplained
  fi
  printf '%-18s %-16s %s passed / %s failed | %s\n' "$id" "$verdict" "$p" "$f" "${fails:-none-named}"
  printf '%s\t%s\t%s\t%s/%s/%s\t%s\n' "$id" "$line" "$verdict" "$p" "$f" "$i" "$fails" >>"$OUT"
done <<<"$GATES"

# The tree must come back exactly as it went in.
if ! cmp -s "$SRC" "$BAK"; then
  cp "$BAK" "$SRC"
fi
touch "$SRC"
restored=$(cargo test --locked --no-fail-fast 2>&1)
read -r rp rf ri < <(counts_of "$restored")
printf 'restored: %s passed / %s failed / %s ignored\n' "$rp" "$rf" "$ri" | tee -a "$OUT"
if [ "$rf" != 0 ]; then
  printf 'RESTORE LEFT THE TREE RED — the tree is not the tree that went in\n' | tee -a "$OUT"
fi
printf 'red-ok gates: %s | needing a look: %s\n' \
  "$(grep -cP '\tred-ok\t' "$OUT")" "$(grep -cP '\t(GREEN-BAD|NO-RUN|red-unexplained|MUTATE-ABORT|BASELINE-RED)\t' "$OUT")" | tee -a "$OUT"
rm -f "$BAK"
