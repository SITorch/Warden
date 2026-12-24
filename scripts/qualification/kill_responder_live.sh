#!/usr/bin/env bash
# WARDEN-PRQ-01 — live kill-responder qualification (rc.10).
#
# Proves, on a real kernel, that an outside signal aimed at an anchored
# [protect.targets] process under `mode = "enforce"` with
# `kill_takedown_attacker = true` results in the *sender* being SIGKILLed
# through the responder while the protected victim survives the signal, and
# that the same shape against an unprotected process kills nobody.
#
# Isolation: one throwaway cgroup v2 leaf, one throwaway root-owned directory,
# one throwaway victim binary and one throwaway agent process. The script never
# touches a system service: a packaged deployment stops `warden.service` before
# running it. It refuses to start if another agent is already live.
#
# Exit codes: 0 PASS, 1 FAIL, 2 precondition absent (SKIP — never a PASS).
#
# SAFETY: run only inside a disposable isolated VM with console recovery.
set -uo pipefail

BIN="${WARDEN_BIN:-/root/warden}"
OUTDIR="${1:-}"
BASE="$(mktemp -d /root/warden-kill-XXXXXX)"
OUT="$BASE/evidence"
CFG="$BASE/kill.toml"
LOG="$BASE/warden.log"
VICTIM="$BASE/victim"
VICTIM_SRC="$BASE/victim.c"
CG="/sys/fs/cgroup/warden-kill-$(basename "$BASE" | tr -cd 'A-Za-z0-9')"
VICTIM_PID=""
ATTACKER_PID=""
CONTROL_PID=""
CONTROL_ATTACKER_PID=""
WARDEN_PID=""
FAILED=0
SKIPPED=0

mkdir -p "$OUT"
chmod 700 "$BASE"

say() { printf '%s\n' "$*"; }
pass() { say "CLASSIFICATION: EXECUTED AND PASSED | $1 | $2"; }
fail() { say "CLASSIFICATION: EXECUTED AND FAILED | $1 | $2"; FAILED=1; }
skip() {
  say "CLASSIFICATION: BLOCKED BY ENVIRONMENT | $1 | $2"
  say "SKIP: kill-responder qualification was NOT executed (exit 2); this is not a PASS."
  SKIPPED=1
}

cleanup() {
  set +e
  for p in "$ATTACKER_PID" "$CONTROL_ATTACKER_PID" "$VICTIM_PID" "$CONTROL_PID"; do
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then kill -KILL "$p" 2>/dev/null; fi
  done
  if [ -n "$WARDEN_PID" ] && kill -0 "$WARDEN_PID" 2>/dev/null; then
    kill -TERM "$WARDEN_PID" 2>/dev/null
    for _ in $(seq 1 40); do kill -0 "$WARDEN_PID" 2>/dev/null || break; sleep 0.25; done
    kill -KILL "$WARDEN_PID" 2>/dev/null
    wait "$WARDEN_PID" 2>/dev/null
  fi
  if [ -d "$CG" ]; then
    if [ -r "$CG/cgroup.procs" ]; then
      while read -r p; do
        if [ -n "$p" ]; then
          echo "$p" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
        fi
      done < "$CG/cgroup.procs"
    fi
    rmdir "$CG" 2>/dev/null || true
  fi
  say "=== leftover test processes ==="
  pgrep -a -f "$BASE" || say "none"
  if [ -n "$OUTDIR" ]; then
    mkdir -p "$OUTDIR"
    cp -a "$OUT/." "$OUTDIR/" 2>/dev/null
    say "PUBLISHED=$OUTDIR"
  fi
  if [ "$SKIPPED" -ne 0 ]; then exit 2; fi
  if [ "$FAILED" -ne 0 ]; then exit 1; fi
  exit 0
}
trap cleanup EXIT

say "base=$BASE cgroup=$CG started=$(date -Is)"
say "kernel=$(uname -r) lsm=$(cat /sys/kernel/security/lsm)"

# ── preconditions ────────────────────────────────────────────────────────────
[ "$(id -u)" -eq 0 ] || { skip kill.environment "not root"; exit 2; }
[ -x "$BIN" ] || { skip kill.environment "$BIN is not executable"; exit 2; }
[ -f /sys/fs/cgroup/cgroup.controllers ] || { skip kill.environment "cgroup v2 required"; exit 2; }
command -v python3 >/dev/null 2>&1 || { skip kill.environment "python3 missing"; exit 2; }
CC="$(command -v gcc || command -v clang || true)"
[ -n "$CC" ] || { skip kill.environment "no C compiler for the victim"; exit 2; }
if pgrep -x warden >/dev/null 2>&1; then
  skip kill.environment "another warden process is already running ($(pgrep -a -x warden | head -1))"
  exit 2
fi
pass kill.environment "root, cgroup v2, python3, $CC, no competing agent"

# ── disposable workload and config ───────────────────────────────────────────
cat >"$VICTIM_SRC" <<'C'
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <grp.h>
#include <unistd.h>
int main(void) {
    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    if (setgroups(0, NULL) != 0) { perror("setgroups"); return 2; }
    if (setgid(65534) != 0) { perror("setgid"); return 2; }
    if (setuid(65534) != 0) { perror("setuid"); return 2; }
    printf("victim ready uid=%d pid=%d\n", (int)getuid(), (int)getpid());
    fflush(stdout);
    for (;;) pause();
    return 0;
}
C
"$CC" -O2 -Wall -Wextra -o "$VICTIM" "$VICTIM_SRC" || { skip kill.environment "victim build failed"; exit 2; }
chmod 755 "$VICTIM"

cat >"$CFG" <<EOF
schema_version = 1
mode = "enforce"

[enforce]
arm = false

[protect]
protect_self = true

[[protect.targets]]
exe = "$VICTIM"
uid = 65534

[respond]
kill_reverse_shell = false
kill_takedown_attacker = true
kill_privilege_escalation = false
kill_ransomware = false
require_anchored_identity = true
EOF
chmod 600 "$CFG"

"$BIN" --check --strict --config "$CFG" >"$OUT/check.out" 2>&1
CHECK_RC=$?
say "check_exit=$CHECK_RC"
if [ "$CHECK_RC" -eq 0 ]; then
  pass kill.config "warden --check --strict accepted the enforce profile"
else
  fail kill.config "$(grep -E 'ERROR|refus' "$OUT/check.out" | head -3)"
  exit 1
fi

CG_OK=0
if mkdir "$CG" 2>/dev/null; then
  CG_OK=1
  pass kill.cgroup_isolation "throwaway leaf $CG"
else
  fail kill.cgroup_isolation "cannot create $CG; refusing to run unisolated"
  exit 1
fi
LAST_PID=""
run_in_cg() {
  "$@" >>"$BASE/processes.log" 2>&1 &
  LAST_PID=$!
  if [ "$CG_OK" -eq 1 ]; then echo "$LAST_PID" > "$CG/cgroup.procs" 2>/dev/null || true; fi
}

run_in_cg "$VICTIM"
VICTIM_PID=$LAST_PID
real_uid=""
for _ in $(seq 1 40); do
  real_uid=$(awk '/^Uid:/{print $2}' "/proc/$VICTIM_PID/status" 2>/dev/null || true)
  [ "$real_uid" = "65534" ] && break
  sleep 0.25
done
say "victim_pid=$VICTIM_PID victim_uid=${real_uid:-UNKNOWN} victim_exe=$(readlink "/proc/$VICTIM_PID/exe" 2>/dev/null)"
if [ "${real_uid:-}" != "65534" ]; then
  fail kill.victim "victim did not drop to uid 65534"
  exit 1
fi
pass kill.victim "anchored uid-65534 victim is live in $CG"

"$BIN" --config "$CFG" --debug >"$LOG" 2>&1 &
WARDEN_PID=$!
echo "$WARDEN_PID" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
say "warden_pid=$WARDEN_PID"

ready=0
for _ in $(seq 1 80); do
  if grep -Eq 'protecting [1-9][0-9]* immune pid\(s\)' "$LOG" 2>/dev/null \
     && ! grep -q 'target(s) matched no live process' "$LOG" 2>/dev/null \
     && grep -q 'ENFORCE mode: kill_reverse_shell=false, kill_takedown_attacker=true' "$LOG" 2>/dev/null; then
    ready=1
    break
  fi
  kill -0 "$WARDEN_PID" 2>/dev/null || break
  sleep 0.5
done
if [ "$ready" -ne 1 ]; then
  fail kill.ready "agent never reported the enforce target/responder line; see warden.log"
  tail -40 "$LOG"
  exit 1
fi
pass kill.ready "agent reports 1 immune pid and the takedown responder armed"

# Positive: an outside SIGTERM at the protected victim. The victim ignores
# SIGTERM, so only the responder can explain the sender's death.
run_in_cg python3 -c 'import os,signal,sys,time; time.sleep(1); os.kill(int(sys.argv[1]), signal.SIGTERM); time.sleep(120)' "$VICTIM_PID"
ATTACKER_PID=$LAST_PID
say "attacker_pid=$ATTACKER_PID"
sleep 2
if kill -0 "$VICTIM_PID" 2>/dev/null; then
  pass kill.victim_survived_signal "victim alive after the outside SIGTERM"
else
  fail kill.victim_survived_signal "victim died; the LSM did not stop the non-denied signal path"
fi
killed=0
for _ in $(seq 1 60); do
  state=$(awk '{print $3}' "/proc/$ATTACKER_PID/stat" 2>/dev/null || true)
  if [ -z "$state" ] || [ "$state" = "Z" ]; then killed=1; break; fi
  sleep 0.25
done
if [ "$killed" -eq 1 ]; then
  pass kill.takedown_attacker "the signal sender was killed by the responder"
else
  fail kill.takedown_attacker "the signal sender survived; kill_takedown_attacker did not fire"
fi
wait "$ATTACKER_PID" 2>/dev/null
ATTACKER_RC=$?
say "positive_attacker_wait_status=$ATTACKER_RC"

# Control: same shape against an unprotected process. Nobody may be killed.
run_in_cg sleep 300
CONTROL_PID=$LAST_PID
sleep 1
run_in_cg python3 -c 'import os,signal,sys,time; time.sleep(1); os.kill(int(sys.argv[1]), signal.SIGTERM); time.sleep(30)' "$CONTROL_PID"
CONTROL_ATTACKER_PID=$LAST_PID
sleep 3
if kill -0 "$CONTROL_ATTACKER_PID" 2>/dev/null; then
  pass kill.control_attacker_alive "no takedown for an unprotected target"
else
  fail kill.control_attacker_alive "the responder killed the sender of a signal at an unprotected process"
fi
if kill -0 "$CONTROL_PID" 2>/dev/null; then
  fail kill.control_victim "the unprotected control victim survived a plain SIGTERM"
else
  pass kill.control_victim "the unprotected control victim died from SIGTERM, as the kernel does"
fi

say "=== enforcement evidence ==="
grep -nE 'ENFORCED:|ENFORCEMENT|refusing to kill|protected pid|takedown|action=killed|signal=9|pidfd_send_signal|SIGKILL|finding' "$LOG" | tail -40 | sed 's/^/  /'
say "=== process states ==="
for p in "$VICTIM_PID" "$ATTACKER_PID" "$CONTROL_ATTACKER_PID"; do
  printf 'pid %s state=%s\n' "$p" "$(awk '{print $3}' "/proc/$p/stat" 2>/dev/null || echo GONE)"
done

kill -KILL "$CONTROL_ATTACKER_PID" 2>/dev/null || true
kill -KILL "$CONTROL_PID" 2>/dev/null || true
wait "$CONTROL_ATTACKER_PID" 2>/dev/null || true
wait "$CONTROL_PID" 2>/dev/null || true
CONTROL_ATTACKER_PID=""
CONTROL_PID=""

cat >"$OUT/summary.txt" <<EOF
check_exit=$CHECK_RC
victim_pid=$VICTIM_PID
attacker_pid=$ATTACKER_PID
attacker_wait_status=$ATTACKER_RC
victim_survived=$(kill -0 "$VICTIM_PID" 2>/dev/null && echo YES || echo NO)
warden_pid=$WARDEN_PID
kernel=$(uname -r)
lsm=$(cat /sys/kernel/security/lsm)
warden_sha256=$(sha256sum "$BIN" | cut -d' ' -f1)
EOF
cp "$LOG" "$OUT/warden.log"
cp "$CFG" "$OUT/kill.toml"
cp "$VICTIM_SRC" "$OUT/victim.c"
say "=== summary ==="
cat "$OUT/summary.txt"
say "RESULT kill-test DONE"
