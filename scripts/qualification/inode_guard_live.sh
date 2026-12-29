#!/usr/bin/env bash
# WARDEN-PRQ-01 — live armed inode-guard qualification (rc.14).
#
# Proves the file/inode denial axis end to end through the shipped agent, not
# through a test-only attach: a guarded inode, an active `bpf` LSM, and
# `[enforce] arm = true` turn an unauthorised read/write/unlink into a real
# -EPERM, the authorised uid keeps its access, shadow mode records the same
# access as a would-deny without blocking, and a SIGHUP reload with arm=false
# disarms the guard so recovery stays possible.
#
# Isolation: one throwaway directory, one throwaway decoy file, one throwaway
# agent process. Nothing outside $BASE is guarded.
#
# Exit codes: 0 PASS, 1 FAIL, 2 precondition absent (SKIP — never a PASS).
#
# SAFETY: run only inside a disposable isolated VM with console recovery.
set -uo pipefail

BIN="${WARDEN_BIN:-/root/warden}"
OUTDIR="${1:-}"
BASE="$(mktemp -d /root/warden-guard-XXXXXX)"
OUT="$BASE/evidence"
CFG="$BASE/guard.toml"
LOG="$BASE/warden.log"
# The guarded file must live somewhere the authorised uid can traverse, so it
# sits in its own world-executable directory, not inside $BASE (0700 root).
GUARD_DIR="$(mktemp -d /tmp/warden-guard-XXXXXX)"
SECRET="$GUARD_DIR/secret.key"
WARDEN_PID=""
FAILED=0
SKIPPED=0

mkdir -p "$OUT"
chmod 700 "$BASE"
chmod 755 "$GUARD_DIR"
printf 'GUARDED-SECRET-PAYLOAD\n' > "$SECRET"
# DAC must permit the operations, otherwise a plain mode bit — not the guard —
# would explain a refusal and the authorised-uid control could not read at all.
chmod 644 "$SECRET"

say() { printf '%s\n' "$*"; }
pass() { say "CLASSIFICATION: EXECUTED AND PASSED | $1 | $2"; }
fail() { say "CLASSIFICATION: EXECUTED AND FAILED | $1 | $2"; FAILED=1; }
skip() { say "CLASSIFICATION: BLOCKED BY ENVIRONMENT | $1 | $2"; SKIPPED=1; }

cleanup() {
  set +e
  if [ -n "$WARDEN_PID" ] && kill -0 "$WARDEN_PID" 2>/dev/null; then
    kill -TERM "$WARDEN_PID" 2>/dev/null
    for _ in $(seq 1 60); do kill -0 "$WARDEN_PID" 2>/dev/null || break; sleep 0.25; done
    kill -KILL "$WARDEN_PID" 2>/dev/null
    wait "$WARDEN_PID" 2>/dev/null
  fi
  rm -rf "$GUARD_DIR" 2>/dev/null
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

write_cfg() {
  local arm="$1"
  cat >"$CFG" <<EOF
schema_version = 1
mode = "enforce"

[enforce]
arm = $arm

[[enforce.guarded_files]]
path = "$SECRET"
authorized_uid = 65534
deny = ["read", "write"]
EOF
  chmod 600 "$CFG"
}

start_agent() {
  local tag="$1"
  : > "$LOG"
  "$BIN" --config "$CFG" --debug >"$LOG" 2>&1 &
  WARDEN_PID=$!
  say "warden_pid=$WARDEN_PID tag=$tag"
}

wait_for() {
  # wait_for <seconds> <egrep pattern>
  local secs="$1" pat="$2"
  local deadline=$((SECONDS + secs))
  while [ "$SECONDS" -lt "$deadline" ]; do
    grep -Eq "$pat" "$LOG" 2>/dev/null && return 0
    kill -0 "$WARDEN_PID" 2>/dev/null || return 1
    sleep 0.25
  done
  return 1
}

stop_agent() {
  if [ -n "$WARDEN_PID" ] && kill -0 "$WARDEN_PID" 2>/dev/null; then
    kill -TERM "$WARDEN_PID" 2>/dev/null
    for _ in $(seq 1 60); do kill -0 "$WARDEN_PID" 2>/dev/null || break; sleep 0.25; done
    kill -KILL "$WARDEN_PID" 2>/dev/null
    wait "$WARDEN_PID" 2>/dev/null
  fi
  WARDEN_PID=""
}

read_as_root() { ( exec 3<"$SECRET" ) 2>/dev/null; }
write_as_root() { ( printf 'x' >>"$SECRET" ) 2>/dev/null; }
unlink_as_root() { rm -f "$SECRET" 2>/dev/null; }

say "base=$BASE started=$(date -Is)"
say "kernel=$(uname -r) lsm=$(cat /sys/kernel/security/lsm)"

# ── preconditions ────────────────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then skip guard.environment "not root"; exit 2; fi
if [ ! -x "$BIN" ]; then skip guard.environment "$BIN is not executable"; exit 2; fi
if ! grep -q 'bpf' /sys/kernel/security/lsm 2>/dev/null; then
  skip guard.environment "the bpf LSM is not active; the guard would only shadow"
  exit 2
fi
if ! command -v setpriv >/dev/null 2>&1; then
  skip guard.environment "setpriv (util-linux) missing for the authorised-uid check"
  exit 2
fi
if pgrep -x warden >/dev/null 2>&1; then
  skip guard.environment "another warden process is already running"
  exit 2
fi
pass guard.environment "root, active bpf LSM, setpriv, no competing agent"

# ── shadow phase ─────────────────────────────────────────────────────────────
write_cfg false
if "$BIN" --check --strict --config "$CFG" >"$OUT/check-shadow.out" 2>&1; then
  pass guard.config_shadow "warden --check --strict accepted arm=false"
else
  fail guard.config_shadow "$(grep -E 'ERROR|refus' "$OUT/check-shadow.out" | head -3)"
  exit 1
fi
start_agent shadow
if wait_for 180 'enforce: staged [1-9][0-9]* guarded inode\(s\).*\(SHADOW' \
   && wait_for 180 'warden(::[a-z_]+)*\] entering event loop'; then
  pass guard.shadow_armed_state "startup reports staged guarding with arm=false"
else
  fail guard.shadow_armed_state "startup never reported the shadow guarded-inode line"
fi
if read_as_root; then
  pass guard.shadow_allows_read "an unauthorised root read is ALLOWED while shadowing"
else
  fail guard.shadow_allows_read "root read was refused in shadow mode; arm=false must not deny"
fi
# The finding log is deliberately redacted to `[event_id=..] <severity>
# <type> action=<action> pid=<pid>`; the reason code is not on the line. A
# shadow would-deny is a MEDIUM finding and an armed denial is HIGH, which is
# the only severity difference the shipped log can show, so assert exactly that.
# The bounded wait must cover the daemon's event-loop tick (10s base interval
# plus any slow per-tick inventory work on a small guest), not just the journal
# flush. rc.10 harness amendment: a fixed 10s bound read the log before the
# first tick on a slow 1-vCPU Ubuntu 22.04 guest and misreported a missing
# finding that the raw daemon log showed was emitted seconds later. The asserted
# property is unchanged.
if wait_for 60 'medium endpoint:access_denied'; then
  pass guard.shadow_record "the allowed access is recorded as a medium (would-deny) finding"
else
  fail guard.shadow_record "no medium access_denied record for the allowed shadow read"
fi
if grep -q 'high endpoint:access_denied' "$LOG"; then
  fail guard.shadow_no_denial "shadow mode produced a HIGH denial record"
else
  pass guard.shadow_no_denial "shadow mode produced no HIGH denial record"
fi
stop_agent

# ── armed phase ──────────────────────────────────────────────────────────────
write_cfg true
if "$BIN" --check --strict --config "$CFG" >"$OUT/check-armed.out" 2>&1; then
  pass guard.config_armed "warden --check --strict accepted arm=true"
else
  fail guard.config_armed "$(grep -E 'ERROR|refus' "$OUT/check-armed.out" | head -3)"
  exit 1
fi
start_agent armed
if wait_for 180 'enforce: staged [1-9][0-9]* guarded inode\(s\).*\(ARMED' \
   && wait_for 180 'warden(::[a-z_]+)*\] entering event loop'; then
  pass guard.armed_state "startup reports staged guarding with arm=true"
else
  fail guard.armed_state "startup never reported an effective arm=true"
fi
if read_as_root; then
  fail guard.denies_read "an unauthorised read of the guarded inode was ALLOWED with arm=true"
else
  pass guard.denies_read "an unauthorised read of the guarded inode returned -EPERM"
fi
if write_as_root; then
  fail guard.denies_write "an unauthorised write to the guarded inode was ALLOWED with arm=true"
else
  pass guard.denies_write "an unauthorised write to the guarded inode returned -EPERM"
fi
if unlink_as_root; then
  fail guard.denies_unlink "an unauthorised unlink of the guarded inode was ALLOWED with arm=true"
else
  pass guard.denies_unlink "an unauthorised unlink of the guarded inode returned -EPERM"
fi
# Root itself is a denied actor while armed (including the optional getattr
# guard), so existence is checked as the authorised uid rather than as root.
if setpriv --reuid=65534 --regid=65534 --clear-groups test -f "$SECRET" 2>/dev/null; then
  pass guard.inode_intact "the guarded file still exists after the refused unlink"
else
  fail guard.inode_intact "the guarded file is gone"
fi
if setpriv --reuid=65534 --regid=65534 --clear-groups cat "$SECRET" >/dev/null 2>&1; then
  pass guard.authorized_uid_allowed "the authorised uid 65534 still reads the guarded inode"
else
  fail guard.authorized_uid_allowed "the authorised uid was refused; the guard is not uid-selective"
fi
# Same bounded wait as the shadow-record check above (rc.10 harness amendment).
if wait_for 60 'high endpoint:access_denied'; then
  pass guard.denied_record "the armed refusals are recorded as HIGH denial findings"
else
  fail guard.denied_record "no HIGH access_denied record for the refused operations"
fi

# ── reload disarm ────────────────────────────────────────────────────────────
write_cfg false
kill -HUP "$WARDEN_PID" 2>/dev/null
if wait_for 45 'SIGHUP: guarding [1-9][0-9]* inode\(s\); arm=false'; then
  pass guard.reload_disarm "SIGHUP with arm=false moves the live guard back to shadow"
else
  fail guard.reload_disarm "SIGHUP never reported a shadow re-arm"
fi
if read_as_root; then
  pass guard.disarm_restores_access "the same read is allowed again after the disarm reload"
else
  fail guard.disarm_restores_access "the read is still refused after the disarm reload"
fi
stop_agent

cp "$LOG" "$OUT/warden-final.log"
cp "$CFG" "$OUT/guard.toml"
cat >"$OUT/summary.txt" <<EOF
kernel=$(uname -r)
lsm=$(cat /sys/kernel/security/lsm)
warden_sha256=$(sha256sum "$BIN" | cut -d' ' -f1)
guarded_path=$SECRET
EOF
say "=== summary ==="
cat "$OUT/summary.txt"
say "RESULT guard-test DONE"
