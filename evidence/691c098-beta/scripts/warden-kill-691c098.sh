#!/usr/bin/env bash
# Isolated live kill-responder qualification.
#
# Proves: an outside SIGTERM at an anchored [protect.targets] process in
# mode=Enforce, with kill_takedown_attacker=true, SIGKILLs the *sender* through
# the responder, leaves the protected victim alive, and does not kill the
# sender of a signal at an unprotected process.
#
# Isolation: throwaway cgroup v2 leaf, throwaway root-owned directory and
# compiled victim, throwaway Warden process. The system service is stopped for
# the duration and restored by the EXIT trap even on failure.
set -u

COMMIT=691c098
BIN=/usr/local/sbin/warden
SERVICE=warden
BASE="$(mktemp -d "/root/warden-kill-${COMMIT}-XXXXXX")"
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

mkdir -p "$OUT"
chmod 700 "$BASE"

cleanup() {
  set +e
  for p in "$ATTACKER_PID" "$CONTROL_ATTACKER_PID" "$VICTIM_PID" "$CONTROL_PID"; do
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      kill -KILL "$p" 2>/dev/null
    fi
  done
  if [ -n "$WARDEN_PID" ] && kill -0 "$WARDEN_PID" 2>/dev/null; then
    kill -TERM "$WARDEN_PID" 2>/dev/null
    for _ in $(seq 1 40); do
      kill -0 "$WARDEN_PID" 2>/dev/null || break
      sleep 0.25
    done
    kill -KILL "$WARDEN_PID" 2>/dev/null
    wait "$WARDEN_PID" 2>/dev/null
  fi
  # Move any survivor back to the root cgroup before removing the leaf.
  if [ -d "$CG" ]; then
    for p in $(cat "$CG/cgroup.procs" 2>/dev/null); do
      echo "$p" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
    done
    rmdir "$CG" 2>/dev/null || true
  fi
  systemctl start "$SERVICE" >/dev/null 2>&1
  sleep 3
  {
    echo "restored_service_active=$(systemctl is-active "$SERVICE" 2>/dev/null)"
    echo "restored_service_pid=$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null)"
  } >"$OUT/restore.txt"
  echo "=== restore ==="
  cat "$OUT/restore.txt"
  echo "=== leftover test processes ==="
  pgrep -a -f "$BASE" || true
  # Publish readable evidence for the caller.
  if [ -d /home/debian/warden-qual/enforcement ]; then
    PUB=/home/debian/warden-qual/enforcement/kill-${COMMIT}-$(basename "$BASE")
    rm -rf "$PUB"
    cp -a "$OUT" "$PUB"
    chown -R debian:debian "$PUB"
    echo "PUBLISHED=$PUB"
  fi
}
trap cleanup EXIT

echo "commit=$COMMIT"
echo "base=$BASE cgroup=$CG started=$(date -Is)"
echo "kernel=$(uname -r) lsm=$(cat /sys/kernel/security/lsm)"
echo "binary_sha=$(sha256sum "$BIN" | cut -d' ' -f1)"
echo "binary_version=$("$BIN" --version)"

# Throwaway cgroup leaf. Fall back to the root cgroup only if the kernel refuses
# the leaf, and say so rather than pretending isolation was present.
CG_OK=0
if mkdir "$CG" 2>/dev/null; then
  CG_OK=1
  echo "cgroup_isolation=PASS path=$CG"
else
  echo "cgroup_isolation=NOT_AVAILABLE (using root cgroup)"
fi
LAST_PID=""
run_in_cg() {
  "$@" >>"$BASE/processes.log" 2>&1 &
  LAST_PID=$!
  if [ "$CG_OK" -eq 1 ]; then
    echo "$LAST_PID" > "$CG/cgroup.procs" 2>/dev/null || true
  fi
}

cat >"$VICTIM_SRC" <<'C'
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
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
clang -O2 -Wall -Wextra -o "$VICTIM" "$VICTIM_SRC" || exit 2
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
echo "check_exit=$CHECK_RC"
grep -E 'config OK|ERROR|WARNING|refus' "$OUT/check.out" | head -10

systemctl stop "$SERVICE"
sleep 2
if pgrep -x warden >/dev/null; then
  echo "RESULT blocked: a warden process is still running after service stop"
  pgrep -a -x warden
  exit 2
fi

run_in_cg "$VICTIM"
VICTIM_PID=$LAST_PID
for _ in $(seq 1 40); do
  real_uid=$(awk '/^Uid:/{print $2}' "/proc/$VICTIM_PID/status" 2>/dev/null || true)
  [ "$real_uid" = "65534" ] && break
  sleep 0.25
done
echo "victim_pid=$VICTIM_PID victim_uid=${real_uid:-UNKNOWN} victim_exe=$(readlink "/proc/$VICTIM_PID/exe" 2>/dev/null)"
if [ "${real_uid:-}" != "65534" ]; then
  echo "RESULT lsm killed victim setup FAILED"
  exit 3
fi

"$BIN" --config "$CFG" --debug >"$LOG" 2>&1 &
WARDEN_PID=$!
if [ "$CG_OK" -eq 1 ]; then
  # Keep the agent out of the throwaway cgroup: put it in the root cgroup.
  echo "$WARDEN_PID" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
fi
echo "warden_pid=$WARDEN_PID"

ready=0
for _ in $(seq 1 60); do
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
  echo "RESULT kill.ready FAILED"
  tail -60 "$LOG"
  exit 4
fi
echo "kill.ready=PASS"
grep -m1 'protecting 1 immune pid(s)' "$LOG" | sed 's/^/  /'
grep -m1 'ENFORCE mode:' "$LOG" | sed 's/^/  /'

# Positive: outside SIGTERM at the protected victim. The victim ignores SIGTERM,
# so only the responder can explain the sender's death.
run_in_cg python3 -c 'import os,signal,sys,time; time.sleep(1); os.kill(int(sys.argv[1]), signal.SIGTERM); time.sleep(120)' "$VICTIM_PID"
ATTACKER_PID=$LAST_PID
echo "attacker_pid=$ATTACKER_PID"
sleep 2
if kill -0 "$VICTIM_PID" 2>/dev/null; then echo "positive_victim_alive_after_signal=YES"; else echo "positive_victim_alive_after_signal=NO"; fi
killed=0
for _ in $(seq 1 60); do
  state=$(awk '{print $3}' "/proc/$ATTACKER_PID/stat" 2>/dev/null || true)
  if [ -z "$state" ] || [ "$state" = "Z" ]; then killed=1; break; fi
  sleep 0.25
done
if [ "$killed" -eq 1 ]; then
  echo "positive_attacker_killed=PASS"
else
  echo "positive_attacker_killed=FAIL"
fi
# Reap it if it is our direct child; the PID may already be gone.
wait "$ATTACKER_PID" 2>/dev/null
ATTACKER_RC=$?
echo "positive_attacker_wait_status=$ATTACKER_RC"
if kill -0 "$VICTIM_PID" 2>/dev/null; then echo "positive_victim_survived=PASS"; else echo "positive_victim_survived=FAIL"; fi

# Control: same shape, but the victim is not in the protect target. Neither
# process should be killed by Warden.
run_in_cg sleep 300
CONTROL_PID=$LAST_PID
sleep 1
run_in_cg python3 -c 'import os,signal,sys,time; time.sleep(1); os.kill(int(sys.argv[1]), signal.SIGTERM); time.sleep(30)' "$CONTROL_PID"
CONTROL_ATTACKER_PID=$LAST_PID
sleep 3
if kill -0 "$CONTROL_ATTACKER_PID" 2>/dev/null; then
  echo "control_attacker_alive=PASS"
else
  echo "control_attacker_alive=FAIL"
fi
if kill -0 "$CONTROL_PID" 2>/dev/null; then
  echo "control_victim_alive=UNEXPECTED_YES"
else
  echo "control_victim_alive=EXPECTED_NO (SIGTERM terminated it)"
fi

# Kernel and userspace facts.
echo "=== enforcement evidence ==="
grep -nE 'ENFORCED:|ENFORCEMENT|refusing to kill|protected pid|takedown|action=killed|signal=9|pidfd_send_signal|SIGKILL|finding' "$LOG" | tail -40 | sed 's/^/  /'
echo "=== process states ==="
for p in "$VICTIM_PID" "$ATTACKER_PID" "$CONTROL_ATTACKER_PID"; do
  printf 'pid %s state=%s\n' "$p" "$(awk '{print $3}' "/proc/$p/stat" 2>/dev/null || echo GONE)"
done

kill -KILL "$CONTROL_ATTACKER_PID" 2>/dev/null || true
kill -KILL "$CONTROL_PID" 2>/dev/null || true
wait "$CONTROL_ATTACKER_PID" 2>/dev/null || true
wait "$CONTROL_PID" 2>/dev/null || true
CONTROL_ATTACKER_PID=""
CONTROL_PID=""

# Leave a compact machine-readable summary, then stop Warden and let the trap
# restore the service.
cat >"$OUT/summary.txt" <<EOF
check_exit=$CHECK_RC
victim_pid=$VICTIM_PID
attacker_pid=$ATTACKER_PID
attacker_wait_status=$ATTACKER_RC
positive_victim_survived=$(kill -0 "$VICTIM_PID" 2>/dev/null && echo YES || echo NO)
warden_pid=$WARDEN_PID
EOF
cp "$LOG" "$OUT/warden.log"
cp "$CFG" "$OUT/kill.toml"
cp "$VICTIM_SRC" "$OUT/victim.c"
echo "=== summary ==="
cat "$OUT/summary.txt"
echo "RESULT kill-test DONE"
