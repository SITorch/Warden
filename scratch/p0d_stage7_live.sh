#!/bin/bash
# Stage 7 live proof, run on the lab VM only (debian@192.168.122.3, /opt/warden-stage7).
#
# Proves two things the unit tests cannot:
#   A) W2K-38 — the new `--doctor` kill-delivery line distinguishes "the syscall is
#      refused" from "this uid may not signal another owner's process", measured as
#      uid 1000 and as root on the same kernel.
#   B) W2K-39 — under a real `hidepid=2` /proc, a live foreign-uid target that
#      answers ENOENT is reported as `unverifiable`, not as "already exited", by
#      the shipped responder code.
#
# Nothing here touches the VM's own warden.service, /usr/local/sbin/warden or
# /etc/warden/warden.toml. The hidepid mount lives in a private mount namespace
# (--propagation private) that disappears when the command returns.

set -uo pipefail
export PATH=$HOME/.cargo/bin:$PATH
cd /opt/warden-stage7 || { echo "FATAL: no scratch tree"; exit 1; }

HARNESS=$(ls -t target/debug/deps/warden-* 2>/dev/null | grep -v '\.d$' | head -1)
HARNESS="$PWD/$HARNESS"   # absolute: the hidepid namespace drops to another uid
echo "== harness binary: $HARNESS"
[ -x "$HARNESS" ] || { echo "FATAL: no test harness built"; exit 1; }

echo
echo "===== A) --doctor kill delivery, two uids ====="
echo "--- A1: uid 1000 (unprivileged, no CAP_KILL) ---"
id
cargo build --bin warden 2>&1 | tail -3
OUT=$(./target/debug/warden --doctor 2>&1); echo "WARDEN_EXIT=$?"
echo "$OUT" | grep -E "^warden: doctor: (kill delivery|perf)" | fold -w 100
echo "GREP_STATUS=$?"

echo
echo "--- A2: root (uid 0, CAP_KILL) ---"
sudo -n ./target/debug/warden --doctor 2>&1 | grep -E "^warden: doctor: kill delivery" | fold -w 100
echo "DOCTOR_ROOT_STATUS=$?"

echo
echo "--- A3: control — kill -0 as uid 1000 against a root-owned live process ---"
# setsid + all three stdio fds redirected: a backgrounded child that inherits the
# command substitution's stdout would keep the pipe open and hang this script for
# the whole life of the target (measured the hard way: 600 s of nothing).
TARGET_PID=$(sudo -n setsid sh -c 'sleep 600 >/dev/null 2>&1 </dev/null & echo $!' </dev/null)
echo "root-owned target pid: [$TARGET_PID]"
[ -n "$TARGET_PID" ] || { echo "FATAL: no target pid"; exit 1; }
ps -o pid,uid,user,comm -p "$TARGET_PID"
echo "kill -0 as uid 1000:"; kill -0 "$TARGET_PID" 2>&1; echo "rc=$?"

echo
echo "--- A4: the seccomp branch, in the mechanism the shipped unit uses ---"
# A transient unit that denies ONLY pidfd_send_signal, with the same errno the
# production filter reports (SystemCallErrorNumber=EPERM). Nothing persistent is
# created and the VM's own warden.service is not touched.
sudo -n systemd-run --wait --pipe --quiet \
  -p WorkingDirectory=/opt/warden-stage7 \
  -p SystemCallFilter='~pidfd_send_signal' \
  -p SystemCallErrorNumber=EPERM \
  /opt/warden-stage7/target/debug/warden --doctor 2>&1 \
  | grep -E "^warden: doctor: (kill delivery|perf)" | fold -w 100
echo "SYSTEMD_RUN_STATUS=$?"

echo
echo "===== B) hidepid=2 over a private /proc, live foreign-uid target ====="
sudo -n unshare --mount --propagation private -- /bin/sh -c "
  mount -t proc -o hidepid=2 proc /proc || { echo 'FATAL: hidepid mount failed'; exit 1; }
  echo 'mount inside the namespace:'; findmnt -no OPTIONS /proc
  echo 'is the root target visible in /proc as root inside it?'; ls -d /proc/$TARGET_PID >/dev/null 2>&1 && echo yes || echo no
  su debian -c \"WARDEN_HIDDEN_TARGET=$TARGET_PID $HARNESS respond::tests::the_hidepid_enoent_is_not_an_exit --exact --ignored --nocapture\" 2>&1 | tail -20
  echo 'negative control, EXPECTED TO GO RED: the same code as root inside the same hidepid=2 mount, where CAP_SYS_PTRACE makes nothing hidden — if this one passed, the test above would not have been measuring a hidden target at all'
  WARDEN_HIDDEN_TARGET=$TARGET_PID $HARNESS respond::tests::the_hidepid_enoent_is_not_an_exit --exact --ignored --nocapture 2>&1 | tail -8
"
echo "NAMESPACE_EXIT=$?"

echo
echo "===== teardown ====="
sudo -n kill -9 "$TARGET_PID" 2>/dev/null && echo "target $TARGET_PID killed"
ps -p "$TARGET_PID" >/dev/null 2>&1 && echo "WARNING: target still alive" || echo "target gone"
echo "--- guards: the VM's own deployment must be untouched ---"
systemctl is-active warden.service
systemctl show warden.service -p NRestarts
sudo -n sha256sum /usr/local/sbin/warden
sudo -n stat -c '%y %s' /etc/warden/warden.toml
echo "bpftool prog count now: $(sudo -n bpftool prog 2>/dev/null | grep -c '^') (baseline 172)"
findmnt -no OPTIONS /proc
echo "SCRIPT_DONE"
