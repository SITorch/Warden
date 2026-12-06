#!/bin/bash
# Stage 7 / W2K-39 live proof, on the lab VM only.
#
# Runs the real responder code against a live process owned by root, from uid 1000,
# under a /proc mounted hidepid=2 in a private mount namespace. The premise being
# tested is the one §۷۰-۱۰ T7 measured for the old build: hidepid=2 answers ENOENT
# for a foreign-uid process that is alive, which the old code reported as
# "the process had already exited". The new code must report `unverifiable`.
#
# Nothing persistent: the mount exists only inside `unshare --mount
# --propagation private`, the target is killed at the end, and the VM's own
# warden.service / binary / config are not touched.

set -uo pipefail
cd /opt/warden-stage7 || exit 1

# The deps/ directory holds BOTH the plain binary and the libtest harness under
# the same glob, and `cargo build` makes the plain one newest. Pick the one that
# lists tests.
HARNESS=""
for f in $(ls -t target/debug/deps/warden-* 2>/dev/null | grep -v '\.d$'); do
  if "$f" --list 2>/dev/null | head -3 | grep -q ": test"; then
    HARNESS="$PWD/$f"
    break
  fi
done
echo "== test harness: [$HARNESS]"
[ -n "$HARNESS" ] || { echo "FATAL: no libtest harness in deps/"; exit 1; }

# A live target owned by root. setsid + redirected stdio, or the command
# substitution's pipe stays open for the life of the target.
TARGET_PID=$(sudo -n setsid sh -c 'sleep 600 >/dev/null 2>&1 </dev/null & echo $!' </dev/null)
echo "== target: [$TARGET_PID]"
ps -o pid,uid,user,comm -p "$TARGET_PID" || exit 1

echo
echo "===== B1: uid 1000 under hidepid=2, target owned by root ====="
sudo -n unshare --mount --propagation private -- /bin/sh -c "
  mount -t proc -o hidepid=2 proc /proc || { echo 'FATAL: mount failed'; exit 1; }
  echo -n 'this namespace /proc options: '; findmnt -no OPTIONS /proc
  echo -n 'stat of the target as uid 1000 through the hidden mount: '
  su debian -c \"stat -c %s /proc/$TARGET_PID/stat 2>&1 | head -1\"
  su debian -c \"WARDEN_HIDDEN_TARGET=$TARGET_PID $HARNESS respond::tests::the_hidepid_enoent_is_not_an_exit --exact --ignored --nocapture\" > /tmp/p0e_b1.out 2>&1
  echo \"B1_EXIT=\$?\"
  tail -14 /tmp/p0e_b1.out
"

echo
echo "===== B2: control, same namespace, same target, run as ROOT ====="
echo "Expected RED: root holds CAP_SYS_PTRACE, so hidepid= cannot hide the target, and"
echo "the test refuses to claim anything when /proc does show it."
sudo -n unshare --mount --propagation private -- /bin/sh -c "
  mount -t proc -o hidepid=2 proc /proc || { echo 'FATAL: mount failed'; exit 1; }
  WARDEN_HIDDEN_TARGET=$TARGET_PID $HARNESS respond::tests::the_hidepid_enoent_is_not_an_exit --exact --ignored --nocapture > /tmp/p0e_b2.out 2>&1
  echo \"B2_EXIT=\$?\"
  tail -12 /tmp/p0e_b2.out
"

echo
echo "===== B3: control, same target, same uid, but the NORMAL /proc ====="
echo "Expected RED and for the right reason: without hidepid= the target's stat is"
echo "world-readable, so identity_of gives Known(...) and the test refuses to claim"
echo "anything about the hidden case. A control that cannot fail proves nothing."
WARDEN_HIDDEN_TARGET=$TARGET_PID "$HARNESS" respond::tests::the_hidepid_enoent_is_not_an_exit --exact --ignored --nocapture > /tmp/p0e_b3.out 2>&1
echo "B3_EXIT=$?"
tail -10 /tmp/p0e_b3.out

echo
echo "===== teardown ====="
rm -f /tmp/p0e_b1.out /tmp/p0e_b2.out /tmp/p0e_b3.out
sudo -n kill -9 "$TARGET_PID" 2>/dev/null && echo "target killed"
sleep 1
ps -p "$TARGET_PID" >/dev/null 2>&1 && echo "WARNING: target still present" || echo "target gone"
echo -n "host /proc options: "; findmnt -no OPTIONS /proc
systemctl is-active warden.service
systemctl show warden.service -p NRestarts
sudo -n sha256sum /usr/local/sbin/warden
echo "progs=$(sudo -n bpftool prog | grep -c '^') (baseline 172)"
echo "SCRIPT_DONE"
