#!/usr/bin/env bash
# Isolated BPF-LSM guarded-file enforcement test.
# Uses a throwaway root-owned file, shadow -> armed SIGHUP, and pre-opened fds.
set -u
BIN=/usr/local/sbin/warden
D=$(mktemp -d /tmp/warden-lsm-XXXXXX)
chmod 700 "$D"
SECRET="$D/secret"
CONTROL="$D/control"
CFG="$D/config.toml"
LOG="$D/agent.log"
PID=""

cleanup() {
  exec 8>&- 9<&- 2>/dev/null || true
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null || true
    for _ in $(seq 1 20); do kill -0 "$PID" 2>/dev/null || break; sleep 0.25; done
    kill -KILL "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

printf 'warden-lsm-secret\n' >"$SECRET"; chmod 600 "$SECRET"
printf 'unrelated-control\n' >"$CONTROL"; chmod 600 "$CONTROL"
cat >"$CFG" <<EOF
schema_version = 1
mode = "observe"

[enforce]
arm = false

[[enforce.guarded_files]]
path = "$SECRET"
authorized_uid = 65534
deny = ["read", "write"]
allow_root = false
EOF
chmod 600 "$CFG"

echo "=== temp dir $D ==="
echo "secret_inode=$(stat -c '%d:%i' "$SECRET") config_sha=$(sha256sum "$CFG" | cut -d' ' -f1)"
"$BIN" --check --strict --config "$CFG" >"$D/check.out" 2>&1
echo "check_exit=$?"
grep -E 'config OK|ERROR|WARNING' "$D/check.out" | head -5

"$BIN" --config "$CFG" --debug >"$LOG" 2>&1 &
PID=$!
echo "agent_pid=$PID"
ready=0
for _ in $(seq 1 40); do
  if grep -q 'enforce: guarding 1 inode(s); arm=false' "$LOG"; then ready=1; break; fi
  kill -0 "$PID" 2>/dev/null || break
  sleep 0.5
done
if [ "$ready" -ne 1 ]; then
  echo "RESULT lsm.shadow_ready FAIL"
  tail -30 "$LOG"
  exit 1
fi
echo "shadow_ready=PASS"
grep -m1 'enforce: guarding' "$LOG" | sed 's/^/  /'

# Pre-open fds in shadow. They must survive the SIGHUP and then lose access.
exec 9<"$SECRET"
exec 8>>"$SECRET"

python3 - "$SECRET" "$CONTROL" 9 8 <<'PY'
import os, sys
secret, control = sys.argv[1], sys.argv[2]
fd_r, fd_w = int(sys.argv[3]), int(sys.argv[4])
def say(label, allowed):
    print(f"{label}={'ALLOWED' if allowed else 'DENIED'}")
try:
    os.read(fd_r, 4); say("shadow_pread_open", True)
except OSError as e:
    say("shadow_pread_open", False); print(f"  pread_errno={e.errno}")
try:
    os.read(0, 0)
    with open(control, "rb") as f: f.read(1)
    say("shadow_control", True)
except OSError as e:
    say("shadow_control", False); print(f"  control_errno={e.errno}")
PY

# Flip arm in place and reload the same path.
sed -i 's/^arm = false$/arm = true/' "$CFG"
chmod 600 "$CFG"
kill -HUP "$PID" 2>/dev/null || true
armed=0
for _ in $(seq 1 40); do
  if grep -q 'SIGHUP: guarding 1 inode(s); arm=true' "$LOG"; then armed=1; break; fi
  kill -0 "$PID" 2>/dev/null || break
  sleep 0.5
done
if [ "$armed" -ne 1 ]; then
  echo "RESULT lsm.armed_ready FAIL"
  tail -30 "$LOG"
  exit 1
fi
echo "armed_ready=PASS"
grep -m1 'SIGHUP: guarding' "$LOG" | sed 's/^/  /'

python3 - "$SECRET" "$CONTROL" 9 8 <<'PY'
import os, sys
secret, control = sys.argv[1], sys.argv[2]
fd_r, fd_w = int(sys.argv[3]), int(sys.argv[4])
def attempt(label, fn):
    try:
        fn(); print(f"{label}=ALLOWED")
    except OSError as e:
        print(f"{label}=DENIED:{e.errno}")
attempt("armed_pread_open", lambda: os.read(fd_r, 4))
attempt("armed_pwrite_open", lambda: os.write(fd_w, b"x"))
attempt("armed_ftruncate_open", lambda: os.ftruncate(fd_w, 0))
attempt("armed_fchmod_open", lambda: os.fchmod(fd_w, 0o600))
attempt("armed_fresh_read", lambda: open(secret, "rb").read(1))
attempt("armed_fresh_write", lambda: open(secret, "ab").write(b"x"))
attempt("armed_control_read", lambda: open(control, "rb").read(1))
PY

# Fresh open from a separate shell process too (not only inherited fd).
if cat "$SECRET" >/dev/null 2>"$D/cat.err"; then echo "armed_cat=ALLOWED"; else
  echo "armed_cat=DENIED"; sed 's/^/  /' "$D/cat.err"; fi

echo "=== access events ==="
grep -E 'access_denied|guarded|deny|EPERM|action=' "$LOG" | tail -12 | sed 's/^/  /'
echo "=== arm log ==="
grep -E 'enforce: guarding|SIGHUP: guarding|BPF-LSM enforcing' "$LOG" | tail -8 | sed 's/^/  /'
echo "RESULT lsm DONE"
