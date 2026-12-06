#!/usr/bin/env bash
# Isolated BPF-LSM guarded-file enforcement test for commit 691c098.
# Covers shadow -> armed denial, pre-opened fds, a file-backed mmap through
# lsm/mmap_file, and a control file. The production service is restored on exit.
set -u
COMMIT=691c098
BIN=/usr/local/sbin/warden
SERVICE=warden
D=$(mktemp -d "/root/warden-lsm-${COMMIT}-XXXXXX")
OUT="/home/debian/warden-qual/enforcement/lsm-${COMMIT}-$(basename "$D")"
SECRET="$D/secret"
CONTROL="$D/control"
CFG="$D/config.toml"
LOG="$D/agent.log"
SPOOL="$D/spool.jsonl"
PID=""
HOLDER=""
mkdir -p "$OUT"

cleanup() {
  set +e
  exec 8>&- 9<&- 2>/dev/null || true
  if [ -n "$HOLDER" ] && kill -0 "$HOLDER" 2>/dev/null; then
    kill -TERM "$HOLDER" 2>/dev/null || true
    wait "$HOLDER" 2>/dev/null || true
  fi
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null || true
    for _ in $(seq 1 40); do kill -0 "$PID" 2>/dev/null || break; sleep 0.25; done
    kill -KILL "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  sudo systemctl start "$SERVICE" >/dev/null 2>&1
  sleep 3
  cp -a "$D"/. "$OUT"/ 2>/dev/null || true
  chown -R debian:debian "$OUT" 2>/dev/null || true
  {
    echo "restored_service_active=$(systemctl is-active "$SERVICE" 2>/dev/null)"
    echo "restored_service_pid=$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null)"
    echo "installed_sha256=$(sha256sum /usr/local/sbin/warden | cut -d' ' -f1)"
    echo "config_sha256=$(sudo sha256sum /etc/warden/warden.toml | cut -d' ' -f1)"
  } > "$OUT/restore.txt"
  echo "=== restore ==="
  cat "$OUT/restore.txt"
  echo "PUBLISHED=$OUT"
}
trap cleanup EXIT

spool_detail() {
  local label="$1"
  python3 - "$label" "$SPOOL" <<'PY'
import json, sys
label, path = sys.argv[1], sys.argv[2]
rows = []
try:
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                o = json.loads(line)
            except Exception:
                continue
            d = o.get("detail") or {}
            if d.get("reason", "").startswith("guarded_access"):
                p = o.get("process") or {}
                rows.append((o.get("event_time_unix_ms"), p.get("pid"), p.get("comm"),
                             p.get("uid"), d.get("reason"), d.get("hook"), d.get("intent"),
                             d.get("denied"), d.get("guarded_ino"), o.get("severity")))
except FileNotFoundError:
    pass
print(f"=== {label}: {len(rows)} guarded-access finding(s) ===")
for r in rows:
    print(r)
PY
}

echo "commit=$COMMIT"
echo "base=$D"
sudo systemctl stop "$SERVICE" >/dev/null 2>&1
sleep 2
if pgrep -x warden >/dev/null; then
  echo "BLOCKED: warden still running"
  pgrep -a -x warden
  exit 2
fi

printf 'warden-lsm-secret\n' >"$SECRET"
printf 'unrelated-control\n' >"$CONTROL"
chmod 600 "$SECRET" "$CONTROL"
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

[bridge]
url = "http://127.0.0.1:9/api/v1/sentinel/host/"
api_key = "probe-key"
spool_path = "$SPOOL"
spool_max_bytes = 8388608
timeout_ms = 300
EOF
chmod 600 "$CFG"
echo "secret_inode=$(stat -c '%d:%i' "$SECRET") config_sha=$(sha256sum "$CFG" | cut -d' ' -f1)"
"$BIN" --check --strict --config "$CFG" >"$D/check.out" 2>&1
echo "check_exit=$?"
grep -E 'config OK|ERROR|WARNING' "$D/check.out" | head -5

cat >"$D/mmap_after_arm.py" <<'PY'
import mmap, os, sys, time
secret, control, ready, go = sys.argv[1:5]
fd_s = os.open(secret, os.O_RDONLY)
fd_c = os.open(control, os.O_RDONLY)

def attempt(label, fd):
    try:
        m = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        m.close()
        print(f"{label}=ALLOWED", flush=True)
    except OSError as e:
        print(f"{label}=DENIED:{e.errno}", flush=True)

attempt("shadow_file_mmap_secret", fd_s)
attempt("shadow_file_mmap_control", fd_c)
open(ready, "w").write("ready\n")
while not os.path.exists(go):
    time.sleep(0.05)
attempt("armed_file_mmap_secret", fd_s)
attempt("armed_file_mmap_control", fd_c)
PY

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
grep -m1 'BPF-LSM enforcing programs attached' "$LOG" | sed 's/^/  /'
sleep 2
grep -m1 'bpf inventory:' "$LOG" | sed 's/^/  /'
echo "=== live hook programs ==="
sudo /usr/sbin/bpftool prog list | grep -E 'warden_on_mmap|warden_guard_mmap_file|warden_on_mprotect' | sed 's/^/  /'
echo "=== spool before ==="
spool_detail BEFORE

python3 "$D/mmap_after_arm.py" "$SECRET" "$CONTROL" "$D/holder.ready" "$D/holder.go" >"$D/holder.out" 2>&1 &
HOLDER=$!
for _ in $(seq 1 40); do
  [ -f "$D/holder.ready" ] && break
  sleep 0.1
done
if [ ! -f "$D/holder.ready" ]; then
  echo "RESULT lsm.holder_ready FAIL"
  cat "$D/holder.out"
  exit 1
fi
echo "holder_ready=PASS"

# Pre-open fds in shadow; they must survive SIGHUP and then lose access.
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

# Release the holder: its pre-opened secret fd must now fail at mmap_file,
# while the same operation on the control file must still succeed.
touch "$D/holder.go"
wait "$HOLDER"
echo "=== file-backed mmap under arm ==="
cat "$D/holder.out"

# Fresh open from a separate shell process too (not only inherited fd).
if cat "$SECRET" >/dev/null 2>"$D/cat.err"; then echo "armed_cat=ALLOWED"; else
  echo "armed_cat=DENIED"; sed 's/^/  /' "$D/cat.err"; fi

echo "=== settling bridge before spool read ==="
sleep 10
echo "=== spool after arm ==="
spool_detail AFTER_ARM
echo "=== access events in log ==="
grep -E 'access_denied|action=' "$LOG" | tail -20 | sed 's/^/  /'
echo "=== arm log ==="
grep -E 'enforce: guarding|SIGHUP: guarding|BPF-LSM enforcing' "$LOG" | tail -8 | sed 's/^/  /'
echo "RESULT lsm-691c098 DONE"
