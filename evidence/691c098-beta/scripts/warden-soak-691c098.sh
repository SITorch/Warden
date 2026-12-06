#!/usr/bin/env bash
# Bounded Warden soak on the disposable VM.
#
# Synthetic process/network/file activity runs in a throwaway cgroup v2 leaf
# under an app cgroup selector, while a manual Warden agent runs with a dead
# loopback bridge so findings have to spool. Measures RSS, CPU ticks, FDs,
# threads, ring drops and spool growth; sends two SIGHUPs and performs one
# graceful stop + restart under continuing activity.
#
# Usage: soak.sh [soak_seconds] [post_restart_seconds]
set -u

DURATION=${1:-300}
POST=${2:-60}
COMMIT=691c098
BIN=/usr/local/sbin/warden
SERVICE=warden
PROFILE=${PROFILE:-/home/debian/warden-qual/configs-691c098/hardened.toml}
BASE="$(mktemp -d "/root/warden-soak-${COMMIT}-XXXXXX")"
OUT="$BASE/evidence"
CFG="$BASE/soak.toml"
LOG="$BASE/warden.log"
LOG2="$BASE/warden-restart.log"
SPOOL="$BASE/spool.jsonl"
DRIVER="$BASE/activity.py"
CG="/sys/fs/cgroup/warden-soak-$(basename "$BASE" | tr -cd 'A-Za-z0-9')"
WARDEN_PID=""
DRIVER_PID=""
SAMPLE_SRC=/home/anonymous/nonexistent

mkdir -p "$OUT"
chmod 700 "$BASE"

cleanup() {
  set +e
  if [ -n "$DRIVER_PID" ] && kill -0 "$DRIVER_PID" 2>/dev/null; then
    kill -TERM "$DRIVER_PID" 2>/dev/null
    sleep 1
    kill -KILL "$DRIVER_PID" 2>/dev/null
    wait "$DRIVER_PID" 2>/dev/null
  fi
  if [ -n "$WARDEN_PID" ] && kill -0 "$WARDEN_PID" 2>/dev/null; then
    kill -TERM "$WARDEN_PID" 2>/dev/null
    for _ in $(seq 1 40); do kill -0 "$WARDEN_PID" 2>/dev/null || break; sleep 0.25; done
    kill -KILL "$WARDEN_PID" 2>/dev/null
    wait "$WARDEN_PID" 2>/dev/null
  fi
  if [ -d "$CG" ]; then
    for p in $(cat "$CG/cgroup.procs" 2>/dev/null); do
      echo "$p" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
    done
    rmdir "$CG" 2>/dev/null || true
  fi
  systemctl start "$SERVICE" >/dev/null 2>&1
  sleep 3
  {
    echo "soak_seconds=$DURATION"
    echo "post_restart_seconds=$POST"
    echo "restored_service_active=$(systemctl is-active "$SERVICE" 2>/dev/null)"
    echo "restored_service_pid=$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null)"
    echo "installed_sha256=$(sha256sum "$BIN" | cut -d' ' -f1)"
    echo "config_sha256=$(sha256sum /etc/warden/warden.toml | cut -d' ' -f1)"
  } >"$OUT/restore.txt"
  echo "=== restore ==="
  cat "$OUT/restore.txt"
  if [ -d /home/debian/warden-qual/enforcement ]; then
    PUB=/home/debian/warden-qual/enforcement/soak-${COMMIT}-$(basename "$BASE")
    rm -rf "$PUB"
    cp -a "$OUT" "$PUB"
    chown -R debian:debian "$PUB"
    echo "PUBLISHED=$PUB"
  fi
}
trap cleanup EXIT

echo "commit=$COMMIT"
echo "base=$BASE cgroup=$CG duration=${DURATION}s post_restart=${POST}s started=$(date -Is)"
echo "kernel=$(uname -r) lsm=$(cat /sys/kernel/security/lsm)"
echo "binary_sha=$(sha256sum "$BIN" | cut -d' ' -f1)"
echo "binary_version=$("$BIN" --version)"
echo "profile=$PROFILE profile_sha=$(sha256sum "$PROFILE" | cut -d' ' -f1)"

if ! mkdir "$CG" 2>/dev/null; then
  echo "RESULT cgroup isolation unavailable"
  exit 2
fi
echo "cgroup_isolation=PASS path=$CG"

# Start from the hardened shipped-profile policy, observe mode. Only the app
# selector and the bridge are changed: every detector default is retained.
cp "$PROFILE" "$CFG"
python3 - "$CFG" "$CG" <<'PY'
import sys
path, cg = sys.argv[1], sys.argv[2]
needle = "warden-soak-"
text = open(path).read()
old = "[app]\ncgroup_contains = []"
assert old in text
text = text.replace(old, f'[app]\ncgroup_contains = ["{needle}"]', 1)
text += f'''
[bridge]
url = "http://127.0.0.1:9/api/v1/sentinel/host/"
api_key = "soak-placeholder"
host = "debian-soak"
timeout_ms = 500
queue_max = 4
spool_path = "{path.rsplit('/',1)[0]}/spool.jsonl"
spool_max_bytes = 16777216
backoff_ms = 100
max_backoff_ms = 1000
'''
open(path, "w").write(text)
PY
chmod 600 "$CFG"

"$BIN" --check --strict --config "$CFG" >"$OUT/check.out" 2>&1
CHECK_RC=$?
echo "check_exit=$CHECK_RC"
grep -E 'config OK|PASS|WARNING|ERROR|refus' "$OUT/check.out" | head -12

systemctl stop "$SERVICE"
sleep 2
if pgrep -x warden >/dev/null; then
  echo "RESULT blocked: a warden process is still running after service stop"
  pgrep -a -x warden
  exit 3
fi

cat >"$DRIVER" <<'PY'
import os, socket, subprocess, sys, threading, time
base, port_file, duration = sys.argv[1], sys.argv[2], float(sys.argv[3])
stop = threading.Event()
counts = {"exec": 0, "file": 0, "conn": 0, "errors": 0}

def server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(64)
    open(port_file, "w").write(str(s.getsockname()[1]))
    s.settimeout(0.5)
    while not stop.is_set():
        try:
            c, _ = s.accept()
            c.settimeout(0.2)
            try:
                c.recv(64)
                c.sendall(b"ok")
            finally:
                c.close()
        except socket.timeout:
            pass
        except OSError:
            break
    s.close()

th = threading.Thread(target=server, daemon=True)
th.start()
for _ in range(100):
    if os.path.exists(port_file) and os.path.getsize(port_file):
        break
    time.sleep(0.02)
port = int(open(port_file).read())
path_a = os.path.join(base, "file-a")
path_b = os.path.join(base, "file-b")
payload = b"w" * 4096
end = time.monotonic() + duration
next_exec = next_file = next_conn = 0.0
last_report = 0
while time.monotonic() < end:
    now = time.monotonic()
    try:
        if now >= next_exec:
            next_exec = now + 0.25
            subprocess.run(["/bin/bash", "-c", ":"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=3)
            counts["exec"] += 1
        if now >= next_file:
            next_file = now + 0.05
            with open(path_a, "wb") as f:
                f.write(payload)
            if counts["file"] % 20 == 0:
                os.replace(path_a, path_b)
                os.unlink(path_b)
            counts["file"] += 1
        if now >= next_conn:
            next_conn = now + 0.10
            c = socket.create_connection(("127.0.0.1", port), timeout=1)
            try:
                c.sendall(b"x" * 32)
                c.recv(8)
            finally:
                c.close()
            counts["conn"] += 1
    except Exception:
        counts["errors"] += 1
        time.sleep(0.02)
    if now - last_report >= 30:
        print(f"activity t={int(now)} exec={counts['exec']} file={counts['file']} "
              f"conn={counts['conn']} errors={counts['errors']}", flush=True)
        last_report = now
    time.sleep(0.005)
stop.set()
print(f"activity done exec={counts['exec']} file={counts['file']} conn={counts['conn']} "
      f"errors={counts['errors']}", flush=True)
PY
chmod 600 "$DRIVER"

run_in_cg() {
  "$@" >>"$BASE/processes.log" 2>&1 &
  LAST_PID=$!
  echo "$LAST_PID" > "$CG/cgroup.procs" 2>/dev/null || true
}

wait_ready() {
  local log="$1" pid="$2" i
  for i in $(seq 1 120); do
    if grep -q 'warden starting: mode=Observe' "$log" 2>/dev/null \
       && grep -q 'BPF-LSM enforcing programs attached' "$log" 2>/dev/null \
       && grep -q 'bridge: delivering to' "$log" 2>/dev/null \
       && grep -Eq 'protecting [1-9][0-9]* immune pid\(s\)' "$log" 2>/dev/null; then
      return 0
    fi
    kill -0 "$pid" 2>/dev/null || return 1
    sleep 0.5
  done
  return 1
}

proc_kb() { awk '/^VmRSS:/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0; }
proc_threads() { awk '/^Threads:/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0; }
proc_ticks() { awk '{s=$14+$15; print s}' "/proc/$1/stat" 2>/dev/null || echo 0; }
proc_fds() { ls "/proc/$1/fd" 2>/dev/null | wc -l; }
spool_bytes() { stat -c %s "$SPOOL" 2>/dev/null || echo 0; }
spool_lines() { wc -l <"$SPOOL" 2>/dev/null || echo 0; }

: >"$OUT/samples.tsv"
echo -e "phase\telapsed_s\trss_kb\tcpu_ticks\tfds\tthreads\tspool_bytes\tspool_lines\tdropped\tring_line" >>"$OUT/samples.tsv"

sample() {
  local phase="$1" elapsed="$2" line dropped
  local pid="$WARDEN_PID"
  line=$(grep 'ringbuf:' "$LOG" "$LOG2" 2>/dev/null | tail -1)
  dropped=$(printf '%s\n' "$line" | grep -oE '[0-9]+ dropped' | head -1 | awk '{print $1}')
  [ -n "$dropped" ] || dropped=UNKNOWN
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$phase" "$elapsed" "$(proc_kb "$pid")" "$(proc_ticks "$pid")" \
    "$(proc_fds "$pid")" "$(proc_threads "$pid")" "$(spool_bytes)" \
    "$(spool_lines)" "$dropped" "$line" >>"$OUT/samples.tsv"
  echo "SAMPLE $phase t=${elapsed}s rss=$(proc_kb "$pid")KB ticks=$(proc_ticks "$pid") fds=$(proc_fds "$pid") threads=$(proc_threads "$pid") spool=$(spool_bytes)B/$(spool_lines)L dropped=$dropped"
}

"$BIN" --config "$CFG" --debug >"$LOG" 2>&1 &
WARDEN_PID=$!
echo "$WARDEN_PID" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
echo "warden_pid=$WARDEN_PID config_sha=$(sha256sum "$CFG" | cut -d' ' -f1)"
if ! wait_ready "$LOG" "$WARDEN_PID"; then
  echo "RESULT soak.ready FAILED"
  tail -80 "$LOG"
  exit 4
fi
echo "soak.ready=PASS"
grep -m1 'warden starting:' "$LOG" | sed 's/^/  /'
grep -m1 'protecting ' "$LOG" | sed 's/^/  /'
grep -m1 'bridge: delivering to' "$LOG" | sed 's/^/  /'

run_in_cg python3 "$DRIVER" "$BASE" "$BASE/port" "$((DURATION + POST + 90))"
DRIVER_PID=$LAST_PID
echo "driver_pid=$DRIVER_PID"
sleep 5
sample pre 0

found=0
for _ in $(seq 1 40); do
  if grep -q 'shell_in_app_cgroup' "$SPOOL" 2>/dev/null; then found=1; break; fi
  sleep 0.5
done
if [ "$found" -eq 1 ]; then echo "activity_finding_observed=PASS"; else echo "activity_finding_observed=NOT_OBSERVED"; fi

SIGHUP_AT1=$((DURATION / 3))
SIGHUP_AT2=$((DURATION * 2 / 3))
next_sample=10
next_hup=1
start=$(date +%s)
while :; do
  now=$(date +%s); elapsed=$((now - start))
  if [ "$elapsed" -ge "$DURATION" ]; then break; fi
  if [ "$elapsed" -ge "$next_sample" ]; then
    sample soak "$elapsed"
    next_sample=$((next_sample + 10))
  fi
  if [ "$next_hup" -eq 1 ] && [ "$elapsed" -ge "$SIGHUP_AT1" ]; then
    kill -HUP "$WARDEN_PID" 2>/dev/null || true
    next_hup=2
    echo "SIGHUP_1_sent_at=${elapsed}s"
  elif [ "$next_hup" -eq 2 ] && [ "$elapsed" -ge "$SIGHUP_AT2" ]; then
    kill -HUP "$WARDEN_PID" 2>/dev/null || true
    next_hup=3
    echo "SIGHUP_2_sent_at=${elapsed}s"
  fi
  sleep 1
done
sample end "$DURATION"

echo "sighup_observations=$(grep -cE 'SIGHUP|reload' "$LOG" || true)"
grep -E 'SIGHUP|reload' "$LOG" | tail -5 | sed 's/^/  /'
if kill -0 "$WARDEN_PID" 2>/dev/null; then echo "sighup_survived=PASS"; else echo "sighup_survived=FAIL"; fi

# Graceful stop under continuing synthetic activity.
STOP_START=$(date +%s%N)
kill -TERM "$WARDEN_PID" 2>/dev/null || true
for _ in $(seq 1 80); do kill -0 "$WARDEN_PID" 2>/dev/null || break; sleep 0.25; done
STOP_END=$(date +%s%N)
WAITED_MS=$(( (STOP_END - STOP_START) / 1000000 ))
if kill -0 "$WARDEN_PID" 2>/dev/null; then
  echo "soak.term_exit=FAIL after ${WAITED_MS}ms"
  kill -KILL "$WARDEN_PID" 2>/dev/null || true
else
  echo "soak.term_exit=PASS after ${WAITED_MS}ms"
fi
wait "$WARDEN_PID" 2>/dev/null || true
WARDEN_PID=""

# Restart while the synthetic driver keeps running.
"$BIN" --config "$CFG" --debug >"$LOG2" 2>&1 &
WARDEN_PID=$!
echo "$WARDEN_PID" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
echo "restart_warden_pid=$WARDEN_PID"
if wait_ready "$LOG2" "$WARDEN_PID"; then
  echo "soak.restart_ready=PASS"
  grep -m1 'bridge: .*recovered' "$LOG2" | sed 's/^/  /' || true
else
  echo "soak.restart_ready=FAIL"
  tail -80 "$LOG2"
  exit 5
fi
for i in $(seq 1 "$POST"); do
  if [ $((i % 10)) -eq 0 ]; then sample restart "$i"; fi
  sleep 1
done
sample restart_end "$POST"
if kill -0 "$DRIVER_PID" 2>/dev/null; then echo "activity_still_running_after_restart=PASS"; else echo "activity_still_running_after_restart=FAIL"; fi
kill -TERM "$WARDEN_PID" 2>/dev/null || true
for _ in $(seq 1 80); do kill -0 "$WARDEN_PID" 2>/dev/null || break; sleep 0.25; done
if kill -0 "$WARDEN_PID" 2>/dev/null; then
  echo "soak.restart_term_exit=FAIL"
  kill -KILL "$WARDEN_PID" 2>/dev/null || true
else
  echo "soak.restart_term_exit=PASS"
fi
wait "$WARDEN_PID" 2>/dev/null || true
WARDEN_PID=""

kill -TERM "$DRIVER_PID" 2>/dev/null || true
for _ in $(seq 1 40); do kill -0 "$DRIVER_PID" 2>/dev/null || break; sleep 0.25; done
kill -KILL "$DRIVER_PID" 2>/dev/null || true
wait "$DRIVER_PID" 2>/dev/null || true
DRIVER_PID=""

cp "$LOG" "$OUT/warden.log"
cp "$LOG2" "$OUT/warden-restart.log"
cp "$CFG" "$OUT/soak.toml"
cp "$DRIVER" "$OUT/activity.py"
cp "$BASE/processes.log" "$OUT/activity.log" 2>/dev/null || true
cp "$SPOOL" "$OUT/spool.jsonl" 2>/dev/null || true
cat >"$OUT/summary.txt" <<EOF
check_exit=$CHECK_RC
duration=$DURATION
post_restart=$POST
term_exit_ms=$WAITED_MS
samples=$(($(wc -l <"$OUT/samples.tsv") - 1))
spool_lines=$(spool_lines)
spool_bytes=$(spool_bytes)
EOF
echo "=== summary ==="
cat "$OUT/summary.txt"
echo "RESULT soak DONE"
