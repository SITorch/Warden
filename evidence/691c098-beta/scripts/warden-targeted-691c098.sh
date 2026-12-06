#!/usr/bin/env bash
# Targeted fork/exec/exit-storm test for commit 691c098.
# Runs as root on the disposable Debian VM in observe mode, proves the
# lifecycle sensors still move, that the agent survives a process storm, and
# that the ring has no drops or decode/attach errors. The system service is
# stopped for the duration and restored by the EXIT trap.
set -u
COMMIT=691c098
BIN=/usr/local/sbin/warden
SERVICE=warden
D=$(mktemp -d "/root/warden-targeted-${COMMIT}-XXXXXX")
OUT="/home/debian/warden-qual/enforcement/targeted-${COMMIT}-$(basename "$D")"
CFG="$D/config.toml"
LOG="$D/agent.log"
PID=""
mkdir -p "$OUT"

map_keys() {
  local name="$1"; shift
  local id
  id=$(sudo /usr/sbin/bpftool map list | awk -v n="$name" '$0 ~ "name " n " " {gsub(":","",$1); print $1; exit}')
  if [ -z "$id" ]; then
    echo "$name=MAP_MISSING"
    return 1
  fi
  sudo /usr/sbin/bpftool -j map dump id "$id" | python3 -c '
import json, sys
name = sys.argv[1]
keys = [int(k) for k in sys.argv[2:]]
rows = json.load(sys.stdin)
for k in keys:
    e = next((r for r in rows if r["formatted"]["key"] == k), None)
    if e is None:
        print(name + "[" + str(k) + "]=MISSING")
    else:
        print(name + "[" + str(k) + "]=" + str(sum(v["value"] for v in e["formatted"]["values"])))
' "$name" "$@"
}

cleanup() {
  set +e
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null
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
    echo "installed_sha256=$(sha256sum "$BIN" | cut -d' ' -f1)"
    echo "config_sha256=$(sudo sha256sum /etc/warden/warden.toml | cut -d' ' -f1)"
  } > "$OUT/restore.txt"
  echo "=== restore ==="
  cat "$OUT/restore.txt"
  echo "PUBLISHED=$OUT"
}
trap cleanup EXIT

sudo systemctl stop "$SERVICE" >/dev/null 2>&1
sleep 2
if pgrep -x warden >/dev/null; then echo "BLOCKED: warden still running"; pgrep -a -x warden; exit 2; fi
echo "commit=$COMMIT"
echo "base=$D out=$OUT service_stopped=OK"
echo "binary_sha=$(sha256sum "$BIN" | cut -d' ' -f1)"
echo "binary_version=$("$BIN" --version)"

cat > "$CFG" <<EOF
schema_version = 1
mode = "observe"

[protect]
protect_self = false
EOF
chmod 600 "$CFG"
"$BIN" --check --strict --config "$CFG" >"$OUT/check.out" 2>&1
echo "check_exit=$?"
grep -E 'config OK|ERROR|WARNING|refus' "$OUT/check.out" | head -5

"$BIN" --config "$CFG" --debug >"$LOG" 2>&1 &
PID=$!
sleep 6
if ! kill -0 "$PID" 2>/dev/null; then echo "RESULT agent START_FAILED"; tail -25 "$LOG"; exit 1; fi
echo "agent_pid=$PID"
grep -m1 'warden starting:' "$LOG" | sed 's/^/  /'
grep -m1 'BPF-LSM enforcing programs attached' "$LOG" | sed 's/^/  /'
grep -m1 'bpf inventory:' "$LOG" | sed 's/^/  /' || true

echo "=== counters before storm (kinds 1=exec 17=fork 18=exit 19=mprotect) ==="
map_keys ringbuf_events 1 17 18 19
map_keys ringbuf_drops 1 17 18 19

echo "=== fork/exec/exit storm ==="
for round in $(seq 1 10); do
  for i in $(seq 1 30); do
    case $((i % 5)) in
      0) /bin/true ;;
      1) /bin/echo -n "" ;;
      2) /usr/bin/env true ;;
      3) /bin/sh -c ":" ;;
      4) /bin/sleep 0.001 ;;
    esac
  done
  seq 1 20 | xargs -P 8 -I{} sh -c 'sleep 0.01' >/dev/null 2>&1
done
sleep 4

echo "=== counters after storm ==="
map_keys ringbuf_events 1 17 18 19
map_keys ringbuf_drops 1 17 18 19

PROC=$(grep -c 'endpoint:process_creation' "$LOG" || true)
echo "process_creation_findings=$PROC"
grep -E 'endpoint:process_creation|endpoint:process_exit' "$LOG" | tail -6 | sed 's/^/  /'
if kill -0 "$PID" 2>/dev/null; then echo "fork_exit_storm_alive=PASS"; else echo "fork_exit_storm_alive=FAIL"; fi
RING=$(grep -E 'ringbuf: clean|0 undecodable' "$LOG" | tail -1)
echo "ring_line=$RING"
grep -E 'ringbuf: clean' "$LOG" | tail -1 | grep -q '0 dropped' && echo "ring_drops_zero=PASS" || echo "ring_drops_zero=FAIL_OR_NOT_YET_REPORTED"
grep -cE 'optional hook|verifier|BPF program load failed' "$LOG" | sed 's/^/attach_or_verifier_error_lines=/'
sudo /usr/sbin/bpftool prog list | grep -cE 'warden_on_(fork|exit|exec)' | sed 's/^/lifecycle_programs_live=/'
echo "RESULT targeted DONE"
