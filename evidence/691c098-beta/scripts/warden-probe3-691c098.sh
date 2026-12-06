#!/usr/bin/env bash
# Isolated new-sensor proof for commit 691c098: anonymous mmap(RWX) via the
# security_mmap_file kprobe, mprotect(RWX) regression, and a non-RWX control.
# Dedicated spool and config; the production service is restored on exit.
set -u
COMMIT=691c098
BIN=/usr/local/sbin/warden
SERVICE=warden
D=$(mktemp -d "/root/warden-probe3-${COMMIT}-XXXXXX")
OUT="/home/debian/warden-qual/enforcement/probe3-${COMMIT}-$(basename "$D")"
CFG="$D/config.toml"
LOG="$D/agent.log"
SPOOL="$D/spool.jsonl"
PID=""
mkdir -p "$OUT"

cleanup() {
  set +e
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null
    for _ in $(seq 1 40); do kill -0 "$PID" 2>/dev/null || break; sleep 0.25; done
    kill -KILL "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  map_kind ringbuf_events || true
  map_kind ringbuf_drops || true
  sudo systemctl start "$SERVICE" >/dev/null 2>&1
  sleep 3
  cp -a "$D"/. "$OUT"/ 2>/dev/null || true
  chown -R debian:debian "$OUT" 2>/dev/null || true
  echo "=== service restored ==="
  echo "restored=$(systemctl is-active "$SERVICE") pid=$(systemctl show -p MainPID --value "$SERVICE")"
  echo "installed_sha256=$(sha256sum /usr/local/sbin/warden | cut -d' ' -f1)"
  echo "config_sha256=$(sudo sha256sum /etc/warden/warden.toml | cut -d' ' -f1)"
  echo "PUBLISHED=$OUT"
}
trap cleanup EXIT

map_kind() {
  local name="$1"
  local id
  id=$(sudo /usr/sbin/bpftool map list | awk -v n="$name" '$0 ~ "name " n " " {gsub(":","",$1); print $1; exit}')
  if [ -z "$id" ]; then
    echo "$name[19]: MAP_MISSING"
    return 1
  fi
  sudo /usr/sbin/bpftool -j map dump id "$id" | python3 -c '
import json, sys
name = sys.argv[1]
key = 19
rows = json.load(sys.stdin)
entry = next((r for r in rows if r["formatted"]["key"] == key), None)
if entry is None:
    print(f"{name}[{key}]: KEY_MISSING")
    raise SystemExit(1)
vals = [v["value"] for v in entry["formatted"]["values"]]
print(f"{name}[{key}]: cpus={len(vals)} values={vals} total={sum(vals)}")
' "$name"
}

spool_summary() {
  local label="$1"
  python3 - "$label" "$SPOOL" "$D" <<'PY'
import json, sys
label, path, base = sys.argv[1], sys.argv[2], sys.argv[3]
rows = []
try:
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                o = json.loads(line)
            except Exception:
                continue
            d = o.get("detail") or {}
            if "memory_op" not in d and "W^X" not in (o.get("summary") or ""):
                continue
            p = o.get("process") or {}
            exe = p.get("exe") or ""
            rows.append((o.get("event_time_unix_ms"), p.get("pid"), p.get("comm"), exe,
                         d.get("reason"), d.get("memory_op"), d.get("mprotect_reqprot"),
                         o.get("severity"), o.get("summary"), exe.startswith(base + "/")))
except FileNotFoundError:
    pass
target = [r for r in rows if r[-1]]
print(f"=== {label}: {len(rows)} memory-sensor finding(s), {len(target)} from this probe ===")
for r in rows:
    print(r)
PY
}

extract_targets() {
  python3 - "$SPOOL" "$D" "$COMMIT" <<'PY'
import json, sys
path, base, commit = sys.argv[1], sys.argv[2], sys.argv[3]
out = []
try:
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                o = json.loads(line)
            except Exception:
                continue
            d = o.get("detail") or {}
            p = o.get("process") or {}
            exe = p.get("exe") or ""
            if exe.startswith(base + "/") and ("memory_op" in d or "W^X" in (o.get("summary") or "")):
                o["probe_commit"] = commit
                out.append(o)
except FileNotFoundError:
    pass
with open(base + "/memory-findings.jsonl", "w", encoding="utf-8") as f:
    for o in out:
        f.write(json.dumps(o, sort_keys=True) + "\n")
print(f"target_memory_findings={len(out)}")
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

cat > "$CFG" <<EOF
schema_version = 1
mode = "observe"

[protect]
protect_self = false
comms = []
cgroup_contains = []

[bridge]
url = "http://127.0.0.1:9/api/v1/sentinel/host/"
api_key = "probe-key"
spool_path = "$SPOOL"
spool_max_bytes = 8388608
timeout_ms = 300
EOF
chmod 600 "$CFG"
"$BIN" --check --strict --config "$CFG" >"$D/check.out" 2>&1
echo "check_exit=$?"
tail -2 "$D/check.out"

cat > "$D/mprot.c" <<'EOF'
#include <sys/mman.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); return 2; }
    if (mprotect(p, 4096, PROT_READ|PROT_WRITE|PROT_EXEC) != 0) { perror("mprotect"); return 3; }
    usleep(500000);
    return 0;
}
EOF
cat > "$D/mmap_rwx.c" <<'EOF'
#include <sys/mman.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); return 2; }
    *(volatile unsigned char *)p = 0x90;
    usleep(500000);
    return 0;
}
EOF
cat > "$D/control.c" <<'EOF'
#include <sys/mman.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); return 2; }
    if (mprotect(p, 4096, PROT_READ) != 0) { perror("mprotect"); return 3; }
    usleep(500000);
    return 0;
}
EOF
gcc -O0 -o "$D/mprot" "$D/mprot.c"
gcc -O0 -o "$D/mmap_rwx" "$D/mmap_rwx.c"
gcc -O0 -o "$D/control" "$D/control.c"

"$BIN" --config "$CFG" --debug >"$LOG" 2>&1 &
PID=$!
sleep 8
if ! kill -0 "$PID" 2>/dev/null; then
  echo "RESULT agent START_FAILED"
  tail -30 "$LOG"
  exit 1
fi
echo "agent_pid=$PID"
grep -m1 'warden starting:' "$LOG" | sed 's/^/  /'
grep -m1 'BPF-LSM enforcing programs attached' "$LOG" | sed 's/^/  /'
sleep 3
grep -m1 'bpf inventory:' "$LOG" | sed 's/^/  /'
echo "=== counters BEFORE ==="
map_kind ringbuf_events
map_kind ringbuf_drops
spool_summary BEFORE

echo "=== CONTROL: anonymous RW mmap then mprotect(R) ==="
"$D/control" >"$D/control.out" 2>&1
echo "control_exit=$?"
sleep 5
spool_summary AFTER_CONTROL
map_kind ringbuf_events
map_kind ringbuf_drops

echo "=== TRIGGER: mprotect(RWX) regression ==="
"$D/mprot" >"$D/mprot.out" 2>&1
echo "mprot_exit=$?"
sleep 8
grep -nE 'event_id=.*endpoint:process_creation' "$LOG" | tail -10 | sed 's/^/  /'
spool_summary AFTER_MPROTECT
map_kind ringbuf_events
map_kind ringbuf_drops

echo "=== TRIGGER: anonymous mmap(RWX) via security_mmap_file kprobe ==="
"$D/mmap_rwx" >"$D/mmap.out" 2>&1
echo "mmap_exit=$?"
sleep 8
grep -nE 'event_id=.*endpoint:process_creation' "$LOG" | tail -10 | sed 's/^/  /'
spool_summary AFTER_ANON_MMAP
map_kind ringbuf_events
map_kind ringbuf_drops

echo "=== TRIGGER: repeat anonymous mmap(RWX) ==="
"$D/mmap_rwx" >"$D/mmap2.out" 2>&1
echo "mmap2_exit=$?"
sleep 6
spool_summary AFTER_ANON_MMAP_REPEAT
map_kind ringbuf_events
map_kind ringbuf_drops

echo "=== final ring/counter lines ==="
grep -E 'ringbuf:|shutting down:' "$LOG" | tail -12 | sed 's/^/  /'
echo "=== target findings extract ==="
extract_targets
echo "RESULT probe3-691c098 DONE"
