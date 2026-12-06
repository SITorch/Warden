#!/bin/bash
# Stage 11 follow-up, lab VM only. The quiet-20s probe recorded a self_tamper
# finding whose actor was `ps` — nobody killed anything. Which benign observation
# does the signal hook actually take as a blow against a protected pid? Each
# action below is run alone, with the spool count read after it, so the delta
# names the call. `kill -9` at the end is the positive control: it must produce a
# finding too.
set -uo pipefail
B=/opt/warden-stage11/target/debug/warden
CFG=/tmp/sg_cfg.toml
LOG=/tmp/sg.log
SPOOL=/tmp/sg_spool.jsonl
sudo -n rm -f "$CFG" "$LOG" "$SPOOL" /tmp/sguard
cp /bin/sleep /tmp/sguard

cat > "$CFG" <<'EOF'
mode = "observe"

[protect]
comms = ["sguard"]
protect_self = false

[bridge]
url = "http://127.0.0.1:19113/x"
api_key = "k"
host = "sg"
spool_path = "/tmp/sg_spool.jsonl"
timeout_ms = 1000
backoff_ms = 100000
max_backoff_ms = 100000
EOF

/tmp/sguard 600 </dev/null >/dev/null 2>&1 & G=$!
sleep 1
sudo -n nohup "$B" --config "$CFG" >>"$LOG" 2>&1 </dev/null &
sleep 4
WPID=$(pgrep -f "sg_cfg.toml" | head -1)
echo "warden $WPID, guard $G comm=$(cat /proc/$G/comm)"
grep -E "protecting [0-9]+ pid" "$LOG" | tail -1

count() { sudo -n wc -l "$SPOOL" 2>/dev/null | awk '{print $1+0}'; }
last_actor() { sudo -n tail -n 1 "$SPOOL" 2>/dev/null | python3 -c "
import json, sys
try:
    r = json.loads(sys.stdin.read())
except Exception:
    print('(none)'); raise SystemExit
b = r.get('body', r)
p = b.get('process') or {}
d = b.get('detail') or {}
print('actor=%s/%s uid=%s signal=%s#%s delivery=%s' % (
    p.get('comm'), p.get('pid'), p.get('uid'),
    d.get('signal'), d.get('signal_num'), d.get('delivery')))"; }

base=$(count)
echo "baseline spool records: $base"
step() { # step <label> <command...>
  local label=$1; shift
  local before after
  before=$(count)
  "$@" </dev/null >/dev/null 2>&1 || true
  sleep 2
  after=$(count)
  printf '%-34s delta=%s  %s\n' "$label" "$((after-before))" "$( [ "$after" != "$before" ] && last_actor )"
}

step "ps -p GUARD"            ps -o pid,comm -p "$G"
step "pgrep -P 1 (scan)"      pgrep -f sguard
step "kill -0 GUARD"          kill -0 "$G"
step "cat /proc/GUARD/stat"   cat "/proc/$G/stat"
step "kill -CONT GUARD"       kill -CONT "$G"
step "kill -USR1 GUARD"       kill -USR1 "$G"
step "kill -STOP / -CONT"     bash -c "kill -STOP $G; sleep 0.3; kill -CONT $G"
echo "--- positive control ---"
step "kill -9 GUARD (a real blow)" bash -c "kill -9 $G"
sleep 2
echo "total spool records: $(count)"
echo "--- the detector's own words, last 8 lines ---"
grep -E "SelfTamper|self-tamper|signal|protected" "$LOG" | tail -8 | fold -w 110
sudo -n kill -TERM "$WPID" 2>/dev/null
kill -9 "$G" 2>/dev/null
sudo -n rm -f "$CFG" "$LOG" "$SPOOL" /tmp/sguard
echo "SIGNAL_PROBE_DONE"
