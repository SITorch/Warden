#!/bin/bash
# Stage 11 follow-up probe (lab VM only). Why did the witness carry 174 delivered
# and 815 spooled findings from two attacks? Two candidates, and only one of them
# is a bug:
#   (a) the harness signalled the guards (job control, `kill -0`, the offenders);
#   (b) the protected set is not the two guards but a large set of pids, so
#       ordinary system signalling streams self_tamper findings.
# This probe signals NOTHING for 20 s and then reads what the daemon recorded,
# including the size of the protected set it resolved at startup.
set -uo pipefail
B=/opt/warden-stage11/target/debug/warden
CFG=/tmp/prb_cfg.toml
LOG=/tmp/prb.log
SPOOL=/tmp/prb_spool.jsonl
WP=/tmp/prb_wp
PORT=19112
sudo -n rm -f "$CFG" "$LOG" "$SPOOL" "$WP" /tmp/prbguard
cp /bin/sleep /tmp/prbguard

cat > "$CFG" <<EOF
mode = "observe"

[protect]
comms = ["prbguard"]
protect_self = false

[bridge]
url = "http://127.0.0.1:${PORT}/x"
api_key = "k"
host = "prb"
spool_path = "$SPOOL"
timeout_ms = 1000
backoff_ms = 2000
max_backoff_ms = 2000
EOF

"/tmp/prbguard" 300 </dev/null >/dev/null 2>&1 & G1=$!
"/tmp/prbguard" 300 </dev/null >/dev/null 2>&1 & G2=$!
sleep 2
echo "guards: $G1 comm=$(cat /proc/$G1/comm)  $G2 comm=$(cat /proc/$G2/comm)"

sudo -n nohup "$B" --config "$CFG" >>"$LOG" 2>&1 </dev/null &
sleep 1
WPID=$(sudo -n cat "$LOG" >/dev/null; pgrep -f "prb_cfg.toml" | head -1)
echo "warden pid: [$WPID]"
sleep 3
echo "--- startup lines that matter ---"
grep -E "warden starting|mode=|protecting|prbguard|uplink" "$LOG" | fold -w 110 | head -12
echo "--- how many pids did it put in the protected map? ---"
grep -oE "protecting [0-9]+ pid" "$LOG" | tail -2

echo "waiting 20 s while sending NO signal to either guard…"
sleep 20

echo "--- the guards are still alive: $(ps -o pid,comm -p "$G1" -p "$G2" --no-headers | tr '\n' ' ') ---"
LINES=$(sudo -n wc -l "$SPOOL" 2>/dev/null | awk '{print $1+0}')
echo "spool records after the quiet 20 s: $LINES"
if [ "${LINES:-0}" -ge 1 ]; then
  sudo -n cat "$SPOOL" | python3 -c '
import json, sys, collections
recs = []
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        recs.append(json.loads(line))
    except Exception:
        pass
print(f"{len(recs)} record(s) parsed")
sigs = collections.Counter()
targets = collections.Counter()
actors = collections.Counter()
for r in recs:
    b = r.get("body", r)
    d = b.get("detail") or {}
    sigs[(d.get("signal"), d.get("signal_num"), d.get("delivery"))] += 1
    targets[d.get("target_pid") or b.get("target_pid")] += 1
    p = b.get("process") or {}
    actors[(p.get("comm"), p.get("pid"))] += 1
print("signal/delivery counts:", dict(sigs))
print("distinct target pids:", len(targets), "top:", targets.most_common(6))
print("distinct actor (comm,pid):", len(actors), "top:", actors.most_common(6))
'
fi
sudo -n pkill -TERM -f "prb_cfg.toml" 2>/dev/null
sleep 2
kill -9 "$G1" "$G2" 2>/dev/null
sudo -n rm -f "$CFG" "$LOG" "$SPOOL" "$WP" /tmp/prbguard
echo "PROBE_DONE"
