#!/bin/bash
# Stage 11 follow-up, lab VM only. The witness carried ~285 findings from two
# attacks, and the actor could not be named from the collector's view. This sends
# every finding to the spool instead (closed port, huge backoff so nothing is
# popped) and asks the spool record — which carries the actor's comm, pid and uid
# and the target pid — who is actually generating them. Nothing here is a W2K-28
# question: the transport claim is already measured. This is "what did I just
# deliver 285 times", and it gets answered or it gets registered.
set -uo pipefail
B=/opt/warden-stage11/target/debug/warden
CFG=/tmp/p0j_cfg.toml
LOG=/tmp/p0j.log
SPOOL=/tmp/p0j_spool.jsonl
sudo -n rm -f "$CFG" "$LOG" "$SPOOL" /tmp/p0jguard /tmp/p0j_off.pid
cp /bin/sleep /tmp/p0jguard

cat > "$CFG" <<'EOF'
mode = "observe"

[protect]
comms = ["p0jguard"]
protect_self = false

[bridge]
url = "http://127.0.0.1:19114/x"
api_key = "k"
host = "p0j"
spool_path = "/tmp/p0j_spool.jsonl"
timeout_ms = 1000
backoff_ms = 600000
max_backoff_ms = 600000
EOF

/tmp/p0jguard 900 </dev/null >/dev/null 2>&1 & G1=$!
/tmp/p0jguard 900 </dev/null >/dev/null 2>&1 & G2=$!
sleep 1
sudo -n nohup "$B" --config "$CFG" >>"$LOG" 2>&1 </dev/null &
sleep 4
WPID=$(pgrep -f "p0j_cfg.toml" | head -1)
echo "warden $WPID  guards $G1 $G2"
grep -E "protecting [0-9]+ pid" "$LOG" | tail -1
echo "quiet 12 s, nobody touching the guards…"
sleep 12
echo "after quiet window: $(sudo -n wc -l "$SPOOL" 2>/dev/null | awk '{print $1+0}') record(s)"

sudo -n bash -c "echo \$\$ > /tmp/p0j_off.pid; kill -9 $G1; exec sleep 120" </dev/null >/dev/null 2>&1 &
OFF=$(sleep 1; cat /tmp/p0j_off.pid 2>/dev/null)
echo "RUN: root offender $OFF killed protected pid $G1 (observe mode: not touched)"
sleep 15
TOTAL=$(sudo -n wc -l "$SPOOL" 2>/dev/null | awk '{print $1+0}')
echo "spool now: $TOTAL record(s)"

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
actor = collections.Counter()
target = collections.Counter()
summary = collections.Counter()
for r in recs:
    b = r.get("body", r)
    p = b.get("process") or {}
    d = b.get("detail") or {}
    actor[(p.get("comm"), p.get("pid"), p.get("uid"))] += 1
    target[(d.get("target_pid"), d.get("signal"), d.get("delivery"))] += 1
    s = (b.get("summary") or "")[:80]
    summary[s] += 1
print("top actors (comm, pid, uid):")
for k, v in actor.most_common(8):
    print(f"   {v:5}  {k}")
print("top targets (target_pid, signal, delivery):")
for k, v in target.most_common(8):
    print(f"   {v:5}  {k}")
print("top summaries:")
for k, v in summary.most_common(6):
    print(f"   {v:5}  {k}")
'

sudo -n kill -TERM "$WPID" 2>/dev/null
sleep 2
kill -9 "$G2" "$OFF" 2>/dev/null
sudo -n rm -f "$CFG" "$LOG" "$SPOOL" /tmp/p0jguard /tmp/p0j_off.pid
echo "P0J_DONE"
