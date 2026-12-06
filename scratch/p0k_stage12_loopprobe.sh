#!/bin/bash
# Stage 12 micro-test — lab VM only, throwaway. One variable: protect_self.
#
# Question: does a second Warden instance on a host that already runs
# warden.service start reporting ALL BY ITSELF, with no attacker, no signals,
# no guards, nothing but its own startup?
#
# Both agents attach the same hooks and each protects its own pid. Warden A's
# scan reads /proc of Warden B; that read is a self_tamper finding for B; B
# enriches its finding by reading A's /proc; that read is a finding for A. The
# cycle needs no input. This script measures the idle rate and the moment it
# stops (when the second instance is killed).
set -uo pipefail

BIN=${1:-/opt/warden-stage12/Warden/target/debug/warden}
LABEL=${2:-loop1}
D=/tmp/s12x_$LABEL
rm -rf "$D"; mkdir -p "$D"
cat > "$D/cfg.toml" <<EOF
mode = "observe"

[protect]
comms = []
protect_self = true

[app]
cgroup_contains = []

[bridge]
url = "http://127.0.0.1:19113/x"
api_key = "k"
host = "s12x"
spool_path = "$D/spool.jsonl"
timeout_ms = 1000
backoff_ms = 100000
max_backoff_ms = 100000
EOF

echo "=== host agent: $(systemctl show warden -p MainPID --value) (untouched, this script never writes to it)"
sudo -n nohup "$BIN" --config "$D/cfg.toml" >>"$D/agent.log" 2>&1 </dev/null &
sleep 6
MINE=$(sudo -n pgrep -f "s12x_$LABEL/cfg[.]toml" | head -1)
[ -n "$MINE" ] || { echo "SECOND AGENT DID NOT START"; tail -20 "$D/agent.log"; exit 1; }
echo "second agent pid $MINE — nothing else is running, nothing is signalled, no process is protected but itself"
for i in 1 2 3 4 5 6; do
  sleep 10
  echo "  t+$((i*10))s  self_tamper records in the second agent's spool: $(sudo -n wc -l "$D/spool.jsonl" 2>/dev/null | awk '{print $1}')  spool bytes: $(stat -c %s "$D/spool.jsonl" 2>/dev/null || echo 0)"
done
echo "=== host journal lines naming pid $MINE in the same window: $(sudo -n journalctl -u warden --since '-75s' --no-pager | grep -c "$MINE")"
sudo -n pkill -f "s12x_$LABEL/cf[g]"
sleep 12
AFTER=$(sudo -n wc -l "$D/spool.jsonl" 2>/dev/null | awk '{print $1}')
sleep 12
B=$(sudo -n wc -l "$D/spool.jsonl" 2>/dev/null | awk '{print $1}')
echo "=== after killing the second agent: spool lines $AFTER then $B (identical ⇒ the loop was the only producer)"
sudo -n python3 - "$D/spool.jsonl" <<'PY'
import json, sys, collections
c = collections.Counter()
for line in open(sys.argv[1]):
    try:
        b = json.loads(line); b = b.get('body', b)
    except ValueError:
        continue
    d = b.get('detail') or {}
    p = b.get('process') or {}
    c[(str(p.get('comm')) + '/' + str(p.get('pid')), str(d.get('target_pid')), str(d.get('ptrace_mode')), b.get('severity'))] += 1
for k, v in c.most_common(8):
    print('  %6s  actor=%s target=%s mode=%s %s' % (v, k[0], k[1], k[2], k[3]))
PY
echo "S12X_DONE $LABEL"
