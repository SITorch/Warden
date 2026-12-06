#!/bin/bash
# Stage 12 probe — lab VM only, throwaway. Why did SIGHUP/SIGCHLD/SIGSTOP at the agent's
# own pid produce no finding in self1 while SIGCONT did, when the kernel reported
# "0 dropped in-kernel"?
#
#   ./p0n_selfsignal_probe.sh <warden-binary> <label> [passes]
#
# Three competing explanations, and the probe is built to separate them:
#   drain   — the finding exists, it just lands later than the 2 s window self1 used.
#             If this is it, every number shows up with a 6 s window.
#   blinder — something about the agent's own pid as target drops these specific numbers
#             every time. If this is it, the vanished set is identical across passes.
#   flood   — the W2K-43 loop is running at ~100 events/s and the reader loses real
#             events under it. If this is it, the vanished set differs between passes.
#
# The kernel's own counters are printed at shutdown, so "lost" never has to be inferred.
set -uo pipefail

BIN=${1:?usage: p0n_selfsignal_probe.sh <warden-binary> <label> [passes]}
LABEL=${2:?label}
PASSES=${3:-2}
D=/tmp/s12n_$LABEL
CFG=$D/cfg.toml
LOG=$D/agent.log
SPOOL=$D/spool.jsonl

say() { printf '%s\n' "$*"; }

rm -rf "$D"; mkdir -p "$D"
cp /tmp/s12_src/helpers.c "$D/helpers.c" || { say "helpers.c missing"; exit 1; }
clang -O0 -o "$D/guard" "$D/helpers.c" || { say "HELPER BUILD FAILED"; exit 1; }

cat > "$D/census.py" <<'PY'
import json, sys, collections
c = collections.Counter()
try:
    fh = open(sys.argv[1])
except OSError:
    print("   (no spool)"); raise SystemExit
for line in fh:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    b = r.get('body', r)
    if (b.get('event_type') or '') != 'endpoint:self_tamper':
        continue
    d = b.get('detail') or {}
    p = b.get('process') or {}
    if str(p.get('pid')) == '945':
        continue                      # the host agent: the loop, not the measurement
    sig = d.get('signal_num')
    if sig is None:
        c['ptrace'] += 1
    else:
        c[sig] += 1
print("   signal_num census (host agent excluded):",
      dict(sorted(((k, v) for k, v in c.items() if k != 'ptrace'), key=lambda x: x[0])),
      "| ptrace-class:", c['ptrace'])
PY

# serde_json writes the detail without spaces ("signal_num":18), so counting is done by
# parsing the spool rather than by grepping a hand-written serialization.
census() { sudo -n python3 "$D/census.py" "$SPOOL"; }

cat > "$CFG" <<EOF
mode = "observe"

[protect]
comms = ["guard"]
protect_self = true

[app]
cgroup_contains = []

[bridge]
url = "http://127.0.0.1:19116/x"
api_key = "k"
host = "s12n"
spool_path = "$SPOOL"
timeout_ms = 1000
backoff_ms = 100000
EOF

sudo -n nohup "$BIN" --config "$CFG" >>"$LOG" 2>&1 </dev/null &
sleep 6
WPID=""
for p in $(sudo -n pgrep -f "s12n_$LABEL/cf[g]"); do
  if [ "$(cat "/proc/$p/comm" 2>/dev/null)" = "$(basename "$BIN")" ]; then WPID=$p; break; fi
done
if [ -z "$WPID" ]; then say "AGENT DID NOT START"; tail -20 "$LOG"; exit 1; fi
say "agent $WPID (host agent $(systemctl show warden -p MainPID --value)); binary $BIN"
say "startup protect line: $(sudo -n grep -o 'protecting [0-9]* pid(s) ([0-9]* pushed to kernel)' "$LOG" | tail -1)"
census

for pass in $(seq 1 "$PASSES"); do
  say
  say "=== pass $pass: each number at the agent's OWN pid, 6 s drain ==="
  for pair in "1 HUP" "17 CHLD" "18 CONT"; do
    set -- $pair
    sudo -n kill -"$1" "$WPID" 2>/dev/null
    sleep 6
    say "  after sig $1 ($2):"
    census
  done
  # STOP is last in its own step because it takes the sensor away: nothing it has not
  # already drained will be spooled until something resumes it.
  sudo -n kill -STOP "$WPID" 2>/dev/null
  sleep 6
  say "  after sig 19 (STOP), agent state=$(sudo -n awk '{print $3}' "/proc/$WPID/stat" 2>/dev/null || echo gone):"
  census
  sudo -n kill -CONT "$WPID" 2>/dev/null
  sleep 6
  say "  after the resuming CONT, agent state=$(sudo -n awk '{print $3}' "/proc/$WPID/stat" 2>/dev/null || echo gone):"
  census
  say "  lines matching reload/SIGHUP/protecting so far: $(sudo -n grep -ciE 'reload|SIGHUP|protecting' "$LOG")"
done

say
say "=== control: the same kill path against a GUARD, not the sensor ==="
"$D/guard" ignore & GU=$!
sleep 4
sudo -n kill -HUP "$GU" 2>/dev/null; sleep 3
sudo -n kill -CHLD "$GU" 2>/dev/null; sleep 3
say "  guard $GU state: $(awk '{print $3}' "/proc/$GU/stat" 2>/dev/null || echo gone)"
census

say
say "=== shutdown stats (the kernel's own arithmetic) ==="
sudo -n kill -TERM "$WPID" 2>/dev/null
sleep 5
sudo -n grep -E "shutting down|dropped in-kernel|repeated journal|produced," "$LOG" | tail -4 | cut -c1-200
say
say "=== teardown ==="
sudo -n kill -9 "$GU" 2>/dev/null
for p in $(sudo -n pgrep -f "s12n_$LABEL/cf[g]"); do sudo -n kill -9 "$p" 2>/dev/null; done
say "  agents left: $(sudo -n pgrep -cf "s12n_$LABEL/cf[g]")  guards left: $(pgrep -cf "$D/guar[d]" || true)"
say "P0N_DONE $LABEL"
