#!/bin/bash
# Stage 12 / W2K-36 — a deterministic witness of "pid 1 signals a protected process it
# does not parent".
#
#   ./p0o_wk36_probe.sh <warden-binary> <label>
#
# Why this file exists. The sweep's p2 shape is
#
#     systemd-run … /bin/sh -c "$D/guard ignore & wait"
#
# and it is a race. `systemctl stop` sends SIGTERM to the unit's MAIN process first; the
# shell has no handler, so it dies, the guard is reparented — to pid 1, the only reaper
# here — and only then does the cgroup sweep signal the guard. At that moment the sender
# IS the victim's real parent, and `judge_signal`'s first rule, which predates this
# stage, silences it. before6 won the race (2 records, critical); after6 lost it (0
# records) with `0 dropped in-kernel`, so the difference is the schedule, not the judge.
#
# S3 fixes the schedule: the shell traps TERM away, so it is still alive — and still the
# guard's parent — when the sweep reaches the guard. Then the finding must exist in both
# binaries and only its tier may differ: Critical "takedown attempt" before, Low
# "service control" with reason=service_control after.
#
# S4 is the canary: an outside kill(2) at a guard must stay Critical in both, so a
# missing S3 can never be read as "the sensor was off".
set -uo pipefail

BIN=${1:?usage: p0o_wk36_probe.sh <warden-binary> <label>}
LABEL=${2:?label}
D=/tmp/s12o_$LABEL
CFG=$D/cfg.toml
LOG=$D/agent.log
SPOOL=$D/spool.jsonl

say() { printf '%s\n' "$*"; }

rm -rf "$D"; mkdir -p "$D"
cp /tmp/s12_src/helpers.c "$D/helpers.c" || { say "helpers.c missing"; exit 1; }
clang -O0 -o "$D/guard" "$D/helpers.c" || { say "HELPER BUILD FAILED"; exit 1; }

cat > "$D/pycount.py" <<'PY'
import json, sys, collections
path, which = sys.argv[1], sys.argv[2]
target = sys.argv[3] if len(sys.argv) > 3 else ''
rows = []
for line in open(path):
    try:
        r = json.loads(line)
    except ValueError:
        continue
    b = r.get('body', r)
    if (b.get('event_type') or '') != 'endpoint:self_tamper':
        continue
    d = b.get('detail') or {}
    p = b.get('process') or {}
    if target and str(d.get('target_pid')) != target:
        continue
    rows.append((b.get('severity'), (b.get('summary') or '')[:200],
                 json.dumps({k: d.get(k) for k in ('reason', 'signal', 'signal_effect',
                                                   'authorization', 'target_pid')},
                            sort_keys=True)[:400],
                 'actor=%s/%s uid=%s' % (p.get('comm'), p.get('pid'), p.get('uid'))))
if which == 'count':
    print(len(rows))
else:
    for r in rows[-3:]:
        print('      -> [%s] %s' % (r[0], r[1]))
        print('         %s | %s' % (r[3], r[2]))
PY

count() { sudo -n python3 "$D/pycount.py" "$SPOOL" count "${1:-}"; }
rec()   { sudo -n python3 "$D/pycount.py" "$SPOOL" show "${1:-}"; }

cat > "$CFG" <<EOF
mode = "observe"

[protect]
comms = ["guard"]
protect_self = false

[app]
cgroup_contains = []

[bridge]
url = "http://127.0.0.1:19117/x"
api_key = "k"
host = "s12o"
spool_path = "$SPOOL"
timeout_ms = 1000
backoff_ms = 100000
EOF

sudo -n nohup "$BIN" --config "$CFG" >>"$LOG" 2>&1 </dev/null &
sleep 5
WPID=""
for p in $(sudo -n pgrep -f "s12o_$LABEL/cf[g]"); do
  if [ "$(cat "/proc/$p/comm" 2>/dev/null)" = "$(basename "$BIN")" ]; then WPID=$p; break; fi
done
if [ -z "$WPID" ]; then say "AGENT DID NOT START"; tail -20 "$LOG"; exit 1; fi
say "agent $WPID; binary $BIN ($(sha256sum "$BIN" | cut -c1-12)); spool $SPOOL"

shape() { # shape <unit> <cmd> — print the tree systemd actually built
  local u=$1; shift
  sudo -n systemd-run --unit="$u" --quiet --property=TimeoutStopSec=6 --property=Restart=no "$@"
}
pprint() {
  local p=$1
  say "    target pid $p ppid=$(awk '{print $4}' "/proc/$p/stat" 2>/dev/null || echo gone) \
state=$(awk '{print $3}' "/proc/$p/stat" 2>/dev/null || echo -) \
comm=$(cat "/proc/$p/comm" 2>/dev/null || echo -)"
}

say
say "=== S1. the old p1 shape: pid 1 signals its OWN child ==="
shape s12o${LABEL}s1 "$D/guard" ignore
sleep 12
S1=$(systemctl show s12o${LABEL}s1 -p MainPID --value)
pprint "$S1"
b=$(count)
sudo -n systemctl stop s12o${LABEL}s1
sleep 8
say "  records=+$(( $(count) - b ))   (the parent exemption: 0 is the correct answer here)"

say
say "=== S2. the old p2 shape, unmodified — the racy one ==="
shape s12o${LABEL}s2 /bin/sh -c "$D/guard ignore & wait"
sleep 12
S2=$(systemctl show s12o${LABEL}s2 -p MainPID --value)
S2CHILD=$(sudo -n cat "/proc/$S2/task/$S2/children" 2>/dev/null | tr ' ' '\n' | grep -v '^$' | head -1)
say "  main sh $S2 (ppid $(awk '{print $4}' /proc/$S2/stat 2>/dev/null)); guard $S2CHILD"
pprint "${S2CHILD:-0}"
b=$(count "$S2CHILD")
sudo -n systemctl stop s12o${LABEL}s2
sleep 8
say "  records for the guard=+$(( $(count "$S2CHILD") - b ))   <- 0 or 2, decided by the race"
rec "$S2CHILD"

say
say "=== S3. the deterministic shape: the parent survives the first SIGTERM ==="
shape s12o${LABEL}s3 /bin/sh -c "trap '' TERM; $D/guard ignore & sleep 3600"
sleep 12
S3=$(systemctl show s12o${LABEL}s3 -p MainPID --value)
S3CHILD=$(sudo -n cat "/proc/$S3/task/$S3/children" 2>/dev/null | tr ' ' '\n' | grep -v '^$' | head -1)
say "  main sh $S3 (ppid $(awk '{print $4}' /proc/$S3/stat 2>/dev/null)); guard $S3CHILD"
pprint "${S3CHILD:-0}"
b=$(count "$S3CHILD")
sudo -n systemctl stop s12o${LABEL}s3
# 14 s, not 8: the unit ignores SIGTERM, so the witness includes the escalation.
sleep 14
say "  records for the guard=+$(( $(count "$S3CHILD") - b ))"
rec "$S3CHILD"
say "  guard alive after the stop (ignore survives TERM, so yes is expected): \
$(test -d "/proc/$S3CHILD" && echo yes || echo NO)"

say
say "=== S4. canary: an outside kill(2) at a protected guard ==="
"$D/guard" ignore & GU=$!
sleep 10
b=$(count "$GU")
sudo -n /bin/kill -TERM "$GU"
sleep 8
say "  records=+$(( $(count "$GU") - b ))  (must be 1, Critical, unauthorized_signal)"
rec "$GU"

say
say "=== census of every self_tamper record this probe produced ==="
sudo -n python3 "$D/pycount.py" "$SPOOL" count | sed 's/^/  total: /'

say
say "=== teardown ==="
for u in s12o${LABEL}s1 s12o${LABEL}s2 s12o${LABEL}s3; do sudo -n systemctl stop "$u" 2>/dev/null; done
[ -n "${S3CHILD:-}" ] && sudo -n kill -9 "$S3CHILD" 2>/dev/null
sudo -n kill -9 "$GU" 2>/dev/null
for p in $(sudo -n pgrep -f "s12o_$LABEL/cf[g]"); do sudo -n kill -9 "$p" 2>/dev/null; done
sleep 1
say "  agents left: $(sudo -n pgrep -cf "s12o_$LABEL/cf[g]")  guards left: $(pgrep -cf "$D/guar[d]" || echo 0)"
say "P0O_DONE $LABEL"
