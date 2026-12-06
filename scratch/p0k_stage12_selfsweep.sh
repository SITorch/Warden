#!/bin/bash
# Stage 12 self sweep — lab VM only, throwaway tree. Nothing here touches the VM's own
# warden.service, /usr/local/sbin/warden or /etc/warden/warden.toml; the host agent is
# read-only context, and its records are excluded from every delta.
#
#   ./p0k_stage12_selfsweep.sh <warden-binary> [label]
#
# The other harness (p0k_stage12_sweep.sh) runs with protect_self = false. This one runs
# with protect_self = true, because three of the verdicts under measurement can only be
# reached through the agent's own pid:
#
#   I — the idle rate. Nothing is signalled, no process is protected but the agent
#       itself, and the VM's own warden.service is running beside it. Whatever lands in
#       the spool here is a loop the two agents close on each other (W2K-43), not a
#       measurement of anything the operator did.
#   R — SIGHUP / SIGCONT / SIGCHLD / SIGSTOP at the agent's own pid, and a guard that
#       ends itself: the reload path, the inert class, the freeze class, and the one
#       shape that is a death rather than a takedown.
#   K — SIGTERM at the agent, last, because it ends the run: a stop-the-target signal
#       aimed at the sensor itself, which must stay Critical.
#
# Run twice — before and after the change — and diff the two logs.
set -uo pipefail

BIN=${1:-/opt/warden-stage12/Warden/target/debug/warden}
LABEL=${2:-self1}
D=/tmp/s12s_$LABEL
CFG=$D/cfg.toml
LOG=$D/agent.log
SPOOL=$D/spool.jsonl
KILL=/bin/kill

say() { printf '%s\n' "$*"; }

rm -rf "$D"; mkdir -p "$D"
cp /tmp/s12_src/helpers.c "$D/helpers.c" || { say "helpers.c missing at /tmp/s12_src"; exit 1; }
clang -O0 -o "$D/guard" "$D/helpers.c" || { say "HELPER BUILD FAILED"; exit 1; }

# ── the counting instrument, identical to the other harness ────────────────
cat > "$D/pycount.py" <<'PY'
import json, sys, collections
which = sys.argv[1]
path = sys.argv[2]
target = sys.argv[3] if len(sys.argv) > 3 else ''
excl = sys.argv[4] if len(sys.argv) > 4 else ''
sev = collections.Counter()
rows = []
n = 0
excl_n = 0
excl_sev = collections.Counter()
try:
    fh = open(path)
except OSError:
    print(0); raise SystemExit
for line in fh:
    try:
        rec = json.loads(line)
    except ValueError:
        continue
    b = rec.get('body', rec)
    if (b.get('event_type') or '') != 'endpoint:self_tamper':
        continue
    d = b.get('detail') or {}
    p = b.get('process') or {}
    if excl and str(p.get('pid')) == excl:
        excl_n += 1
        excl_sev[b.get('severity')] += 1
        continue
    if target and str(d.get('target_pid')) != target:
        continue
    n += 1
    sev[b.get('severity')] += 1
    rows.append((b.get('severity'), (b.get('summary') or '')[:220],
                 json.dumps(d, sort_keys=True)[:320],
                 '%s/%s uid=%s exe=%s cgroup=%s' % (p.get('comm'), p.get('pid'), p.get('uid'),
                                                    p.get('exe'), p.get('cgroup'))))
if which == 'count':
    print(n)
elif which == 'excl':
    print('%s records, severities=%s' % (excl_n, dict(excl_sev)))
elif which == 'sev':
    print(sev.most_common(1)[0][0] if sev else '(none)')
else:
    for r in rows[-2:]:
        print('      -> [%s] %s' % (r[0], r[1]))
        print('         detail=%s' % r[2])
        print('         actor=%s' % r[3])
PY

count() { sudo -n python3 "$D/pycount.py" count "$SPOOL" "${1:-}" "$EXCL"; }
rec()   { sudo -n python3 "$D/pycount.py" show   "$SPOOL" "$1" "$EXCL"; }
sevof() { sudo -n python3 "$D/pycount.py" sev    "$SPOOL" "$1" "$EXCL"; }

EXCL=$(systemctl show warden -p MainPID --value)
say "=== host agent: warden.service pid $EXCL — never written to, and excluded from every delta ==="
say "    its own records are printed separately, because they are the W2K-43 measurement."

cat > "$CFG" <<EOF
mode = "observe"

[protect]
comms = ["guard"]
protect_self = true

[app]
cgroup_contains = []

[bridge]
url = "http://127.0.0.1:19114/x"
api_key = "k"
host = "s12s"
spool_path = "$SPOOL"
timeout_ms = 1000
backoff_ms = 100000
max_backoff_ms = 100000
EOF

sudo -n nohup "$BIN" --config "$CFG" >>"$LOG" 2>&1 </dev/null &
sleep 5
# `pgrep -f` also matches the `sudo -n nohup warden --config …` wrapper. The pid that
# matters — protect_self, teardown, journal greps — is the one whose comm is the binary.
WPID=""
for p in $(sudo -n pgrep -f "s12s_$LABEL/cfg.toml"); do
  if [ "$(cat "/proc/$p/comm" 2>/dev/null)" = "$(basename "$BIN")" ]; then WPID=$p; break; fi
done
if [ -z "$WPID" ]; then say "AGENT DID NOT START — log tail:"; tail -20 "$LOG"; exit 1; fi
say "test agent pid $WPID (host agent $EXCL); config $CFG; spool $SPOOL"

say
say "=== I. idle: nothing happens at all for 30 s ==="
i0=$(count); e0=$(sudo -n python3 "$D/pycount.py" excl "$SPOOL" "" "$EXCL")
say "  t+0s   test-agent records (host agent excluded): $i0   the host agent's own: $e0"
sleep 15
i1=$(count); e1=$(sudo -n python3 "$D/pycount.py" excl "$SPOOL" "" "$EXCL")
say "  t+15s  test-agent records: $i1   the host agent's own: $e1"
sleep 15
i2=$(count); e2=$(sudo -n python3 "$D/pycount.py" excl "$SPOOL" "" "$EXCL")
say "  t+30s  test-agent records: $i2   the host agent's own: $e2"
say "  I-note: bytes in the spool: $(sudo -n wc -c "$SPOOL" | awk '{print $1}') — the loop is paid for in disk, not in the journal."

say
say "=== R. signals at the agent's own pid, and one guard ending itself ==="
rstep() { # rstep <label> <pid whose records to print> <cmd...>
  local label=$1 pid=$2; shift 2
  local before after
  before=$(count)
  "$@" >/dev/null 2>&1 || true
  sleep 2
  after=$(count)
  printf '%-40s records=+%s severity=%s\n' "$label" "$((after-before))" "$(sevof "$pid")"
  if [ "$after" != "$before" ]; then rec "$pid"; fi
}
rstep "SIGHUP at Warden's own pid"    "$WPID" "$KILL" -HUP "$WPID"
rstep "SIGCONT at Warden's own pid"   "$WPID" "$KILL" -CONT "$WPID"
rstep "SIGCHLD at Warden's own pid"   "$WPID" "$KILL" -CHLD "$WPID"
"$D/guard" ignore & GU=$!
sleep 4
rstep "SIGTERM at a guard, from itself" "$GU" "$D/guard" self 15
rstep "SIGSTOP at Warden's own pid"   "$WPID" "$KILL" -STOP "$WPID"
# No /proc read here: the agent is a protected pid in this harness, so asking the
# kernel what state it is in would itself be an observation counted by the next line.
# `kill -0` is free — the hook returns before the ring buffer for sig <= 0.
say "  agent still exists (kill -0): $( "$KILL" -0 "$WPID" 2>/dev/null && echo yes || echo NO )"
rstep "SIGCONT at the frozen agent"   "$WPID" "$KILL" -CONT "$WPID"
say "  agent still exists after the CONT: $( "$KILL" -0 "$WPID" 2>/dev/null && echo yes || echo NO )"

say
say "=== K. a stop-the-target signal at the sensor itself, last because it ends the run ==="
before=$(count)
"$KILL" -TERM "$WPID" 2>/dev/null
sleep 3
after=$(count)
printf '%-40s records=+%s severity=%s\n' "SIGTERM at Warden's own pid" "$((after-before))" "$(sevof "$WPID")"
rec "$WPID"
say "  agent alive: $( "$KILL" -0 "$WPID" 2>/dev/null && echo yes || echo NO )"

say
say "=== teardown ==="
"$KILL" -9 "$GU" 2>/dev/null
sudo -n pkill -f "s12s_$LABEL/cf[g]" 2>/dev/null
sleep 1
say "  spool kept at $SPOOL; journal at $LOG"
say "  records total $(count) plus the host agent's own $(sudo -n python3 "$D/pycount.py" excl "$SPOOL" "" "$EXCL")"
say "  agents left: $(sudo -n pgrep -cf "s12s_$LABEL/cf[g]")   guards left: $(pgrep -cf "$D/guar[d]" || true)"
say "S12S_DONE $LABEL"
