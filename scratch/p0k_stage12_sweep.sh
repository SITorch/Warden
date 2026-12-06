#!/bin/bash
# Stage 12 sweep — lab VM only, throwaway tree. Nothing here touches the VM's own
# warden.service, /usr/local/sbin/warden or /etc/warden/warden.toml.
#
#   ./p0k_stage12_sweep.sh <label> [warden-binary]
#
# S — what the KERNEL does with each signal number, on a target whose handlers are all
#     SIG_DFL. The severity classing wants to copy that table, so it is measured.
# D — what the agent CLAIMS when each signal number arrives at a protected pid.
# P — who the kernel says the sender was (init as parent vs init as cgroup owner),
#     which is the W2K-36 question.
# T — how many findings one ordinary observation costs, which is the W2K-41 question,
#     plus the in-app-cgroup positive control.
#
# Instrument rules, each learned from a previous run of this file:
#   * sends use /bin/kill, never the shell builtin. The builtin makes THIS script the
#     sender, and this script is the guard's real parent, so the hook's from-parent
#     exemption fires and the sweep goes silent for the wrong reason. It also pins every
#     event to one actor pid, which the 10s journal throttle then collapses.
#   * no /proc/<protected pid>/... read outside the T loop: reading a target's stat, exe
#     or environ IS a PTRACE_MODE_READ, so the harness would generate the findings it is
#     trying to count.
#   * counting uses the delivery spool, not the journal: the journal has a
#     per-(actor,type) throttle that delivery deliberately ignores, and the spool record
#     carries the severity, which is the thing under measurement.
#   * protect_self stays OFF in this file. The VM runs its own warden.service beside the
#     test agent; with both protecting themselves, each agent's /proc reads of the other
#     are findings for the other, and each finding is enriched by another /proc read. The
#     pair closes into a loop that measures nothing (p0k_stage12_selfsweep.sh is the
#     harness that measures THAT). Records from the host agent are still excluded from
#     every delta here, so a stray one cannot fake a result.
set -uo pipefail

LABEL=${1:-run}
BIN=${2:-/opt/warden-stage12/Warden/target/debug/warden}
D=/tmp/s12_$LABEL
CFG=$D/cfg.toml
LOG=$D/agent.log
SPOOL=$D/spool.jsonl
SIGS="1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 34 64"
KILL=/bin/kill

say() { printf '%s\n' "$*"; }

rm -rf "$D"; mkdir -p "$D"
cat > "$D/pycount.py" <<'PY'
import json, sys, collections
which = sys.argv[1]
path = sys.argv[2]
target = sys.argv[3] if len(sys.argv) > 3 else ''
excl = sys.argv[4] if len(sys.argv) > 4 else ''
sev = collections.Counter()
actors = collections.Counter()
tags = collections.Counter()
rows = []
n = 0
excl_n = 0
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
    if target and str(d.get('target_pid')) != target:
        continue
    if excl and str(p.get('pid')) == excl:
        excl_n += 1
        continue
    n += 1
    sev[b.get('severity')] += 1
    kind = 'signal' if 'signal_num' in d else 'ptrace'
    actors[(p.get('comm'), kind, b.get('severity'))] += 1
    tags[(kind, d.get('reason'), d.get('signal') or d.get('signal_num'), d.get('signal_effect') or d.get('is_attach'), b.get('severity'))] += 1
    rows.append((b.get('severity'), (b.get('summary') or '')[:200],
                 json.dumps(d, sort_keys=True)[:300],
                 '%s/%s uid=%s exe=%s cgroup=%s' % (p.get('comm'), p.get('pid'), p.get('uid'),
                                                    p.get('exe'), p.get('cgroup'))))
if which == 'count':
    print(n)
elif which == 'sev':
    print(sev.most_common(1)[0][0] if sev else '(none)')
elif which == 'ladder':
    print('severity totals:', dict(sev))
    for key, cnt in sorted(actors.items(), key=lambda kv: -kv[1])[:20]:
        print('  %5s  %-9s %-7s %s' % (cnt, key[0], key[1], key[2]))
    print('reason x signal x effect x severity:')
    for key, cnt in sorted(tags.items(), key=lambda kv: (-kv[1], str(kv[0]))):
        print('  %5s  %-7s %-22s %-9s %-10s %s' % (cnt, key[0], key[1], key[2], key[3], key[4]))
    print('excluded (the host agent\'s own polling):', excl_n)
else:
    for r in rows[-3:]:
        print('      -> [%s] %s' % (r[0], r[1]))
        print('         detail=%s' % r[2])
        print('         actor=%s' % r[3])
PY

rec()     { sudo -n python3 "$D/pycount.py" show   "$SPOOL" "$1" "$EXCL"; }
sevof()   { sudo -n python3 "$D/pycount.py" sev    "$SPOOL" "$1" "$EXCL"; }
count()   { sudo -n python3 "$D/pycount.py" count  "$SPOOL" "${1:-}" "$EXCL"; }

cp /tmp/s12_src/helpers.c "$D/helpers.c" || { say "helpers.c missing at /tmp/s12_src"; exit 1; }
clang -O0 -o "$D/guard" "$D/helpers.c" || { say "HELPER BUILD FAILED"; exit 1; }

# This VM runs its OWN warden.service beside the test agent. With protect_self on,
# that daemon's routine /proc polling of the test agent is itself a stream of
# self_tamper records — measured, then excluded from every delta below, because the
# question here is what the TEST agent claims, not what its neighbour notices.
EXCL=$(systemctl show warden -p MainPID --value)
say "host agent warden.service pid $EXCL — its records are counted separately, never in a delta"

say "=== S. the kernel's own disposition table (no daemon running) ==="
say "sig  state    (T=stopped, S=sleeping-or-ignored, R=running, Z=zombie, gone=exited)"
for s in $SIGS; do
  "$D/guard" dfl & N=$!
  sleep 0.2
  "$KILL" -"$s" "$N" 2>/dev/null
  sleep 0.4
  st=$(awk '{print $3}' "/proc/$N/stat" 2>/dev/null || echo gone)
  nm=$(kill -l "$s" 2>/dev/null || echo "RT?")
  printf '%3s  %-6s %s\n' "$s" "$st" "$nm"
  if [ "$st" != gone ] && [ "$st" != Z ]; then "$KILL" -9 "$N" 2>/dev/null; fi
  wait "$N" 2>/dev/null
done
say "S-note: state=S on an ignore-class number means the default action IS ignore."
say "S-note: state=R means the signal was delivered and the process kept running."

say
say "=== P0. the two unit shapes, read while no agent is watching ==="
sudo -n systemd-run --unit=s12${LABEL}d1 --quiet --property=Restart=no "$D/guard" ignore
sleep 2
D1=$(systemctl show s12${LABEL}d1 -p MainPID --value)
D1PP=$(awk '{print $4}' "/proc/$D1/stat" 2>/dev/null)
say "direct unit: main pid $D1, ppid $D1PP (ppid 1 ⇒ systemd is the parent)"
sudo -n systemd-run --unit=s12${LABEL}d2 --quiet --property=Restart=no /bin/sh -c "$D/guard ignore & wait"
sleep 2
D2=$(systemctl show s12${LABEL}d2 -p MainPID --value)
D2K=$(pgrep -P "$D2" | head -1)
say "shell unit : main pid $D2 ppid $(awk '{print $4}' "/proc/$D2/stat" 2>/dev/null); its guard pid $D2K ppid $D2 (pid 1 is NOT that guard's parent)"
say "cgroups    : $(sed 's/^[0-9]*:://' "/proc/$D1/cgroup" 2>/dev/null) | $(sed 's/^[0-9]*:://' "/proc/$D2K/cgroup" 2>/dev/null)"
sudo -n systemctl stop s12${LABEL}d1 s12${LABEL}d2
sleep 1

cat > "$CFG" <<EOF
mode = "observe"

[protect]
comms = ["guard"]
protect_self = false

[app]
cgroup_contains = ["s12${LABEL}inapp"]

[bridge]
url = "http://127.0.0.1:19112/x"
api_key = "k"
host = "s12"
spool_path = "$SPOOL"
timeout_ms = 1000
backoff_ms = 100000
max_backoff_ms = 100000
EOF

say
say "=== starting agent from $BIN ==="
say "binary sha256 prefix: $(sha256sum "$BIN" | cut -c1-16)"
say "config: $CFG (uplink unreachable ⇒ findings spool to $SPOOL)"
sudo -n nohup "$BIN" --config "$CFG" >>"$LOG" 2>&1 </dev/null &
sleep 5
# pgrep -f matches the `sudo -n nohup warden --config …` wrapper too, and that wrapper
# is not the agent. Pick the match whose comm is the binary, or the pid used for
# protect_self / teardown / journal greps is the wrong process.
WPID=""
for p in $(sudo -n pgrep -f "s12_$LABEL/cfg.toml"); do
  if [ "$(cat "/proc/$p/comm" 2>/dev/null)" = "$(basename "$BIN")" ]; then WPID=$p; break; fi
done
if [ -z "$WPID" ]; then say "AGENT DID NOT START — log tail:"; tail -20 "$LOG"; exit 1; fi
say "agent pid $WPID"
grep -E "protecting|sensor|attached|warden " "$LOG" | tail -6 | fold -w 118

say
say "=== D. the agent's claim per signal number, against a target that survives ==="
declare -A G
for s in $SIGS; do
  "$D/guard" ignore & G[$s]=$!
done
sleep 14
grep -E "protecting [0-9]+ pid" "$LOG" | tail -1
live=0
for s in $SIGS; do "$KILL" -0 "${G[$s]}" 2>/dev/null && live=$((live+1)); done
say "$live guards alive of $(echo $SIGS | wc -w); spooled self_tamper records so far: $(count)"

for s in $SIGS; do
  pid=${G[$s]}
  if ! "$KILL" -0 "$pid" 2>/dev/null; then printf '%3s  guard gone before its turn\n' "$s"; continue; fi
  before=$(count)
  "$KILL" -"$s" "$pid" 2>/dev/null
  sleep 1.2
  after=$(count)
  nm=$(kill -l "$s" 2>/dev/null || echo "RT?")
  if "$KILL" -0 "$pid" 2>/dev/null; then alive=yes; else alive=NO; fi
  printf '%3s  alive=%-3s records=+%s  %s\n' "$s" "$alive" "$((after-before))" "$nm"
  if [ "$after" != "$before" ]; then rec "$pid"; fi
done
say "D-note: records=+0 means no finding at all for that number."

say
say "=== P. who the sender was (W2K-36) ==="
BEFORE=$(count)
sudo -n systemd-run --unit=s12${LABEL}p1 --quiet --property=Restart=no "$D/guard" ignore
sleep 14
P1=$(systemctl show s12${LABEL}p1 -p MainPID --value)
say "unit s12${LABEL}p1: guard pid $P1, whose parent is pid 1 (structure proven at P0)"
sudo -n systemctl stop s12${LABEL}p1
sleep 4
say "  'systemctl stop' on systemd's OWN child: records=+$(( $(count) - BEFORE )) severity=$(sevof "$P1")"
grep -F "protected pid $P1" "$LOG" | tail -2 | cut -c1-240

BEFORE=$(count)
sudo -n systemd-run --unit=s12${LABEL}p2 --quiet --property=Restart=no /bin/sh -c "$D/guard ignore & wait"
sleep 14
P2=$(systemctl show s12${LABEL}p2 -p MainPID --value)
# pgrep -P walks /proc/<pid>/stat of EVERY process, and every protected guard is one of
# them — in before4 that single call accounted for the +34 in the window below, which is
# a T-loop cost, not a P-loop one. The children file names the same pid and is a read of
# the shell, which nothing in this harness protects.
CHILD=$(sudo -n cat "/proc/$P2/task/$P2/children" 2>/dev/null | tr ' ' '\n' | grep -v '^$' | head -1)
say "unit s12${LABEL}p2: main sh pid $P2 (child of pid 1); guard pid $CHILD (child of $P2, NOT of pid 1)"
BEFORE=$(count)
sudo -n systemctl stop s12${LABEL}p2
sleep 4
say "  'systemctl stop' of a cgroup it owns (pid 1 signals a process it does not parent): records=+$(( $(count) - BEFORE )) severity=$(sevof "$CHILD")"
grep -F "protected pid $CHILD" "$LOG" | tail -3 | cut -c1-240

say
say "=== T. findings per ordinary observation (W2K-41) ==="
"$D/guard" ignore & TG=$!
"$D/guard" ignore & TG2=$!
sleep 14
say "targets $TG and $TG2; self_tamper records before this loop: $(count)"
step() {
  local label=$1; shift
  local before after
  before=$(count)
  "$@" >/dev/null 2>&1 || true
  sleep 2
  after=$(count)
  printf '%-42s records=+%s\n' "$label" "$((after-before))"
  if [ "$after" != "$before" ]; then rec "$TG"; fi
}
step "ps -eo pid,comm"                     ps -eo pid,comm
step "pgrep guard"                         pgrep guard
step "top -bn1"                            bash -c "top -bn1 >/dev/null 2>&1 || true"
step "read /proc/TG/environ (same uid)"    "$D/guard" read "$TG"
step "read /proc/TG/environ (root)"        sudo -n "$D/guard" read "$TG"
step "PTRACE_SEIZE TG (same uid)"          "$D/guard" attach "$TG"
step "PTRACE_SEIZE TG (root)"              sudo -n "$D/guard" attach "$TG"

say "positive control — a reader INSIDE the configured [app] cgroup:"
sudo -n systemd-run --unit=s12${LABEL}inapp --quiet --property=Restart=no /bin/sh -c \
  "$D/guard ignore & p=\$!; sleep 6; cat /proc/\$p/stat >/dev/null; ps -o pid,comm -p \$p >/dev/null; sleep 16"
sleep 12
INAPP=$(systemctl show s12${LABEL}inapp -p MainPID --value)
say "s12${LABEL}inapp main pid $INAPP — its cgroup contains the configured needle 's12${LABEL}inapp'"
sleep 14
say "after the in-app reader: self_tamper records total $(count)"
grep -E "\[(info|low|medium|high|critical)\] endpoint:self_tamper" "$LOG" | tail -6 | cut -c1-240
sudo -n systemctl stop s12${LABEL}inapp

say
say "=== severity ladder over every spooled self_tamper record ==="
count
sudo -n python3 "$D/pycount.py" ladder "$SPOOL" "" "$EXCL"

say
say "=== teardown ==="
for s in $SIGS; do "$KILL" -9 "${G[$s]}" 2>/dev/null; done
"$KILL" -9 "$TG" "$TG2" 2>/dev/null
sudo -n kill -TERM "$WPID" 2>/dev/null
sleep 2
sudo -n systemctl stop s12${LABEL}p1 s12${LABEL}p2 2>/dev/null
say "guards left: $(pgrep -cf "$D/guard" || true)   agents left: $(pgrep -cf "s12_$LABEL/cfg.toml" || true)"
say "spool kept at $SPOOL; journal log at $LOG"
say "S12_SWEEP_DONE $LABEL"
