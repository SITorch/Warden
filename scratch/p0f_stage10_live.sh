#!/bin/bash
# Stage 10 live proof, run on the lab VM only (debian@192.168.122.3, /opt/warden-stage10).
#
# W2K-27 puts the responder's verdict in the delivered envelope. The mutation gate
# that could not say so is measured: pinning main.rs to a constant Action::Observed
# left all 463 bin tests green (report §۷۸). So the witness has to be a PAIR — the
# same binary, the same config, two events whose verdicts differ. A constant
# "observed" passes run 2 and fails run 1; a verdict that cannot reach the wire
# fails both.
#
#   RUN 1  root offender SIGKILLs a protected pid  -> the responder acts: the
#          offender really dies, and the envelope says action="killed",
#          enforcement_requested=true.
#   RUN 2  a protected pid SIGKILLs itself         -> wants_kill is withheld by the
#          detector, the responder never arms, and the envelope says
#          action="observed", enforcement_requested=false.
#
# ORDERING MATTERS, and it cost two runs to learn: protected-set membership is
# resolved from the processes RUNNING at resolve time and pushed into a kernel map,
# and the signal hook only records a blow aimed at a pid already in that map. Both
# protected processes therefore start before Warden, and one PROTECT_REFRESH (10 s)
# is waited out on top of the startup resolve.
#
# mode=enforce and kill_takedown_attacker=true here are the THROWAWAY tree's own
# config in /tmp. The VM's own warden.service (observe, every kill toggle off — read
# in section A), /usr/local/sbin/warden and /etc/warden/warden.toml are only read,
# never written, and are re-checked at the end. Port 9099 belongs to the VM's own
# nginx (measured with ss -ltnp), so the collector listens on 19099.

set -uo pipefail
cd /opt/warden-stage10 || { echo "FATAL: no scratch tree"; exit 1; }
BIN=/opt/warden-stage10/target/debug/warden
CFG=/tmp/s10_config.toml
LOG=/tmp/s10_warden.log
JSONL=/tmp/s10.jsonl
COLLOG=/tmp/s10_collector.log
SPOOL=/tmp/s10_spool.jsonl
OFFPID=/tmp/s10_off.pid
WPIDF=/tmp/s10_wp.txt
GO=/tmp/s10_go
GUARD=/tmp/s10guard
PORT=19099

say() { echo; echo "===== $* ====="; }

cleanup() {
  say "K. teardown"
  [ -n "${WPID:-}" ] && sudo -n kill -9 "$WPID" 2>/dev/null && echo "throwaway warden $WPID stopped"
  [ -n "${OFF:-}" ] && sudo -n kill -9 "$OFF" 2>/dev/null && echo "offender $OFF was still alive, stopped it"
  [ -n "${GP:-}" ] && kill -9 "$GP" 2>/dev/null
  [ -n "${SELF:-}" ] && kill -9 "$SELF" 2>/dev/null
  [ -n "${COL:-}" ] && kill -9 "$COL" 2>/dev/null && echo "collector stopped"
  sleep 2
  echo "leftover throwaway wardens:"; pgrep -af "debug/warden" | grep -v pgrep || echo "  none"
}

say "A. baseline guards (the VM's own deployment must be unchanged at the end)"
systemctl is-active warden.service
systemctl show warden.service -p NRestarts
sudo -n sha256sum /usr/local/sbin/warden
sudo -n stat -c '%y %s' /etc/warden/warden.toml
echo "live service mode line: $(sudo -n grep -m1 '^mode' /etc/warden/warden.toml)"
echo "bpftool prog count: $(sudo -n bpftool prog 2>/dev/null | grep -c '^')"
findmnt -no OPTIONS /proc

# --check opens the spool as root, so a leftover from an earlier attempt is root-owned
# and an unprivileged rm fails: everything this script makes is removed the same way.
sudo -n rm -f "$LOG" "$JSONL" "$SPOOL" "$OFFPID" "$COLLOG" "$WPIDF" "$GO"
cp /bin/sleep "$GUARD"

say "B. throwaway config (enforce, one responder armed, bridge to a loopback collector)"
cat > "$CFG" <<EOF
mode = "enforce"

[protect]
comms = ["s10guard"]
protect_self = false

[respond]
kill_takedown_attacker = true

[bridge]
url = "http://127.0.0.1:${PORT}/api/v1/sentinel/host/"
api_key = "test-key"
host = "s10-witness"
spool_path = "/tmp/s10_spool.jsonl"
EOF
CHECK_OUT=$(sudo -n "$BIN" --config "$CFG" --check 2>&1); CHECK_RC=$?
echo "CHECK_EXIT=$CHECK_RC"
echo "$CHECK_OUT" | grep -Ei "config OK|mode=|kill_|bridge transport|bridge OK|refus|Error" | fold -w 100 | head -20

say "C. the protected processes, started BEFORE the daemon"
# RUN 1's victim: a copy of /bin/sleep, so its comm is the configured name.
"$GUARD" 600 </dev/null >/dev/null 2>&1 &
GP=$!
# RUN 2's victim-and-actor: a bash that renames itself to the protected comm, waits
# for the go flag, then SIGKILLs its own pid. Writing /proc/self/comm is the same
# prctl(PR_SET_NAME) any process can do to itself.
bash -c "echo s10guard > /proc/self/comm; while [ ! -e $GO ]; do sleep 1; done; kill -9 \$\$" \
  </dev/null >/dev/null 2>&1 &
SELF=$!
sleep 2
echo "guard pid $GP comm=$(cat /proc/$GP/comm 2>/dev/null)"
echo "self  pid $SELF comm=$(cat /proc/$SELF/comm 2>/dev/null)"

say "D. collector on 127.0.0.1:$PORT"
python3 scripts/live_bridge_check.py serve --port "$PORT" --api-key test-key --log "$JSONL" \
  </dev/null >"$COLLOG" 2>&1 &
COL=$!
sleep 1
if kill -0 "$COL" 2>/dev/null; then
  echo "collector pid $COL listening"
else
  echo "FATAL: collector died"; cat "$COLLOG"; cleanup; exit 1
fi

say "E. throwaway warden (root, enforce)"
# nohup, not setsid: `nohup CMD` execs CMD, so $! is the daemon's own pid and the
# teardown stops exactly the process it started. pgrep -f would be ambiguous — the
# launching bash's own command line contains the same string.
sudo -n bash -c "nohup $BIN --config $CFG >>$LOG 2>&1 </dev/null & echo \$! > $WPIDF"
sleep 5
WPID=$(cat "$WPIDF" 2>/dev/null)
echo "warden pid: [$WPID]"
if [ -z "$WPID" ] || ! sudo -n kill -0 "$WPID" 2>/dev/null; then
  echo "FATAL: throwaway warden is not running"; tail -25 "$LOG"; cleanup; exit 1
fi
grep -E "warden starting|ENFORCE mode|protecting [0-9]+ pid" "$LOG" | fold -w 100 | head -8
echo "waiting out one refresh window (12s) so both pids are in the kernel map…"
sleep 12
grep -E "protecting [0-9]+ pid" "$LOG" | tail -2 | fold -w 100

say "F. RUN 1 — root offender kills the protected guard"
T0=$(date +%s)
sudo -n bash -c "echo \$\$ > $OFFPID; kill -9 $GP; exec sleep 300" </dev/null >/dev/null 2>&1 &
sleep 2
OFF=$(cat "$OFFPID" 2>/dev/null)
echo "offender pid: [$OFF]  seen at +$(( $(date +%s) - T0 ))s after the attack"
ps -o pid,uid,comm -p "$OFF" 2>/dev/null || echo "offender already gone"
echo "guard after the attack:"; ps -o pid,stat,comm -p "$GP" 2>/dev/null || echo "guard pid $GP gone (the takedown reached it)"

say "G. RUN 1 — did the responder put the offender down?"
i=0
while [ "$i" -lt 24 ]; do
  if ! sudo -n kill -0 "$OFF" 2>/dev/null; then break; fi
  sleep 0.5; i=$((i+1))
done
if sudo -n kill -0 "$OFF" 2>/dev/null; then
  echo "RESULT: offender $OFF was STILL ALIVE after $(( i / 2 ))s — the kill was not delivered"
else
  echo "RESULT: offender $OFF dead at +$(( $(date +%s) - T0 ))s from the attack; this loop only read /proc, it never signalled it"
fi
grep -E "ENFORCED|takedown attempt|action=" "$LOG" | tail -6 | fold -w 110

say "H. RUN 2 — a protected pid signalled itself (verdict must differ)"
touch "$GO"
sleep 4
grep -E "self-termination" "$LOG" | tail -3 | fold -w 110

say "I. the wire: what the collector actually received"
python3 - "$JSONL" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
posts = [r for r in recs if r.get("kind") == "post" and r.get("status") == 200]
print(f"{len(posts)} finding(s) delivered to the collector:")
for p in posts:
    print(f"  {str(p.get('event_id')):<30} {str(p.get('event_type')):<20} {str(p.get('severity')):<9} "
          f"action={str(p.get('action')):<13} enforcement_requested={p.get('enforcement_requested')!r}")
killed = [p for p in posts if p.get("action") == "killed" and p.get("enforcement_requested") is True]
seen   = [p for p in posts if p.get("action") == "observed" and p.get("enforcement_requested") is False]
missing = [p for p in posts if p.get("action") is None]
print()
print("RUN 1 shape (killed + requested):  ", "PASS" if killed else "FAIL", f"({len(killed)})")
print("RUN 2 shape (observed + not):      ", "PASS" if seen else "FAIL", f"({len(seen)})")
print("no verdict on the wire:            ", "FAIL - regression" if missing else "PASS", f"({len(missing)})")
sys.exit(0 if (killed and seen and not missing) else 1)
PY
echo "WITNESS_EXIT=$?"

say "J. the spool: nothing lost on the way to the loopback collector"
sudo -n wc -l "$SPOOL" 2>/dev/null || echo "no spool content (every finding was accepted first try)"

cleanup

say "L. post-run guards — the VM's own deployment untouched"
systemctl is-active warden.service
systemctl show warden.service -p NRestarts
sudo -n sha256sum /usr/local/sbin/warden
sudo -n stat -c '%y %s' /etc/warden/warden.toml
echo "bpftool prog count now: $(sudo -n bpftool prog 2>/dev/null | grep -c '^')"
findmnt -no OPTIONS /proc
sudo -n rm -f "$CFG" "$LOG" "$JSONL" "$SPOOL" "$OFFPID" "$COLLOG" "$GUARD" "$WPIDF" "$GO"
echo "SCRIPT_DONE"
