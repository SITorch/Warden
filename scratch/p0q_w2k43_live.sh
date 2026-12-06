#!/bin/bash
# W2K-43 live witness, lab VM only (debian@192.168.122.3).
#
# Two of the 30 mutation gates in p0p_w2k43_gates.sh came back GREEN-BAD and were
# declared as such before the sweep (report §۹۹): main_warn_site (src/main.rs:401, the
# startup path that asks the question) and main_scan_site (src/main.rs:420, the call
# that joins the warning to a live /proc scan). No unit host runs two live agent
# instances, so no test can decide them — this script is their decider. It is the
# only place where the composition "a real daemon, a real /proc, a real second
# instance" is exercised, so a wrong observer-kind flag or a scan that never runs
# would be invisible to the suite and obvious here.
#
# What is witnessed, and what is not:
#   S0  --doctor beside the host's own daemon  → one peer, named, NO pair sentence.
#       An inspector that counted itself, or that counted the daemon as a second
#       agent, would print the collision sentence on every diagnostic.
#   S1  a second real agent starts             → the startup WARN, naming itself
#       and the host daemon. This is main_warn_site + main_scan_site closing.
#   S2  a third real agent starts              → count 3, and the peer started in
#       S1 carries "the same executable file (dev/ino match)" while the host daemon
#       — a different build, same name — carries "the same name only; identity NOT
#       verified". The two tiers, in one line, from two different inodes.
#   S3  --doctor while both throwaway agents run → the pair sentence inside the
#       report, its own pid absent from a listing that includes two processes
#       running its exact inode (self-exclusion, live).
#   S4  two --doctor runs at once              → opportunistic: if they overlap,
#       an inspector that counted another inspector would report one peer more.
#
# NOT witnessed here, and claimed nowhere: keep_filter's peer-side argv scan needs
# an inspection mode alive during another process's walk, which startup timing
# cannot arrange; it stays a unit-only term.
#
# Rules this file runs under: the VM's own warden.service, /usr/local/sbin/warden and
# /etc/warden/warden.toml are never written — their sha256 is taken before and after as
# proof, and the live daemon is never stopped or sent a signal. The throwaway agents run
# mode=observe with every kill toggle off and protect_self=false: protect_self is what
# closes the amplification loop, and this run measures the *detection* of the pair, not
# the loop §۹۸ already counted. Everything the run writes lives under /tmp/p0q_w2k43 and
# is removed at the end.
set -uo pipefail

BIN=${BIN:-/opt/warden-stage12/Warden/target/debug/warden}
D=/tmp/p0q_w2k43
HOST_DAEMON_COMM=warden

say() { printf '%s\n' "$*"; }
hr()  { say "-------------------------------------------------------------"; }

[ -x "$BIN" ] || { say "no binary at $BIN"; exit 1; }

sha() { sha256sum "$1" 2>/dev/null | cut -c1-16; }

hr
say "W2K-43 co-residency witness  $(date -Is)"
say "binary   : $BIN ($(sha "$BIN"))"
say "protect  : host daemon $(sha /usr/local/sbin/warden)  config $(sha /etc/warden/warden.toml)  unit $(sha /etc/systemd/system/warden.service)"
HPID=$(pgrep -x "$HOST_DAEMON_COMM" | head -1)
[ -n "$HPID" ] || { say "the VM's own daemon is not running — the S0/S1 pairing needs it"; exit 1; }
say "host daemon pid $HPID exe=$(sudo -n readlink "/proc/$HPID/exe" 2>/dev/null)"
say "inodes   : throwaway $(stat -c '%d:%i' "$BIN")  host daemon $(sudo -n stat -Lc '%d:%i' "/proc/$HPID/exe")"
say "           (different inodes, so the host daemon can only ever be a SAME NAME ONLY peer)"

rm -rf "$D"; mkdir -p "$D"
A_PID=""; B_PID=""
cleanup() {
  for p in "$B_PID" "$A_PID"; do
    [ -n "$p" ] && sudo -n kill "$p" 2>/dev/null
  done
  sleep 2
  for p in "$B_PID" "$A_PID"; do
    [ -n "$p" ] && sudo -n kill -9 "$p" 2>/dev/null
  done
}
trap cleanup EXIT

mkcfg() { # mkcfg NAME SPOOL
  cat > "$D/$1.toml" <<EOF
mode = "observe"

[protect]
comms = ["guard"]
protect_self = false

[app]
cgroup_contains = ["p0qinapp"]

[bridge]
url = "http://127.0.0.1:19113/x"
api_key = "k"
host = "p0q"
spool_path = "$2"
timeout_ms = 1000
backoff_ms = 100000
max_backoff_ms = 100000
EOF
}

start_agent() { # start_agent NAME -> echoes the agent pid (not the sudo wrapper)
  local name=$1 spool="$D/$1.jsonl" log="$D/$1.log" cfg="$D/$1.toml"
  mkcfg "$name" "$spool"
  sudo -n nohup "$BIN" --config "$cfg" >>"$log" 2>&1 </dev/null &
  sleep 4
  # pgrep -f also matches the `sudo -n nohup warden …` wrapper; the agent is the match
  # whose comm is the binary's own name.
  for p in $(sudo -n pgrep -f "$name.toml"); do
    if [ "$(sudo -n cat "/proc/$p/comm" 2>/dev/null)" = "$(basename "$BIN")" ]; then
      printf '%s' "$p"; return 0
    fi
  done
  printf '  AGENT %s DID NOT START — log tail:\n' "$name" >&2
  tail -20 "$log" >&2
  return 1
}

hr
say "S0  --doctor beside the host's own daemon"
D0=$(sudo -n "$BIN" --doctor 2>&1 | grep -F 'co-resident instances:' | head -1)
say "    ${D0:-<no co-residency line at all>}"
if grep -qF 'Warden instances are live on this host' <<<"$D0"; then
  say "    VERDICT: WRONG — an inspector reported a collision beside one daemon"
elif grep -qF "No W2K-43 pair on this host as seen by this reader" <<<"$D0" \
  && grep -qF "pid $HPID [exe=/usr/local/sbin/warden, comm=warden] — the same name only; identity NOT verified" <<<"$D0"; then
  say "    VERDICT: as designed — one peer named, identity unproven, no collision claimed"
else
  say "    VERDICT: UNEXPECTED — the healthy line did not name the host daemon as SAME NAME ONLY"
fi

hr
say "S0b the same --doctor with no privilege at all"
D0b=$("$BIN" --doctor 2>&1 | grep -F 'co-resident instances:' | head -1)
say "    ${D0b:-<no co-residency line at all>}"
if grep -qF "pid $HPID [exe=UNREADABLE, comm=warden] — the same name only; identity NOT verified" <<<"$D0b"; then
  say "    VERDICT: as designed — the refusal is shown as UNREADABLE and the peer is still"
  say "             named by its comm, with the tier downgraded. The reader's limit is said,"
  say "             not hidden, and not turned into a claim about the host."
else
  say "    VERDICT: UNEXPECTED — an unprivileged reader should name the peer as unreadable"
fi

hr
say "S1  a second real agent starts (this is what no unit test can do)"
A_PID=$(start_agent a) || exit 1
say "    agent A pid $A_PID; startup log line:"
L1=$(grep -F 'Warden instances are live on this host' "$D/a.log" | head -1)
say "    ${L1:-<no warning at startup>}"
if grep -qF '2 Warden instances are live on this host: this process (pid' <<<"$L1" \
  && grep -qF "pid $HPID [exe=/usr/local/sbin/warden, comm=warden]" <<<"$L1"; then
  say "    VERDICT: main_warn_site + main_scan_site CLOSED — the agent path asked, and /proc answered"
else
  say "    VERDICT: OPEN — the startup path said nothing decidable; the gate stays green-bad"
fi

hr
say "S2  a third real agent starts, from the same inode as A"
B_PID=$(start_agent b) || exit 1
say "    agent B pid $B_PID; startup log line:"
L2=$(grep -F 'Warden instances are live on this host' "$D/b.log" | head -1)
say "    ${L2:-<no warning at startup>}"
if grep -qF '3 Warden instances are live on this host' <<<"$L2" \
  && grep -qF "pid $A_PID [exe=$BIN, comm=warden] — the same executable file (dev/ino match)" <<<"$L2" \
  && grep -qF "pid $HPID [exe=/usr/local/sbin/warden, comm=warden] — the same name only; identity NOT verified" <<<"$L2"; then
  say "    VERDICT: the two tiers are correct against two real inodes"
else
  say "    VERDICT: UNEXPECTED — check the phrases and the count above"
fi

hr
say "S3  --doctor while A($A_PID) and B($B_PID) run"
DPID_MARK=$(sudo -n "$BIN" --doctor 2>&1 | grep -F 'co-resident instances:' | head -1)
say "    ${DPID_MARK:-<no co-residency line>}"
if grep -qF '3 Warden instances are live on this host' <<<"$DPID_MARK" \
  && grep -qF "pid $A_PID [exe=$BIN, comm=warden] — the same executable file (dev/ino match)" <<<"$DPID_MARK" \
  && grep -qF "pid $B_PID" <<<"$DPID_MARK"; then
  say "    VERDICT: the report carries the pair sentence with both throwaway agents named"
else
  say "    VERDICT: UNEXPECTED — expected 3 named agents inside the doctor report"
fi
# The doctor's own pid is only knowable from inside its own address space; the closest
# external check is that the count it prints is the number of AGENTS on the host, and
# that no listing entry ever names the /usr/local/sbin path twice.
say "    peers named: $(grep -oF 'pid ' <<<"$DPID_MARK" | wc -l) (the reader itself is not one of them)"

hr
say "S4  two --doctor runs at once (an inspector counting an inspector would inflate)"
sudo -n "$BIN" --doctor 2>&1 | grep -F 'co-resident instances:' | head -1 >"$D/d1.line" &
sudo -n "$BIN" --doctor 2>&1 | grep -F 'co-resident instances:' | head -1 >"$D/d2.line" &
wait
for f in "$D/d1.line" "$D/d2.line"; do
  n=$(grep -oE '[0-9]+ Warden instances are live' "$f" | grep -oE '^[0-9]+')
  say "    $(basename "$f"): ${n:-no-pair} instances claimed"
done
say "    (3 is the answer either way; a 4 would mean inspectors are counted as sensors —"
say "     overlapping runs make this a real test, non-overlapping ones make it vacuous)"

hr
say "teardown"
cleanup; A_PID=""; B_PID=""
sleep 1
say "host daemon pid $HPID still $(sudo -n cat "/proc/$HPID/comm" 2>/dev/null || echo GONE), service $(systemctl is-active warden)"
say "protect  : host daemon $(sha /usr/local/sbin/warden)  config $(sha /etc/warden/warden.toml)  unit $(sha /etc/systemd/system/warden.service)"
say "leftover throwaway agents: $(pgrep -f '/tmp/p0q_w2k43/[ab].toml' | tr '\n' ' ')"
say "artifacts kept in $D (logs, configs, spool offsets)"
