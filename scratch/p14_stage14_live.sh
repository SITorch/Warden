#!/bin/bash
# Stage 14 live witness — W2K-31's surviving half: the net_volume in-kernel gate
# must follow SIGHUP, not just boot. Lab VM only (debian@192.168.122.3,
# 6.12.107+deb13-amd64).
#
# What was broken, in one sentence: `[net_volume].enabled` was written to slot 12
# of runtime_cfg exactly once, at boot, while the tick that REPORTS the totals read
# the policy out of the detector — which a reload does replace. So the two halves of
# one sensor moved at different speeds, and the journal never said which posture the
# kernel was in.
#
# Why a unit test cannot close this: the claim is about a map slot on a live kernel
# and about what the verifier accepted at attach. tests/net_volume_abi.rs pins the
# call-site decision (it anchors on src/main.rs as data, from another file); only a
# real reload can show that the slot the kernel reads actually changed.
#
# THE DISCRIMINATING SEQUENCE is four reloads of ONE agent, not four agents:
#
#   V1  enabled = true  (boot)   slot12=1, traffic raises the map
#   V2  reload to false          slot12=0, and traffic leaves the map FROZEN —
#                                the old build kept counting here, which is the bug
#   V3  reload, file UNCHANGED   no flip line at all. This is what a comparison
#                                against `cfg` gets wrong first: `cfg` still holds
#                                boot's `true`, so a no-op reload would announce
#                                "true → false" a second time.
#   V4  reload back to true      slot12=1 again. This is what a comparison against
#                                `cfg` gets wrong fatally: cfg=true, fresh=true, so
#                                it would call the flip "unchanged", never write the
#                                slot, and the operator would get ticks whose totals
#                                cannot move for the rest of the process's life.
#
# The map is read with /usr/sbin/bpftool as root — deliberately NOT through
# Warden's own decoder, because a bug in the userspace half must not be able to
# make the kernel half look right. "Changed or frozen" is answered by hashing the
# whole map dump, so it does not depend on decoding the five u64 fields.
#
# Rules this file runs under: the VM's own warden.service, /usr/local/sbin/warden
# and /etc/warden/warden.toml are never written — hashed as root before and after
# (an unprivileged reader of a 0600 file gets an empty hash, and "empty == empty"
# proves nothing), plus NRestarts and MainPID. The throwaway agent is mode=observe,
# protect_self=false, and a bridge url on a closed port so nothing leaves the box.
# Everything it writes lives under /tmp/p14_stage14 and is removed at the end.
set -uo pipefail

BIN=${BIN:-/opt/warden-stage12/Warden/target/debug/warden}
W=/tmp/p14_stage14
CFG=$W/live.toml
LOG=$W/agent.log
BPT=/usr/sbin/bpftool
TICK_WAIT=${TICK_WAIT:-12}

step() { printf '\n=== %s ===\n' "$*"; }
# Every read of the kernel's side goes through here, and it never asks Warden
# anything: `show` is bpftool with sudo, so the evidence cannot inherit a bug
# from the decoder it is checking.
show() { sudo "$BPT" "$@" 2>/dev/null; }

rm -rf "$W"; mkdir -p "$W"
# The two helpers are transferred separately (they are Python, and the witness
# directory is deleted at the end of this run).
cp "$HOME/p14_tools/traffic.py" "$HOME/p14_tools/gate.py" "$W/" || {
  echo "FATAL: need ~/p14_tools/{{traffic,gate}}.py"; exit 1; }
[ -x "$BIN" ] || { echo "FATAL: no $BIN"; exit 1; }

step "0. preconditions"
uname -r
echo "binary: $($BIN --version)"
echo "host unit (never touched by this script):"
systemctl show warden -p ActiveState -p SubState -p NRestarts -p MainPID | tr '\n' ' '; echo
GUARD_BEFORE=$(sudo sha256sum /usr/local/sbin/warden /etc/warden/warden.toml \
  /etc/systemd/system/warden.service | awk '{print $1}' | tr '\n' ' ')
echo "guard hashes before: $GUARD_BEFORE"
echo "volume maps before start: $(show map list | grep -c 'name net_volume')"

# ---------------------------------------------------------------- config -------
cat > "$CFG" <<TOML
mode = "observe"

[protect]
protect_self = false

[net_volume]
enabled = true
interval_secs = 10
report_min_bytes = 65536
max_rows_per_tick = 8
cgroup_walk_max = 4096
cgroup_root = "/sys/fs/cgroup"

[bridge]
url = "http://127.0.0.1:19118/x"
api_key = "k"
host = "p14"
spool_path = "$W/spool.jsonl"
timeout_ms = 1000
backoff_ms = 100000
max_backoff_ms = 100000
TOML

set_enabled() {
  sed -i "s/^enabled = .*/enabled = $1/" "$CFG"
  grep -q "^enabled = $1" "$CFG" || { echo "FATAL: config edit failed"; exit 1; }
}

# The gate slot, read from the kernel rather than from the agent. One line per
# runtime_cfg array that exists, so a co-resident Warden's slot is visible as a
# second number rather than being silently averaged into the first.
gate_slot() {
  local ids id
  ids=$(show map list | awk '/name runtime_cfg/ {print $1}' | tr -d ':')
  for id in $ids; do
    printf 'map %s slot12=%s\n' "$id" "$(show map dump id "$id" | python3 "$W/gate.py")"
  done
}

volume_dump_hash() {
  local id
  for id in $(show map list | awk '/name net_volume/ {print $1}' | tr -d ':'); do
    printf '%s:%s ' "$id" "$(show map dump id "$id" | sha256sum | cut -c1-12)"
  done
}

traffic() { python3 "$W/traffic.py" 2>&1 | tail -1; }

start_agent() {
  # `sudo -b` is a DETACHED background: the sudo that $! would name exits as soon
  # as the agent is running, so the pid of record has to be taken from the
  # process table, not from the shell's job. The pattern is the binary path plus
  # this run's config path, which no other Warden on the box can match — the host
  # daemon runs /usr/local/sbin/warden against /etc/warden/warden.toml.
  # Polling the log rather than sleeping a fixed number of seconds matters here:
  # the coverage line is part of the evidence, and an agent that failed to attach
  # must fail this run instead of quietly producing four reloads of nothing.
  sudo -b "$BIN" --config "$CFG" > "$LOG" 2>&1
  for _ in $(seq 1 60); do
    grep -q "entering event loop" "$LOG" 2>/dev/null && break
    sleep 0.25
  done
  grep -q "entering event loop" "$LOG" || { echo "FATAL: agent never entered the loop"; tail -20 "$LOG"; exit 1; }
  AGENT_PID=$(pgrep -f "$BIN --config $CFG" | head -1)
  [ -n "$AGENT_PID" ] || { echo "FATAL: the agent is not in the process table"; exit 1; }
  echo "$AGENT_PID" > "$W/agent.pid"
  echo "agent pid $AGENT_PID (uid $(ps -o uid= -p "$AGENT_PID" | tr -d ' ')); wardens live: $(pgrep -c -f 'warden --config|/usr/local/sbin/warden')"
}

reload() {
  local before=$1
  local lines_before
  lines_before=$(wc -l < "$LOG")
  sudo kill -HUP "$(cat "$W/agent.pid")"
  sleep 3
  echo "--- journal since reload (lines $((lines_before+1))..): ---"
  tail -n +"$((lines_before+1))" "$LOG"
}

flip_lines() { grep -c "net_volume emit gate" "$LOG"; }

step "1. V1 — boot with enabled = true"
start_agent
echo "agent started; gate slots: $(gate_slot)"
echo "coverage line:"; grep "network volume" "$LOG" | head -2
traffic
sleep "$TICK_WAIT"
echo "tick lines so far:"; grep -c "net_volume tick\|volume:" "$LOG"
V1_HASH=$(volume_dump_hash)
echo "net_volume maps after traffic: $V1_HASH"
traffic
sleep 2
V1B_HASH=$(volume_dump_hash)
echo "net_volume maps after 2nd traffic: $V1B_HASH"
[ "$V1_HASH" != "$V1B_HASH" ] && echo "V1 VERDICT: PASS — the gate is open, the map moves" \
  || echo "V1 VERDICT: FAIL — traffic did not reach the map while enabled=true"

step "2. V2 — reload with enabled = false"
set_enabled false
reload "V2"
echo "gate slots now: $(gate_slot)"
V2_HASH=$(volume_dump_hash)
traffic
sleep 2
V2B_HASH=$(volume_dump_hash)
echo "map before traffic: $V2_HASH"
echo "map after  traffic: $V2B_HASH"
if [ "$V2_HASH" = "$V2B_HASH" ]; then
  echo "V2 VERDICT: PASS — the kernel stopped counting; 20 MB moved and the map is frozen"
else
  echo "V2 VERDICT: FAIL — the gate stayed open behind a silent report (the W2K-31 bug)"
fi

step "3. V3 — reload again, file UNCHANGED (no-op reload)"
set_enabled false
reload "V3"
echo "flip lines in the whole journal: $(flip_lines) (expect exactly 1: V2's)"
echo "gate slots now: $(gate_slot)"
if [ "$(flip_lines)" -eq 1 ]; then
  echo "V3 VERDICT: PASS — a reload that changes nothing claims nothing"
else
  echo "V3 VERDICT: FAIL — the flip was re-announced, i.e. compared against boot config"
fi

step "4. V4 — reload back to enabled = true (the case boot-comparison loses)"
set_enabled true
reload "V4"
echo "gate slots now: $(gate_slot)"
V4_HASH=$(volume_dump_hash)
traffic
sleep 2
V4B_HASH=$(volume_dump_hash)
echo "map before traffic: $V4_HASH"
echo "map after  traffic: $V4B_HASH"
sleep "$TICK_WAIT"
echo "tick lines after V4 traffic:"; grep -c "net_volume tick\|volume:" "$LOG"
if [ "$V4_HASH" != "$V4B_HASH" ]; then
  echo "V4 VERDICT: PASS — the second flip was written; the kernel counts again"
else
  echo "V4 VERDICT: FAIL — the kernel is still muted while the tick reports: cfg-comparison bug"
fi

step "5. the journal's own account of the four reloads"
grep -n "SIGHUP" "$LOG" | sed 's/^/  /'
echo "flip lines: $(flip_lines) (V2 and V4 → 2 after V4)"

step "6. teardown + host guards"
sudo kill -TERM "$(cat "$W/agent.pid")" 2>/dev/null
sleep 3
sudo kill -0 "$(cat "$W/agent.pid")" 2>/dev/null && echo "WARN: agent still alive" || echo "agent exited cleanly"
echo "volume maps after exit: $(show map list | grep -c 'name net_volume')"
echo "volume programs after exit: $(show prog list 2>/dev/null | grep -c warden_vol)"
ps -eo pid,comm,args | grep -E "target/debug/warden|p14" | grep -v grep || echo "no p14 process left"
systemctl show warden -p ActiveState -p SubState -p NRestarts -p MainPID | tr '\n' ' '; echo
GUARD_AFTER=$(sudo sha256sum /usr/local/sbin/warden /etc/warden/warden.toml \
  /etc/systemd/system/warden.service | awk '{print $1}' | tr '\n' ' ')
echo "guard hashes before: $GUARD_BEFORE"
echo "guard hashes after : $GUARD_AFTER"
[ "$GUARD_BEFORE" = "$GUARD_AFTER" ] && echo "GUARD: unchanged (host binary/config/unit untouched)" \
  || echo "GUARD: CHANGED — investigate"
echo "journal tail:"; tail -6 "$LOG"
rm -rf "$W"
echo "removed $W; remaining: $(ls -d /tmp/p14* 2>/dev/null || echo none)"
