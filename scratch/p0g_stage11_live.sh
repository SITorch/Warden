#!/bin/bash
# Stage 11 live proof, lab VM only (debian@192.168.122.3, /opt/warden-stage11).
#
# W2K-28: the transport gate judged only IP literals, so spelling the uplink as a
# NAME walked around it. Two gates were added — a startup resolve-and-classify
# (config::resolve_uplink_names) and a delivery guard on the address the request
# would really use (BridgeClient::resolve). The mutation gate for the second one
# came back GREEN: swallowing the refusal inside resolve() left every unit test
# passing (report §۸۱, M3b), so the unit suite cannot prove this wire. This
# witness therefore has to be a PAIR on ONE running daemon with ONE config, where
# the only thing that changes is what the name answers:
#
#   RUN 1  s11flip.test -> 127.0.0.1   (loopback)  -> finding delivered, HTTP 200
#   RUN 2  s11flip.test -> 203.0.113.9 (TEST-NET)  -> "PUBLICLY ROUTABLE ... not
#          sending", and the finding goes to the on-host spool instead
#
# RUN 1 is the control: it shows the daemon, the detector, the queue and this
# exact config really do put a finding on the wire, so RUN 2's silence is the
# guard and not a dead sender. The flip is only visible at delivery time because
# RUN 2's failed connect calls forget() and clears the cached address.
#
# The hosts file is bind-mounted inside `unshare -m` after `mount --make-rprivate
# /`, so the VM's own /etc/hosts is never written and the remap dies with the
# namespace; its md5 is taken before and after as proof. 203.0.113.0/24 is RFC
# 5737 documentation space — public-classified, with no real service behind it —
# and the guard refuses BEFORE connect(), which is what the "no attempt to
# 203.0.113.9" assertion checks: the log would name the address if a socket had
# been tried.
#
# mode=observe with every kill toggle off: nothing is enforced here, only
# detected, reported and transported. Port 19111 is ours; the VM's own nginx owns
# 9099. The VM's warden.service, /usr/local/sbin/warden and /etc/warden/warden.toml
# are read in section A and re-checked in section Z, never written.
#
# ORDERING, learned the hard way in stage 10 and still true: protected-set
# membership is resolved from the processes RUNNING at resolve time, so both
# guards start before the daemon and one PROTECT_REFRESH (10 s) is waited out.

set -uo pipefail
cd /opt/warden-stage11 || { echo "FATAL: no scratch tree"; exit 1; }
BIN=/opt/warden-stage11/target/debug/warden
CFG=/tmp/s11_config.toml
CFG_ATTESTED=/tmp/s11_config_attested.toml
CFG_LITERAL=/tmp/s11_config_literal.toml
LOG=/tmp/s11_warden.log
JSONL=/tmp/s11_collector.jsonl
COLLOG=/tmp/s11_collector.log
SPOOL=/tmp/s11_spool.jsonl
WPIDF=/tmp/s11_wp.txt
HOSTS_A=/tmp/s11_hosts_a
HOSTS_B=/tmp/s11_hosts_b
HOSTS_P=/tmp/s11_hosts_p
RESOLV_BH=/tmp/s11_resolv_blackhole
NSS_DNS=/tmp/s11_nss_dns
IN_NS=/tmp/s11_in_ns.sh
NS_START=/tmp/s11_ns_start.sh
GUARD=/tmp/s11guard
PORT=19111

PASS=0
FAIL=0
check() { # check <name> <condition-result(0/1)> [detail]
  local name=$1 rc=$2 detail=${3:-}
  if [ "$rc" = "0" ]; then
    PASS=$((PASS+1)); printf 'PASS  %s\n' "$name"
  else
    FAIL=$((FAIL+1)); printf 'FAIL  %s %s\n' "$name" "$detail"
  fi
}

say() { echo; echo "===== $* ====="; }

# Count the records the collector accepted, from the JSON rather than from a
# grep of its serialisation — the spacing of json.dumps is not a contract.
posted() {
  python3 -c '
import json, sys
n = 0
try:
    for line in open(sys.argv[1]):
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except Exception:
            continue
        if r.get("kind") == "post" and r.get("status") == 200:
            n += 1
except FileNotFoundError:
    pass
print(n)' "$JSONL" 2>/dev/null || echo 0
}

run_in_ns() { # $1 hosts, $2 resolv or "-", $3 nsswitch or "-", rest = command
  local hf=$1 rf=$2 nf=$3; shift 3
  sudo -n unshare -m bash "$IN_NS" "$hf" "$rf" "$nf" "$@"
}

cleanup() {
  say "Y. teardown"
  [ -n "${WPID:-}" ] && sudo -n kill -TERM "$WPID" 2>/dev/null && echo "throwaway warden $WPID signalled TERM (its shutdown path flushes the queue)"
  sleep 3
  [ -n "${WPID:-}" ] && sudo -n kill -9 "$WPID" 2>/dev/null
  [ -n "${NSPID:-}" ] && kill -9 "$NSPID" 2>/dev/null
  [ -n "${GP1:-}" ] && kill -9 "$GP1" 2>/dev/null
  [ -n "${GP2:-}" ] && kill -9 "$GP2" 2>/dev/null
  [ -n "${OFF1:-}" ] && sudo -n kill -9 "$OFF1" 2>/dev/null
  [ -n "${OFF2:-}" ] && sudo -n kill -9 "$OFF2" 2>/dev/null
  [ -n "${COL:-}" ] && kill -9 "$COL" 2>/dev/null
  sleep 1
  echo "leftover throwaway wardens:"; pgrep -af "debug/warden" | grep -v pgrep || echo "  none"
}

say "A. baseline guards (the VM's own deployment must be unchanged at the end)"
systemctl is-active warden.service
systemctl show warden.service -p NRestarts
sudo -n sha256sum /usr/local/sbin/warden
sudo -n stat -c '%y %s' /etc/warden/warden.toml
HOSTS_MD5_BEFORE=$(md5sum /etc/hosts | cut -d' ' -f1); echo "host /etc/hosts md5: $HOSTS_MD5_BEFORE"
echo "bpftool prog count: $(sudo -n bpftool prog 2>/dev/null | grep -c '^')"
findmnt -no OPTIONS /proc
echo "listening on $PORT before we start anything: $(ss -ltnH "sport = :$PORT" 2>/dev/null | wc -l) socket(s)"

# --check opens the spool as root, so a leftover from an earlier attempt is
# root-owned and an unprivileged rm fails: everything this script makes is
# removed the same way it was made.
sudo -n rm -f "$LOG" "$JSONL" "$COLLOG" "$SPOOL" "$WPIDF" "$CFG" "$CFG_ATTESTED" "$CFG_LITERAL" \
  "$HOSTS_A" "$HOSTS_B" "$HOSTS_P" "$RESOLV_BH" "$NSS_DNS" "$IN_NS" "$NS_START" "$GUARD" /tmp/s11_off*.pid /tmp/s11_ns.log

say "B. fixtures: three hosts files and the namespace wrappers"
printf '127.0.0.1\ts11flip.test\n' > "$HOSTS_A"
printf '203.0.113.9\ts11flip.test\n' > "$HOSTS_B"
printf '10.8.0.5\ts11priv.test\n' > "$HOSTS_P"
# A nameserver in RFC 5737 TEST-NET-1: the query goes out and nothing answers, so
# glibc would sit on it for ~10 s. Only used to prove Warden's own 2 s deadline.
printf 'nameserver 192.0.2.1\noptions timeout:5 attempts:2\n' > "$RESOLV_BH"
# Debian's default nsswitch puts mdns4_minimal [NOTFOUND=return] before dns, which
# can short-circuit a non-.local name before the blackhole is ever reached. For
# the deadline case the chain has to be the plain files→dns one.
printf 'passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n' > "$NSS_DNS"
cat > "$IN_NS" <<'EOF'
#!/bin/bash
hf=$1
rf=$2
nf=$3
shift 3
mount --make-rprivate /
[ "$rf" = "-" ] || mount --bind "$rf" /etc/resolv.conf
[ "$nf" = "-" ] || mount --bind "$nf" /etc/nsswitch.conf
mount --bind "$hf" /etc/hosts
exec "$@"
EOF
chmod 755 "$IN_NS"

bridge_block() { # bridge_block <url> [extra lines...]
  local url=$1; shift
  cat <<EOF
mode = "observe"

[protect]
comms = ["s11guard"]
protect_self = false

[bridge]
url = "$url"
api_key = "test-key"
host = "s11-witness"
spool_path = "/tmp/s11_spool.jsonl"
timeout_ms = 2000
backoff_ms = 500
max_backoff_ms = 2000
$*
EOF
}

bridge_block "http://s11flip.test:${PORT}/api/v1/sentinel/host/" > "$CFG"
bridge_block "http://s11flip.test:${PORT}/api/v1/sentinel/host/" "allow_public_plaintext = true" > "$CFG_ATTESTED"
bridge_block "http://127.0.0.1:${PORT}/api/v1/sentinel/host/" > "$CFG_LITERAL"

say "C. phase 1 — the startup gate, in a real process with the real resolver"
# P1-a: an IP literal must not cost a lookup at all (no note, and no DNS delay).
T0=$(date +%s%3N); OUT=$(sudo -n "$BIN" --config "$CFG_LITERAL" --check 2>&1); RC=$?; T=$(($(date +%s%3N)-T0))
echo "literal: rc=$RC ${T}ms"; echo "$OUT" | grep -Ei "uplink|bridge transport" | fold -w 100 | head -4
[ "$RC" = "0" ] && ! grep -q "uplink host" <<<"$OUT"; check "P1-a IP literal: exit 0 and no resolution note" $? "(rc=$RC out=$(echo "$OUT" | tr '\n' ' ' | cut -c1-160))"

# P1-b: a name the resolver cannot answer is said out loud, and the agent still
# starts. This is the P0-1 property: a network-dependent gate must never become
# a crash loop. The wall time is the live measurement of the 2 s resolver budget
# that the unit tests deliberately cannot pin (a unit test would have to wait on
# a real stalled resolver); it must land near 2 s, not near glibc's own ~10 s.
T0=$(date +%s%3N); OUT=$(sudo -n "$BIN" --config "$(bridge_block "http://s11gone.test:${PORT}/x" > /tmp/s11_config_gone.toml; echo /tmp/s11_config_gone.toml)" --check 2>&1); RC=$?; TB=$(($(date +%s%3N)-T0))
echo "unresolvable: rc=$RC ${TB}ms"; echo "$OUT" | grep -Ei "uplink|classif|starts" | fold -w 100 | head -4
[ "$RC" = "0" ] && grep -Eq "could not be classified|resolved to no addresses" <<<"$OUT"; check "P1-b dead resolver: exit 0 + the honest 'could not be classified' line" $? "(rc=$RC)"
[ "$TB" -le 4000 ]; check "P1-b' a name that fails FAST costs ${TB}ms and does not hang --check (this is not the 2 s deadline; P1-g measures that)" $?

# P1-g: THE deadline case. A nameserver that never answers would leave glibc
# hanging ~10 s; Warden's own helper-thread budget must abandon the lookup at 2 s
# and still start the agent. No unit test can measure this, and the earlier run of
# this witness did not either — the fast NXDOMAIN in P1-b never reached the budget.
T0=$(date +%s%3N); OUT=$(run_in_ns "$HOSTS_A" "$RESOLV_BH" "$NSS_DNS" "$BIN" --config /tmp/s11_config_gone.toml --check 2>&1); RC=$?; TG=$(($(date +%s%3N)-T0))
echo "blackholed resolver: rc=$RC ${TG}ms"; echo "$OUT" | grep -Ei "classif|finish" | fold -w 100 | head -3
[ "$RC" = "0" ] && [ "$TG" -ge 1800 ] && [ "$TG" -le 4500 ]; check "P1-g a resolver that never answers is abandoned at ~2 s (${TG}ms), and --check still exits 0" $? "(rc=$RC ms=$TG)"

# P1-c: the name answers PUBLIC — the W2K-28 bypass — so --check refuses.
OUT=$(run_in_ns "$HOSTS_B" - - "$BIN" --config "$CFG" --check 2>&1); RC=$?
echo "public name: rc=$RC"; echo "$OUT" | grep -Ei "PUBLICLY ROUTABLE|resolved to|allow_public_plaintext" | fold -w 100 | head -5
[ "$RC" != "0" ] && grep -q "PUBLICLY ROUTABLE" <<<"$OUT" && grep -q "203.0.113.9" <<<"$OUT"; check "P1-c name resolving to a public address: --check REFUSES" $? "(rc=$RC out=$(echo "$OUT" | tr '\n' ' ' | cut -c1-200))"

# P1-d: the same target, attested, loads — with the attestation said out loud.
OUT=$(run_in_ns "$HOSTS_B" - - "$BIN" --config "$CFG_ATTESTED" --check 2>&1); RC=$?
echo "attested: rc=$RC"; echo "$OUT" | grep -Ei "uplink host|attestation" | fold -w 100 | head -3
[ "$RC" = "0" ] && grep -q "allow_public_plaintext" <<<"$OUT"; check "P1-d same public answer + attestation: loads, and says so" $? "(rc=$RC)"

# P1-e/P1-f: trusted answers load and are reported as what they are.
OUT=$(run_in_ns "$HOSTS_A" - - "$BIN" --config "$CFG" --check 2>&1); RC=$?
[ "$RC" = "0" ] && grep -q "127.0.0.1 (loopback" <<<"$OUT"; check "P1-e loopback answer: loads, reported as loopback" $? "(rc=$RC out=$(echo "$OUT" | tr '\n' ' ' | cut -c1-160))"
OUT=$(run_in_ns "$HOSTS_P" - - "$BIN" --config "$(bridge_block "http://s11priv.test:${PORT}/x" > /tmp/s11_config_priv.toml; echo /tmp/s11_config_priv.toml)" --check 2>&1); RC=$?
[ "$RC" = "0" ] && grep -q "private range" <<<"$OUT"; check "P1-f private answer: loads, reported as a private range" $? "(rc=$RC out=$(echo "$OUT" | tr '\n' ' ' | cut -c1-160))"

say "D. phase 2 setup — collector, protected guards, then the daemon inside the namespace"
cat > "$NS_START" <<EOF
#!/bin/bash
mount --make-rprivate /
mount --bind $HOSTS_A /etc/hosts
nohup $BIN --config $CFG >>$LOG 2>&1 </dev/null &
echo \$! > $WPIDF
wait
EOF
chmod 755 "$NS_START"

python3 scripts/live_bridge_check.py serve --port "$PORT" --api-key test-key --log "$JSONL" \
  </dev/null >"$COLLOG" 2>&1 &
COL=$!
sleep 1
kill -0 "$COL" 2>/dev/null; check "collector listening on 127.0.0.1:$PORT" $? "(see $COLLOG)"

cp /bin/sleep "$GUARD"
"$GUARD" 900 </dev/null >/dev/null 2>&1 & GP1=$!
"$GUARD" 900 </dev/null >/dev/null 2>&1 & GP2=$!
sleep 2
echo "guards: $GP1 ($(cat /proc/$GP1/comm 2>/dev/null)) and $GP2 ($(cat /proc/$GP2/comm 2>/dev/null))"

sudo -n unshare -m bash "$NS_START" >/tmp/s11_ns.log 2>&1 & NSPID=$!
sleep 5
WPID=$(cat "$WPIDF" 2>/dev/null)
echo "namespace launcher pid: [$NSPID]  warden pid: [$WPID]"
[ -n "$WPID" ] && sudo -n kill -0 "$WPID" 2>/dev/null; check "throwaway warden is running as root inside the mount namespace" $? "(ns log: $(cat /tmp/s11_ns.log 2>/dev/null | tr '\n' ' ' | cut -c1-200))"
grep -E "warden starting|mode=Observe|protecting [0-9]+ pid|uplink host" "$LOG" | fold -w 100 | head -8
echo "waiting out one refresh window (12 s) so both guards are in the kernel map…"
sleep 12
grep -q "uplink host s11flip.test resolved to 127.0.0.1" "$LOG"; check "daemon logged the loopback answer at startup (the advisory is audible in the journal path too)" $?

say "E. RUN 1 — control: the name answers loopback, so the finding is delivered"
sudo -n bash -c "echo \$\$ > /tmp/s11_off1.pid; kill -9 $GP1; exec sleep 200" </dev/null >/dev/null 2>&1 &
sleep 4
OFF1=$(cat /tmp/s11_off1.pid 2>/dev/null)
echo "offender pid: [$OFF1] (observe mode: it is not touched)"
ps -o pid,stat,comm -p "$GP1" 2>/dev/null || echo "guard $GP1 gone (the signal the detector was built to see)"
python3 - "$JSONL" <<'PY'
import json, sys, collections
try:
    recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
except FileNotFoundError:
    recs = []
posts = [r for r in recs if r.get("kind") == "post" and r.get("status") == 200]
print(f"{len(posts)} finding(s) reached the collector:")
for p in posts[:6]:
    print(f"  {str(p.get('event_id')):<30} {str(p.get('event_type')):<16} action={str(p.get('action')):<10} "
          f"enforcement_requested={p.get('enforcement_requested')!r}")
if len(posts) > 6:
    print(f"  … {len(posts)-6} more")
# Who produced them. Two attacks were made in this script; a count far above that
# has to be named, not shrugged at, so the actor comm is printed here.
actors = collections.Counter()
for p in posts:
    body = p.get("body") or {}
    proc = body.get("process") or {}
    actors[(proc.get("comm"), p.get("event_type"))] += 1
print("actor comm / event_type:", actors.most_common(8))
sys.exit(0 if posts else 1)
PY
check "RUN 1: a live finding was delivered over the NAME uplink (HTTP 200 at the collector)" $?
RUN1_POSTS=$(posted)
echo "delivered records after RUN 1: $RUN1_POSTS"

say "F. RUN 2 — the same name is rebound to a public address while the daemon runs"
# First make the cached address be forgotten: a dead endpoint turns the next
# attempt into a fresh lookup, and that lookup is what the guard judges.
kill -9 "$COL" 2>/dev/null; sleep 1
echo "collector stopped; listeners on $PORT now: $(ss -ltnH "sport = :$PORT" 2>/dev/null | wc -l)"
sudo -n bash -c "echo \$\$ > /tmp/s11_off2.pid; kill -9 $GP2; exec sleep 200" </dev/null >/dev/null 2>&1 &
sleep 4
OFF2=$(cat /tmp/s11_off2.pid 2>/dev/null)
grep -E "delivery failed|Connection refused" "$LOG" | tail -3 | fold -w 100
grep -q "connecting to 127.0.0.1:${PORT}" "$LOG"; check "RUN 2 precondition: the first attempt really tried 127.0.0.1 (and failed)" $?

sudo -n nsenter --mount -t "$WPID" -- mount --bind "$HOSTS_B" /etc/hosts
RC=$?; echo "rebind inside the daemon's namespace: rc=$RC"
check "hosts flipped inside the running daemon's namespace (s11flip.test -> 203.0.113.9)" $RC
run_in_ns "$HOSTS_B" - - getent hosts s11flip.test | head -2
echo "the VM's own /etc/hosts still reads: $(head -1 /etc/hosts)"

say "G. RUN 2 verdict — the delivery guard refuses at the address it would use"
i=0
while [ "$i" -lt 40 ]; do
  grep -q "PUBLICLY ROUTABLE" "$LOG" && break
  sleep 1; i=$((i+1))
done
echo "waited ${i}s for the guard"
grep -E "delivery failed|PUBLICLY ROUTABLE" "$LOG" | tail -4 | fold -w 110
grep -q "resolves to 203.0.113.9:${PORT}, a PUBLICLY ROUTABLE address" "$LOG"; check "G1: the refusal names the address the request would have used" $? "(waited ${i}s)"
grep -q "not sending" "$LOG"; check "G2: the refusal says NOT SENDING" $?
! grep -q "connecting to 203.0.113.9" "$LOG"; check "G3: zero connect attempts to the public address (the guard runs before the socket)" $?

say "H. RUN 2 consequence — the evidence stayed on the host"
sudo -n ls -l "$SPOOL" 2>/dev/null
# The spool is 0600 and root-owned, so the count has to be taken as root: an
# unprivileged `wc < file` would read nothing and prove nothing.
SPOOL_LINES=$(sudo -n wc -l "$SPOOL" 2>/dev/null | awk '{print $1+0}')
SPOOL_MODE=$(sudo -n stat -c '%a' "$SPOOL" 2>/dev/null || echo none)
echo "spool: $SPOOL_LINES record(s), mode $SPOOL_MODE"
[ "${SPOOL_LINES:-0}" -ge 1 ] && [ "$SPOOL_MODE" = "600" ]; check "H1: the refused finding is on disk in the 0600 spool, not on the wire" $? "(lines=$SPOOL_LINES mode=$SPOOL_MODE)"
RUN2_POSTS=$(posted)
[ "$RUN2_POSTS" = "$RUN1_POSTS" ]; check "H2: nothing new reached the collector after the flip" $? "(before=$RUN1_POSTS after=$RUN2_POSTS)"

cleanup

say "Z. post-run guards — the VM's own deployment untouched"
systemctl is-active warden.service
systemctl show warden.service -p NRestarts
sudo -n sha256sum /usr/local/sbin/warden
sudo -n stat -c '%y %s' /etc/warden/warden.toml
HOSTS_MD5_AFTER=$(md5sum /etc/hosts | cut -d' ' -f1)
echo "host /etc/hosts md5: before=$HOSTS_MD5_BEFORE after=$HOSTS_MD5_AFTER"
[ "$HOSTS_MD5_BEFORE" = "$HOSTS_MD5_AFTER" ]; check "Z1: the VM's real /etc/hosts was never written" $?
echo "bpftool prog count now: $(sudo -n bpftool prog 2>/dev/null | grep -c '^')"
findmnt -no OPTIONS /proc
sudo -n rm -f "$CFG" "$CFG_ATTESTED" "$CFG_LITERAL" /tmp/s11_config_gone.toml /tmp/s11_config_priv.toml \
  "$LOG" "$JSONL" "$COLLOG" "$SPOOL" "$WPIDF" "$HOSTS_A" "$HOSTS_B" "$HOSTS_P" "$RESOLV_BH" "$NSS_DNS" "$IN_NS" "$NS_START" \
  "$GUARD" /tmp/s11_off1.pid /tmp/s11_off2.pid /tmp/s11_ns.log
echo
echo "SUMMARY: $PASS passed, $FAIL failed"
echo "WITNESS_EXIT=$([ "$FAIL" = "0" ] && echo 0 || echo 1)"
