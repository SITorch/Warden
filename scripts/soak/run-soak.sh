#!/bin/bash
# Release-candidate soak driver. Runs the agent from the named artifact against
# a synthetic workload, samples it every minute, performs one planned bridge
# outage, one SIGHUP and one graceful restart, then writes RESULT.txt.
#
# The plan and every acceptance criterion are fixed in
# docs/release/RC14_SOAK_PLAN_REBUILT.md for the rebuilt artifact before this
# script is started. RC14_SOAK_PLAN.md is the historical pre-registration for
# artifact 8d7a2ddc...; that soak was ABORTED before completion on soak.memory
# (raw partial evidence in evidence/rc14-soak-24h-aborted/). RC13_SOAK_PLAN.md
# is the historical rc.13 pre-registration only; RC12_SOAK_PLAN.md,
# RC10_SOAK_PLAN.md, RC8_SOAK_PLAN.md, RC6_SOAK_PLAN.md, RC2_SOAK_PLAN.md and
# RC3_SHORT_SOAK_DEVIATION.md are the historical records. The rebuilt rc.14
# soak is NOT_RUN until RC14_SOAK_PLAN_REBUILT.md's run starts on the
# disposable guest.
#
# Usage (on the disposable guest, as root):
#   nohup bash run-soak.sh --duration 86400 >out/nohup.log 2>&1 &
set -u

BASE=${BASE:-/usr/local/lib/warden-soak}
STATE=${STATE:-/var/lib/warden-soak}
OUT=$STATE/out
WARDEN=${WARDEN:-/usr/local/bin/warden-soak}
CONFIG=${CONFIG:-/etc/warden-soak/soak.toml}
# 0.1.0-rc.14 unpublished, unqualified portable candidate binary built from this
# tree with Zig targeting glibc 2.34 (highest required symbol GLIBC_2.34),
# embedding the rebuilt eBPF object 78e64fe578828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90 / FNV-1a 7cc7028511f5bce3
# (2,190,632 bytes; source digest 140beb3c...; 30 BPF-LSM hooks). It adds glibc
# allocator threshold pinning, periodic malloc_trim, and exact-sized spool
# record bodies so freed process-identity tables and delivery-queue bursts stay
# bounded in memory and return to the kernel. The rebuilt rc.14 24 h soak is
# pre-registered in docs/release/RC14_SOAK_PLAN_REBUILT.md and is NOT_RUN until
# that plan's run starts. Historical rc.8/rc.10/rc.12/rc.13 soak plans/results
# are historical only.
EXPECTED_SHA=71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2
SINK_PORT=18080

DURATION=86400
INTERVAL=60
WARMUP=600
OUTAGE_AT=21600
OUTAGE_SEC=300
HUP_AT=43200
RESTART_AT=43320

while [ $# -gt 0 ]; do
  case "$1" in
    --duration) DURATION=$2; shift 2 ;;
    --interval) INTERVAL=$2; shift 2 ;;
    --warmup) WARMUP=$2; shift 2 ;;
    --outage-at) OUTAGE_AT=$2; shift 2 ;;
    --outage-sec) OUTAGE_SEC=$2; shift 2 ;;
    --hup-at) HUP_AT=$2; shift 2 ;;
    --restart-at) RESTART_AT=$2; shift 2 ;;
    --keep) shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

START=0
EVENTS_PID=0
PREV_JIFFIES=""
PREV_TS=""
PREV_PID=""
LAST_PRODUCED=""
LAST_DELIVERED=""
LAST_LOST=""
LAST_PENDING=""
LOSS_EVENTS=0
RING_DROPS=""

jlog() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >>"$OUT/run.log"; }
event() { printf '%s\t%s\t%s\n' "$(date +%s)" "$1" "$2" >>"$OUT/events.log"; }

# Wait until a pattern appears in this unit's journal at/after epoch $3.
wait_log() {
  local pattern=$1 timeout=$2 since=${3:-0} tries=0
  while [ "$tries" -lt "$timeout" ]; do
    if journalctl -u warden-soak --since "@$since" --no-pager -o cat 2>/dev/null \
        | grep -q -- "$pattern"; then
      return 0
    fi
    sleep 1
    tries=$((tries + 1))
  done
  return 1
}

cpu_sample() {
  local pid=$1 stat rest
  stat=$(cat "/proc/$pid/stat" 2>/dev/null) || return 1
  rest=${stat##*) }
  # shellcheck disable=SC2086 # deliberate word splitting of the post-comm fields
  set -- $rest
  printf '%s\n' "$(( ${12} + ${13} ))"
}

capture_kernel_log() {
  local dest=$1
  # util-linux dmesg wrote nothing when its stdout was a plain file on the
  # Rocky Linux 10.3 guest used for the rc.2 run (reproducible in a transient
  # systemd service as well). Piping through cat keeps the output, and
  # journalctl -k is the fallback if dmesg still yields nothing. An empty
  # capture is left empty on purpose so the analyzer can report UNKNOWN.
  dmesg --ctime 2>/dev/null | cat >"$dest" || true
  if [ -s "$dest" ]; then
    jlog "kernel log captured via dmesg ($(stat -c %s "$dest") bytes)"
    return 0
  fi
  journalctl -k --no-pager -o short-iso >"$dest" 2>/dev/null || true
  if [ -s "$dest" ]; then
    jlog "dmesg capture was empty; kernel log captured via journalctl -k ($(stat -c %s "$dest") bytes)"
    return 0
  fi
  jlog "WARNING: kernel log capture is empty (dmesg and journalctl -k both produced nothing)"
  return 1
}

sample() {
  local now elapsed pid up=0 rss="" fds="" threads="" cpu="" spool=0
  local sreq=0 sacc=0 serr=0 produced="" delivered="" lost="" pending=""
  local ring="" tick line

  clean_num() {
    case "$1" in
      ''|*[!0-9]*) printf '' ;;
      *) printf '%s' "$1" ;;
    esac
  }

  now=$(date +%s)
  elapsed=$((now - START))
  pid=$(systemctl show -p MainPID --value warden-soak 2>/dev/null)
  pid=${pid:-0}
  if [ "$pid" -gt 0 ] && [ -r "/proc/$pid/status" ]; then
    up=1
    rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status")
    threads=$(awk '/^Threads:/ {print $2}' "/proc/$pid/status")
    fds=$(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
    local jiffies
    if jiffies=$(cpu_sample "$pid"); then
      # Only subtract when the previous sample belongs to the same process.
      # The planned restart changes the PID, and the new process's jiffies
      # start from zero; subtracting the old total produced a nonsensical
      # negative value (-13814.08%) in the rc.2 run. The first sample after a
      # PID change is left blank instead.
      if [ "$pid" = "$PREV_PID" ] && [ -n "$PREV_JIFFIES" ] && [ "$now" -gt "$PREV_TS" ]; then
        cpu=$(awk -v d="$((jiffies - PREV_JIFFIES))" -v t="$((now - PREV_TS))" \
          'BEGIN { printf "%.2f", (d * 100.0) / (100.0 * t) }')
      fi
      PREV_JIFFIES=$jiffies
      PREV_TS=$now
      PREV_PID=$pid
    else
      PREV_JIFFIES=""
      PREV_TS=""
      PREV_PID=""
    fi
  else
    # Agent down (e.g. across the planned restart): do not carry a baseline
    # from one process into the next.
    PREV_JIFFIES=""
    PREV_TS=""
    PREV_PID=""
  fi

  if [ -f "$OUT/bridge_spool.jsonl" ]; then
    spool=$(stat -c %s "$OUT/bridge_spool.jsonl" 2>/dev/null)
  fi
  spool=${spool:-0}

  if [ -f "$OUT/sink-stats.json" ]; then
    read -r sreq sacc serr < <(python3 -c '
import json,sys
try:
    d=json.load(open(sys.argv[1]))
    print(int(d.get("requests",0)), int(d.get("accepted",0)), int(d.get("errors",0)))
except Exception:
    print(0,0,0)
' "$OUT/sink-stats.json")
  fi

  tick=$OUT/tick.log
  journalctl -u warden-soak --since "@$((now - INTERVAL - 30))" --no-pager -o cat \
    >"$tick" 2>/dev/null || : >"$tick"

  # Last complete delivery summary in this window (debug level, healthy uplink).
  line=$(grep -a "produced," "$tick" | tail -1)
  if [ -n "$line" ]; then
    produced=$(printf '%s\n' "$line" | sed -E 's/^.*bridge:.* ([0-9]+) produced.*$/\1/')
    delivered=$(printf '%s\n' "$line" | sed -E 's/^.* ([0-9]+) delivered.*$/\1/')
    lost=$(printf '%s\n' "$line" | sed -E 's/^.* ([0-9]+) LOST,.*$/\1/')
    pending=$(printf '%s\n' "$line" | sed -E 's/^.* ([0-9]+) waiting on disk.*$/\1/')
    produced=$(clean_num "$produced")
    delivered=$(clean_num "$delivered")
    lost=$(clean_num "$lost")
    pending=$(clean_num "$pending")
    LAST_PRODUCED=$produced
    LAST_DELIVERED=$delivered
    LAST_LOST=$lost
    LAST_PENDING=$pending
  else
    produced=$LAST_PRODUCED
    delivered=$LAST_DELIVERED
    lost=$LAST_LOST
    pending=$LAST_PENDING
    # During an outage only the warning line exists; use its on-disk count.
    line=$(grep -a "not accepted .* finding(s)" "$tick" | tail -1)
    if [ -n "$line" ]; then
      pending=$(printf '%s\n' "$line" | sed -E 's/^.*not accepted ([0-9]+) finding.*$/\1/')
      pending=$(clean_num "$pending")
      LAST_PENDING=$pending
    fi
  fi

  local loss_now
  loss_now=$(grep -ac "finding(s) LOST" "$tick" || true)
  loss_now=${loss_now:-0}
  if [ "$loss_now" -gt 0 ]; then
    LOSS_EVENTS=$((LOSS_EVENTS + loss_now))
    line=$(grep -a "finding(s) LOST" "$tick" | tail -1)
    lost=$(printf '%s\n' "$line" | sed -E 's/^.*\(([0-9]+) total lost since start\).*$/\1/')
    lost=$(clean_num "$lost")
    [ -z "$lost" ] && lost=$LAST_LOST
    LAST_LOST=$lost
  fi

  line=$(grep -a "ringbuf:" "$tick" | tail -1)
  if [ -n "$line" ]; then
    ring=$(printf '%s\n' "$line" | sed -E 's/^.*\(([0-9]+) dropped since start.*$/\1/')
    ring=$(clean_num "$ring")
    [ -n "$ring" ] && RING_DROPS=$ring
  fi

  printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
    "$(date -u +%FT%TZ)" "$elapsed" "$pid" "$up" "$rss" "$fds" "$threads" \
    "$cpu" "$spool" "$sreq" "$sacc" "$serr" "$produced" "$delivered" "$lost" \
    "$pending" "$RING_DROPS" "$LOSS_EVENTS" >>"$OUT/samples.csv"
}

start_sink() {
  systemctl start warden-soak-sink
  local tries=0
  while [ "$tries" -lt 30 ]; do
    [ -f "$OUT/sink-stats.json" ] && systemctl is-active --quiet warden-soak-sink && return 0
    sleep 1
    tries=$((tries + 1))
  done
  return 1
}

start_warden() {
  local t0
  t0=$(date +%s)
  systemctl start warden-soak
  if wait_log "entering event loop" 60 "$t0"; then
    return 0
  fi
  return 1
}

cleanup() {
  [ "$EVENTS_PID" -gt 0 ] && kill "$EVENTS_PID" 2>/dev/null
  systemctl stop warden-soak 2>/dev/null
  systemctl stop soak-workload.service 2>/dev/null
  systemctl stop warden-soak-sink 2>/dev/null
}

main() {
  if [ -d "$OUT" ]; then
    mv "$OUT" "$STATE/out.previous.$(date +%s)"
  fi
  rm -rf "$STATE/work"
  mkdir -p "$OUT" "$STATE/work"
  journalctl --rotate >/dev/null 2>&1 || true
  journalctl --vacuum-time=1s >/dev/null 2>&1 || true
  systemctl reset-failed warden-soak warden-soak-sink 2>/dev/null || true
  : >"$OUT/run.log"
  : >"$OUT/events.log"
  : >"$OUT/sink.log"

  jlog "soak start duration=${DURATION}s interval=${INTERVAL}s warmup=${WARMUP}s"
  jlog "outage_at=${OUTAGE_AT}s outage_sec=${OUTAGE_SEC}s hup_at=${HUP_AT}s restart_at=${RESTART_AT}s"

  [ -x "$WARDEN" ] || { jlog "FATAL: $WARDEN missing"; exit 1; }
  [ -f "$CONFIG" ] || { jlog "FATAL: $CONFIG missing"; exit 1; }
  local got
  got=$(sha256sum "$WARDEN" | awk '{print $1}')
  jlog "artifact_sha256=$got"
  [ "$got" = "$EXPECTED_SHA" ] || { jlog "FATAL: artifact hash mismatch"; exit 1; }

  "$WARDEN" --config "$CONFIG" --check --strict >"$OUT/check.log" 2>&1
  local check_rc=$?
  jlog "config_check_rc=$check_rc"
  [ "$check_rc" -eq 0 ] || { jlog "FATAL: --check failed"; exit 1; }

  {
    date -u
    uname -a
    grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
    nproc
    free -m
    df -h /
    "$WARDEN" --version
    sha256sum "$WARDEN" "$CONFIG"
  } >"$OUT/meta.txt" 2>&1
  dmesg -C 2>/dev/null || true

  cat >/etc/systemd/system/warden-soak-sink.service <<EOF
[Unit]
Description=Warden soak local sink
[Service]
Type=simple
ExecStart=/usr/bin/python3 $BASE/sink.py --port $SINK_PORT --stats $OUT/sink-stats.json --log $OUT/sink.log
Restart=no
[Install]
WantedBy=multi-user.target
EOF

  cat >/etc/systemd/system/warden-soak.service <<EOF
[Unit]
Description=Warden soak agent
After=network.target
[Service]
Type=simple
ExecStart=$WARDEN --debug --config $CONFIG
Restart=no
TimeoutStopSec=30
MemoryMax=768M
CPUQuota=200%
TasksMax=128
LimitNOFILE=4096
IOWeight=20
[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl stop warden-soak 2>/dev/null || true
  systemctl stop warden-soak-sink 2>/dev/null || true
  systemctl stop soak-workload.service 2>/dev/null || true

  if ! start_sink; then
    jlog "FATAL: sink did not start"
    exit 1
  fi
  event sink_start "pid=$(systemctl show -p MainPID --value warden-soak-sink)"

  systemd-run --collect --unit=soak-workload --slice=soak.slice --property=Type=simple \
    -- bash "$BASE/workload.sh" "$STATE/work" >"$OUT/workload.log" 2>&1
  local tries=0
  while [ "$tries" -lt 30 ]; do
    if [ -s /sys/fs/cgroup/soak.slice/soak-workload.service/cgroup.procs ]; then
      break
    fi
    sleep 1
    tries=$((tries + 1))
  done
  event workload_start "cgroup=$(tr '\n' ' ' 2>/dev/null < /sys/fs/cgroup/soak.slice/soak-workload.service/cgroup.procs)"

  if ! start_warden; then
    jlog "FATAL: warden did not reach the event loop"
    cleanup
    exit 1
  fi
  event warden_start "pid=$(systemctl show -p MainPID --value warden-soak)"

  printf 'ts,elapsed_s,pid,up,rss_kb,fds,threads,cpu_pct,spool_bytes,sink_requests,sink_accepted,sink_errors,bridge_produced,bridge_delivered,bridge_lost,bridge_pending_disk,ring_total_dropped,loss_events\n' \
    >"$OUT/samples.csv"

  START=$(date +%s)
  local end=$((START + DURATION))

  # Planned interventions run in parallel so sampling is never blocked.
  (
    wait_until() { while [ "$(date +%s)" -lt "$1" ]; do sleep 5; done; }
    wait_until $((START + OUTAGE_AT))
    event outage_start "stopping sink"
    systemctl stop warden-soak-sink
    sleep "$OUTAGE_SEC"
    if start_sink; then
      event outage_end "sink back pid=$(systemctl show -p MainPID --value warden-soak-sink)"
    else
      event outage_end "sink restart FAILED"
    fi
    wait_until $((START + HUP_AT))
    local before after
    before=$(systemctl show -p MainPID --value warden-soak)
    systemctl kill -s HUP warden-soak
    sleep 2
    after=$(systemctl show -p MainPID --value warden-soak)
    event sighup "pid_before=$before pid_after=$after"
    wait_until $((START + RESTART_AT))
    local t0 t1
    t0=$(date +%s%N)
    systemctl stop warden-soak
    t1=$(date +%s%N)
    event restart_stop "seconds=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f",(b-a)/1e9}') status=$(systemctl show -p ExecMainStatus --value warden-soak)"
    sleep 2
    t0=$(date +%s%N)
    if start_warden; then
      t1=$(date +%s%N)
      event restart_start "seconds=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f",(b-a)/1e9}') pid=$(systemctl show -p MainPID --value warden-soak)"
    else
      event restart_start "FAILED to reach event loop"
    fi
  ) &
  EVENTS_PID=$!

  local next=$START now
  while :; do
    now=$(date +%s)
    [ "$now" -ge "$end" ] && break
    sample
    next=$((next + INTERVAL))
    now=$(date +%s)
    if [ "$next" -gt "$now" ]; then
      sleep $((next - now))
    fi
  done
  sample

  kill "$EVENTS_PID" 2>/dev/null || true
  EVENTS_PID=0
  event end_begin "stopping agent"
  local t0 t1
  t0=$(date +%s%N)
  systemctl stop warden-soak
  t1=$(date +%s%N)
  event end_stop "seconds=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f",(b-a)/1e9}') status=$(systemctl show -p ExecMainStatus --value warden-soak)"
  systemctl stop soak-workload.service 2>/dev/null || true
  systemctl stop warden-soak-sink 2>/dev/null || true

  journalctl -u warden-soak --no-pager -o short-iso >"$OUT/warden-journal.log" 2>&1
  capture_kernel_log "$OUT/dmesg.log" || true
  df -k / >"$OUT/df.txt"
  free -m >"$OUT/free.txt"

  local actual disk_free
  actual=$(( $(date +%s) - START ))
  disk_free=$(df -k --output=avail / | tail -1 | tr -d ' ')
  event end "actual_seconds=$actual disk_free_kb=$disk_free"

  python3 "$BASE/analyze.py" \
    --samples "$OUT/samples.csv" \
    --journal "$OUT/warden-journal.log" \
    --events "$OUT/events.log" \
    --duration "$DURATION" \
    --interval "$INTERVAL" \
    --warmup "$WARMUP" \
    --actual "$actual" \
    --disk-free-kb "$disk_free" \
    --spool-max 67108864 \
    --dmesg "$OUT/dmesg.log" \
    --out "$OUT/RESULT.txt"
  jlog "soak finished; result in $OUT/RESULT.txt"
}

trap 'event aborted "signal"; cleanup; exit 2' INT TERM
main "$@"
