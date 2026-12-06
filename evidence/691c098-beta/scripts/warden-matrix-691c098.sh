#!/usr/bin/env bash
# Warden live profile matrix on the disposable Debian VM.
# Stops the production service, runs each generated profile as a manual agent,
# records attach/health/self-test/sensor/reload/restart evidence, then restores
# the service. No profile arms enforcement; all are observe-mode.
set -u

BIN=/usr/local/sbin/warden
BASE=/home/debian/warden-qual
LOGS="$BASE/logs/691c098"
CONFIGS="$BASE/configs-691c098"
SERVICE=warden

mkdir -p "$LOGS" "$CONFIGS"
for p in essential balanced advanced hardened; do
  "$BIN" --profile "$p" >"$CONFIGS/$p.toml" || exit 2
done
chmod 0640 "$CONFIGS"/*.toml 2>/dev/null || true
echo "binary_sha=$(sha256sum "$BIN" | cut -d' ' -f1)"
echo "binary_version=$("$BIN" --version)"

echo "=== matrix start $(date -Is) ==="
echo "kernel=$(uname -r) lsm=$(cat /sys/kernel/security/lsm)"
systemctl stop "$SERVICE"
sleep 2
if pgrep -x warden >/dev/null; then
  echo "BLOCKED: a warden process is still running after service stop"
  pgrep -a -x warden
  systemctl start "$SERVICE" || true
  exit 2
fi

restore_service() {
  echo "=== restoring service $(date -Is) ==="
  systemctl start "$SERVICE" || true
  sleep 3
  systemctl is-active "$SERVICE" || true
  systemctl show -p MainPID --value "$SERVICE" || true
}
trap restore_service EXIT

run_profile() {
  local p="$1"
  local cfg="$CONFIGS/$p.toml"
  local log="$LOGS/live-$p.log"
  local pid=""

  echo "=== profile $p ==="
  echo "config_sha=$(sha256sum "$cfg" | cut -d' ' -f1)"

  "$BIN" --check --strict --config "$cfg" >"$LOGS/live-check-$p.out" 2>&1
  echo "check_exit=$?"
  "$BIN" --config-plan --config "$cfg" >"$LOGS/live-plan-$p.out" 2>&1
  echo "plan_exit=$?"

  "$BIN" --config "$cfg" --debug >"$log" 2>&1 &
  pid=$!
  echo "agent_pid=$pid"
  sleep 14

  if ! kill -0 "$pid" 2>/dev/null; then
    echo "RESULT $p START_FAILED"
    tail -20 "$log"
    return 1
  fi

  "$BIN" --health --config "$cfg" >"$LOGS/live-health-$p.out" 2>&1
  echo "health_exit=$?"
  grep -E 'health: (build|process|identity|config|signals|exe):' "$LOGS/live-health-$p.out" | head -8

  "$BIN" --self-test --config "$cfg" >"$LOGS/live-selftest-$p.out" 2>&1
  echo "selftest_exit=$?"
  grep -E '^(warden: )?(PASS|FAIL|UNKNOWN|NOT_RUN|NOT_APPLICABLE):' "$LOGS/live-selftest-$p.out" | sed 's/^/  /' | head -20

  # Safe live sensor probe: SIGCONT is inert; protected_self makes it observable.
  kill -CONT "$pid" 2>/dev/null || true
  sleep 3
  if grep -q 'endpoint:self_tamper' "$log"; then
    echo "sensor_self_tamper=PASS"
  else
    echo "sensor_self_tamper=NOT_OBSERVED"
  fi

  echo "startup_mode=$(grep -m1 'warden starting:' "$log" | sed 's/.*mode=/mode=/' | cut -d, -f1)"
  echo "attach_lsm=$(grep -m1 'BPF-LSM enforcing programs attached' "$log" | sed 's/.*attached //' | cut -c1-120)"
  echo "inventory=$(grep -m1 'bpf inventory:' "$log" | sed 's/.*bpf inventory: //' | cut -c1-180)"
  echo "verifier_errors=$(grep -cE 'invalid func|verifier|sched_process_fork unavailable|BPF program load failed' "$log" || true)"
  echo "load_errors=$(grep -cE 'ERROR|failed to attach|unavailable:' "$log" || true)"
  grep -E 'optional hook|unavailable:|WARN .*guard|DEGRADED' "$log" | head -6 | sed 's/^/  warn: /'

  kill -HUP "$pid" 2>/dev/null || true
  sleep 3
  if kill -0 "$pid" 2>/dev/null; then
    echo "sighup_alive=PASS"
  else
    echo "sighup_alive=FAIL"
  fi
  grep -E 'SIGHUP|reload' "$log" | tail -3 | sed 's/^/  reload: /'

  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
  if kill -0 "$pid" 2>/dev/null; then
    echo "term_exit=FAIL"
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  else
    wait "$pid" 2>/dev/null
    echo "term_exit=PASS"
  fi

  # Restart the same manual profile once, then stop it.
  "$BIN" --config "$cfg" >"$LOGS/live-restart-$p.log" 2>&1 &
  pid=$!
  sleep 8
  if kill -0 "$pid" 2>/dev/null; then
    echo "restart_alive=PASS"
  else
    echo "restart_alive=FAIL"
    tail -10 "$LOGS/live-restart-$p.log"
  fi
  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
  wait "$pid" 2>/dev/null || true
  echo "RESULT $p DONE"
}

for p in essential balanced advanced hardened; do
  run_profile "$p"
done

echo "=== leftover processes ==="
pgrep -a -x warden || echo none
echo "=== matrix end $(date -Is) ==="
