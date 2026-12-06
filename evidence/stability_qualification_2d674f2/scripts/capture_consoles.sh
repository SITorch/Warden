#!/usr/bin/env bash
# Capture authoritative console output for the Phase 6 harness (original and
# patched) and the live four-profile matrix. Restores the production service
# even on failure. Run as root on the disposable Debian VM.
set -u
LOG=/home/debian/warden-qual/logs
mkdir -p "$LOG"

restore() {
  set +e
  systemctl start warden >/dev/null 2>&1
  sleep 3
  {
    echo "=== restore $(date -Is) ==="
    echo "service_active=$(systemctl is-active warden)"
    echo "service_pid=$(systemctl show -p MainPID --value warden)"
  } | tee -a "$LOG/capture-restore.txt"
}
trap restore EXIT

systemctl stop warden
sleep 2

# Original harness, unmodified.
rm -rf /tmp/warden-qual-enf-origcap
timeout -k 10 300 bash /tmp/phase6_privileged_validation.sh \
  /tmp/warden-qual-enf-origcap /usr/local/sbin/warden \
  >"$LOG/phase6-original-console.txt" 2>&1
echo "phase6_original_exit=$?" | tee -a "$LOG/phase6-original-console.txt"

# Patched harness (copy with corrected ARMED grep).
rm -rf /tmp/warden-qual-enf-patcap
timeout -k 10 300 bash /tmp/phase6_patched.sh \
  /tmp/warden-qual-enf-patcap /usr/local/sbin/warden \
  >"$LOG/phase6-patched-console.txt" 2>&1
echo "phase6_patched_exit=$?" | tee -a "$LOG/phase6-patched-console.txt"

# Live profile matrix (script stops and restores the service itself).
timeout -k 15 600 bash /home/debian/warden-qual/live_profile_matrix.sh \
  >"$LOG/live-matrix-console.txt" 2>&1
echo "live_matrix_exit=$?" | tee -a "$LOG/live-matrix-console.txt"

# Publish root-owned harness artifacts for the evidence bundle.
tar -C /tmp -czf /tmp/warden-phase6-capture.tgz \
  warden-qual-enf-origcap warden-qual-enf-patcap 2>/dev/null
chown debian:debian /tmp/warden-phase6-capture.tgz 2>/dev/null || true
echo "capture DONE $(date -Is)"
