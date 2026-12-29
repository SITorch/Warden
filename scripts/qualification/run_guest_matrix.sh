#!/usr/bin/env bash
# WARDEN-PRQ-01 — rc.14 five-guest kernel/enforcement matrix orchestrator.
#
# Runs, on each named guest, the five durable harnesses that together make one
# row:
#   1. guest_row.sh                        — artifact, self-test, profiles, live
#                                            observe, live persistence detector,
#                                            four privileged kernel tests
#   2. phase6_privileged_validation.sh     — armed egress matrix (14 checks)
#   3. inode_guard_live.sh                 — armed file/inode denial (16 checks)
#   4. kill_responder_live.sh              — live kill responder (9 checks)
#   5. lsm_hook_matrix.py                  — thirty-hook BPF-LSM armed
#                                            matrix, shadow/arm/disarm
# and, when a WardenCloud binary is given, the three live cloud E2E tests
# (including the signed freeze_cgroup/thaw_cgroup round-trip).
#
# The historical rc.6 eight_hook_matrix.py is not pushed: the rc.14 object has
# thirty BPF-LSM hooks and the expanded matrix supersedes the eight-hook row.
#
# Every row is written to <evidence-root>/<guest>/ with one log per harness and
# a RESULT.txt that counts PASS/FAIL/BLOCKED from the CLASSIFICATION lines. A
# BLOCKED line is never counted as a PASS.
#
# Usage:
#   run_guest_matrix.sh <evidence-root> <artifact> <test-bin-dir> <guest>...
#
# Environment:
#   CLOUD_BIN   optional static WardenCloud binary; the cloud E2E tests run on
#               the first guest only, because they are an agent/cloud contract
#               check rather than a per-kernel row.
#
# SAFETY: the guests are disposable VMs. Nothing here runs on the host.
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
EVID="${1:?evidence root is required}"
ARTIFACT="${2:?artifact path is required}"
TESTBINS="${3:?test binary directory is required}"
shift 3
GUESTS=("$@")
[ "${#GUESTS[@]}" -gt 0 ] || { echo "at least one guest is required" >&2; exit 2; }
[ -x "$ARTIFACT" ] || { echo "artifact $ARTIFACT is not executable" >&2; exit 2; }
[ -d "$TESTBINS" ] || { echo "test binary dir $TESTBINS is missing" >&2; exit 2; }

EXPECTED_SHA="8d7a2ddc0f84d111df3c3dcefa32e29edc93d6a66f41eddb3c66561dfd234a1d"
EXPECTED_OBJECT_SHA="78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90"
EXPECTED_VERSION="warden 0.1.0-rc.14 — eBPF object 2190632 bytes (fnv-1a 7cc7028511f5bce3)"
SHA="$(sha256sum "$ARTIFACT" | cut -d' ' -f1)"
[ "$SHA" = "$EXPECTED_SHA" ] || {
    echo "ERROR: artifact SHA-256 mismatch: expected $EXPECTED_SHA, got $SHA" >&2
    exit 2
}
OBJ_SHA="$(sha256sum "$ROOT_DIR/bpf/warden.bpf.o" | cut -d' ' -f1)"
[ "$OBJ_SHA" = "$EXPECTED_OBJECT_SHA" ] || {
    echo "ERROR: bpf/warden.bpf.o SHA-256 mismatch: expected $EXPECTED_OBJECT_SHA, got $OBJ_SHA" >&2
    exit 2
}
GOT_VERSION="$("$ARTIFACT" --version 2>&1 | head -1)"
[ "$GOT_VERSION" = "$EXPECTED_VERSION" ] || {
    echo "ERROR: artifact --version mismatch: expected $EXPECTED_VERSION, got $GOT_VERSION" >&2
    exit 2
}
mkdir -p "$EVID"
printf 'artifact=%s\nsha256=%s\nexpected_version=%s\nexpected_object_sha256=%s\n' \
    "$ARTIFACT" "$SHA" "$EXPECTED_VERSION" "$EXPECTED_OBJECT_SHA" > "$EVID/ARTIFACT.txt"

push() { incus file push "$2" "$1/root/qual/$3" --mode "${4:-0644}" >/dev/null; }

cloud_done=0
overall_fail=0

for guest in "${GUESTS[@]}"; do
    echo "########## $guest ##########"
    out="$EVID/$guest"
    mkdir -p "$out"
    incus exec "$guest" -- mkdir -p /root/qual/tb
    incus exec "$guest" -- rm -rf /root/qual/work
    push "$guest" "$ARTIFACT" warden 0755
    push "$guest" "$ROOT_DIR/scripts/qualification/guest_row.sh" guest_row.sh 0755
    push "$guest" "$ROOT_DIR/scripts/phase6_privileged_validation.sh" phase6.sh 0755
    push "$guest" "$ROOT_DIR/scripts/qualification/inode_guard_live.sh" inode_guard_live.sh 0755
    push "$guest" "$ROOT_DIR/scripts/qualification/kill_responder_live.sh" kill_responder_live.sh 0755
    push "$guest" "$ROOT_DIR/scripts/qualification/lsm_hook_matrix.py" lsm_hook_matrix.py 0755
    for b in preopened_fd_guard xdp_cgroup_privileged rc2_network_and_lsm_matrix freeze_thaw_privileged; do
        src="$TESTBINS/$b"
        if [ -x "$src" ]; then push "$guest" "$src" "tb/$b" 0755; fi
    done

    run_step() {
        local name="$1"; shift
        local log="$out/$name.log"
        echo "=== $name ==="
        incus exec "$guest" -- sh -c "$*" >"$log" 2>&1
        local rc=$?
        printf '%s_rc=%s\n' "$name" "$rc" >> "$out/rc.txt"
        grep -E '^CLASSIFICATION:' "$log" || true
    }

    run_step row "WARDEN_BIN=/root/qual/warden WORK=/root/qual/work EXPECTED_SHA=$SHA EXPECTED_VERSION='$EXPECTED_VERSION' TEST_BIN_DIR=/root/qual/tb /root/qual/guest_row.sh"
    run_step egress "rm -rf /root/qual/work-egress; mkdir -p /root/qual/work-egress; chmod 700 /root/qual/work-egress; /root/qual/phase6.sh /root/qual/work-egress /root/qual/warden"
    run_step inode_guard "rm -rf /root/qual/guard-evidence; WARDEN_BIN=/root/qual/warden /root/qual/inode_guard_live.sh /root/qual/guard-evidence"
    run_step kill_responder "rm -rf /root/qual/kill-evidence; WARDEN_BIN=/root/qual/warden /root/qual/kill_responder_live.sh /root/qual/kill-evidence"
    run_step lsm_hook "rm -rf /root/qual/lsm-evidence; WARDEN_BIN=/root/qual/warden python3 /root/qual/lsm_hook_matrix.py /root/qual/lsm-evidence"

    if [ -n "${CLOUD_BIN:-}" ] && [ "$cloud_done" -eq 0 ] && [ -x "${CLOUD_BIN:-/nonexistent}" ]; then
        # `incus file push` cannot create a nested destination on its own.
        incus exec "$guest" -- sh -c 'mkdir -p /root/qual/bin'
        push "$guest" "$CLOUD_BIN" warden-cloud 0755
        incus exec "$guest" -- sh -c 'mkdir -p /root/qual/bin && cp /root/qual/warden-cloud /root/qual/bin/warden-cloud && chmod 0755 /root/qual/bin/warden-cloud'
        for t in live_cloud_e2e phase2_posture_e2e live_cloud_freeze_thaw; do
            src=""
            for cand in "$TESTBINS/$t" "$TESTBINS/$t"-*; do
                if [ -x "$cand" ]; then src="$cand"; break; fi
            done
            if [ -n "$src" ]; then
                push "$guest" "$src" "$t" 0755
                run_step "$t" "cd /tmp && WARDEN_CLOUD_BIN=/root/qual/bin/warden-cloud /root/qual/$t --ignored --nocapture --test-threads=1"
            fi
        done
        cloud_done=1
    fi

    {
        echo "guest=$guest"
        echo "kernel=$(incus exec "$guest" -- uname -r)"
        echo "lsm=$(incus exec "$guest" -- cat /sys/kernel/security/lsm)"
        echo "artifact_sha256=$SHA"
        cat "$out/rc.txt"
    } > "$out/ROW.txt"

    pass_n=$(cat "$out"/*.log 2>/dev/null | grep -c 'EXECUTED AND PASSED' || true)
    fail_n=$(cat "$out"/*.log 2>/dev/null | grep -c 'EXECUTED AND FAILED' || true)
    blocked_n=$(cat "$out"/*.log 2>/dev/null | grep -c 'BLOCKED BY ENVIRONMENT' || true)
    {
        echo "guest=$guest"
        echo "pass=$pass_n"
        echo "fail=$fail_n"
        echo "blocked=$blocked_n"
        rc_nonzero=0
        if [ -f "$out/rc.txt" ] && grep -qvE '^[^=]+=0$' "$out/rc.txt"; then
            rc_nonzero=1
        fi
        guest_ok=0
        [ "$fail_n" -eq 0 ] && [ "$blocked_n" -eq 0 ] && [ "$rc_nonzero" -eq 0 ] && guest_ok=1
        echo "verdict=$([ "$guest_ok" -eq 1 ] && echo PASS || echo FAIL)"
    } > "$out/RESULT.txt"
    echo "--- $guest: $pass_n PASS / $fail_n FAIL / $blocked_n BLOCKED"
    [ "$guest_ok" -eq 1 ] || overall_fail=1
done

echo "########## totals ##########"
awk -F= '/^pass=/{p+=$2} /^fail=/{f+=$2} /^blocked=/{b+=$2} END{printf "pass=%d fail=%d blocked=%d\n", p, f, b}' "$EVID"/*/RESULT.txt | tee "$EVID/TOTALS.txt"
[ "$overall_fail" -eq 0 ] || exit 1
