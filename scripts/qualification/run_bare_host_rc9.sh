#!/usr/bin/env bash
# WARDEN rc.9 — bare-host qualification row (57 checks).
#
# Runs the same four harnesses as the historical rc.6 bare-host row:
#   guest_row.sh                     18
#   phase6_privileged_validation.sh  14
#   inode_guard_live.sh              16
#   kill_responder_live.sh            9
# and writes the logs under evidence/rc9-kernel-matrix-v3/bare-host-rc9/.
#
# The thirty-hook lsm_hook_matrix.py is intentionally NOT part of this row: the
# historical bare-host row was the 57-check set, and running an armed 30-hook
# matrix on a working host is a larger intervention. The rc.9 guest rows carry
# the per-guest LSM matrix on this same artifact/object and have been executed
# from scratch on the final rc.9 object. This bare-host wrapper has been
# executed on the final rc.9 object and recorded PASS: 57 PASS / 0 FAIL /
# 0 BLOCKED / 0 SKIPPED with the host configuration unchanged (evidence under
# evidence/rc9-kernel-matrix-v3/bare-host-rc9/). The separate clean-host
# installer/operator row on the final rc.9 object recorded FAIL in its
# pre-reboot phase (57 PASS / 4 FAIL / 0 BLOCKED / 0 SKIPPED, verdict=FAIL,
# post-reboot NOT_RUN) because the armed self-cgroup guard blocks systemd's
# reload helper cgroup attach; evidence/rc9-kernel-matrix-v3/TOTALS.txt records
# pass=1524 fail=4 blocked=0. Production remains NOT QUALIFIED.
#
# Isolation:
#   * guest_row.sh and phase6 configs live in a private root-owned scratch dir
#     under /run (warden rejects config paths whose ancestors are not root-owned,
#     e.g. anything under /home/<user>), and their logs are copied into
#     EVIDENCE_DIR after the run.
#   * guest_row.sh runs in a private mount namespace with /etc/warden masked by
#     tmpfs, so the host's pre-existing /etc/warden/warden.toml cannot make the
#     row fail (the guests have no installed configuration).
#   * /etc/cron.d is bind-mounted over with a root-owned scratch directory
#     named cron.d inside that namespace, so the live persistence probe cannot
#     leave a host cron file while the raw dentry ladder still includes the
#     "cron.d" component the persistence detector matches on (a tmpfs mount
#     root has no ancestor name and would hide "cron.d" from the ladder).
#   * phase6 uses a throwaway loopback-only network namespace and cgroup.
#   * inode_guard and kill_responder use throwaway /root and /tmp directories
#     and a throwaway cgroup.
#   * no host firewall, route, service, account or production config is edited.
#
# The host configuration hash is recorded before and after the run and must be
# unchanged.
#
# Usage:
#   sudo bash scripts/qualification/run_bare_host_rc9.sh
#
# Options:
#   --dry-run   Print the commands and paths without running anything.
#   --help      Show this help.
#
# Environment overrides:
#   ARTIFACT       default: <repo>/target/release/warden
#   TEST_BIN_DIR   default: <repo>/target/rc9-portable-testbin
#   EVIDENCE_DIR   default: <repo>/evidence/rc9-kernel-matrix-v3/bare-host-rc9
#
# SAFETY: this is the real host, not a disposable guest. Run it only when you
# accept that the harnesses start and stop short-lived Warden processes, create
# throwaway cgroups/network namespaces and run privileged BPF-LSM tests. Do not
# run it on a production host without console recovery.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ARTIFACT="${ARTIFACT:-$ROOT/target/release/warden}"
TEST_BIN_DIR="${TEST_BIN_DIR:-$ROOT/target/rc9-portable-testbin}"
EVIDENCE_DIR="${EVIDENCE_DIR:-$ROOT/evidence/rc9-kernel-matrix-v3/bare-host-rc9}"
EXPECTED_SHA="93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4"
EXPECTED_OBJECT_SHA="c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6"
EXPECTED_VERSION="warden 0.1.0-rc.9 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)"

declare -A TESTBIN_SHA=(
    [preopened_fd_guard]="8167d62c2657d01c5fb82748321c0969dc7ae3646800573aa02e5a2a6d318f43"
    [xdp_cgroup_privileged]="1d4441f02454e8bae1faa62fc7425057ce4caff2578715474d179990ec0aabae"
    [rc2_network_and_lsm_matrix]="99f1a377d43f4384d4be61d9cdc2fe8a3466a7263b82641b8f3a4b9d78965b81"
    [freeze_thaw_privileged]="a32153945205715d7e630aa35dece6f584d5c84c68c9cfa5f360bc4cc063d601"
)

usage() {
    sed -n '2,48p' "$0" | sed 's/^# \{0,1\}//'
}

DRY_RUN=0
case "${1:-}" in
    --dry-run) DRY_RUN=1 ;;
    --help|-h) usage; exit 0 ;;
    "") ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
esac

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run this script as root: sudo bash $0" >&2
    exit 2
fi

for path in "$ARTIFACT" "$ROOT/scripts/qualification/guest_row.sh" \
            "$ROOT/scripts/phase6_privileged_validation.sh" \
            "$ROOT/scripts/qualification/inode_guard_live.sh" \
            "$ROOT/scripts/qualification/kill_responder_live.sh"; do
    [ -e "$path" ] || { echo "ERROR: missing $path" >&2; exit 2; }
done
[ -x "$ARTIFACT" ] || { echo "ERROR: artifact is not executable: $ARTIFACT" >&2; exit 2; }
[ -d "$TEST_BIN_DIR" ] || { echo "ERROR: test-bin directory missing: $TEST_BIN_DIR" >&2; exit 2; }

for b in "${!TESTBIN_SHA[@]}"; do
    [ -x "$TEST_BIN_DIR/$b" ] || { echo "ERROR: missing test binary $TEST_BIN_DIR/$b" >&2; exit 2; }
done

if [ "$DRY_RUN" -eq 1 ]; then
    cat <<EOF
bare-host rc.9 qualification (dry run)
  artifact:     $ARTIFACT
  expected sha: $EXPECTED_SHA
  object:       $ROOT/bpf/warden.bpf.o
  test bins:    $TEST_BIN_DIR
  evidence:     $EVIDENCE_DIR
  scratch:      root-owned /run/warden-bare-host-rc9.* (copied into evidence after run)
  checks:       guest_row.sh 18 + phase6 14 + inode_guard 16 + kill_responder 9 = 57
  isolation:    private mount namespace; /etc/warden masked with tmpfs and
                /etc/cron.d bind-mounted to a scratch cron.d for guest_row.sh;
                throwaway netns/cgroups for the other harnesses
EOF
    exit 0
fi

# Refuse to mix this row with an existing evidence directory. Use EVIDENCE_DIR
# to choose another path instead of overwriting a previous run.
if [ -e "$EVIDENCE_DIR" ] && [ -n "$(ls -A "$EVIDENCE_DIR" 2>/dev/null || true)" ]; then
    echo "ERROR: evidence directory is not empty: $EVIDENCE_DIR" >&2
    echo "       move it aside or set EVIDENCE_DIR to a fresh path" >&2
    exit 2
fi

if pgrep -x warden >/dev/null 2>&1; then
    echo "ERROR: a warden process is already running:" >&2
    pgrep -a -x warden >&2 || true
    echo "       stop the packaged service/agent before this row" >&2
    exit 2
fi

GOT_SHA="$(sha256sum "$ARTIFACT" | cut -d' ' -f1)"
[ "$GOT_SHA" = "$EXPECTED_SHA" ] || {
    echo "ERROR: artifact SHA-256 mismatch" >&2
    echo "  expected: $EXPECTED_SHA" >&2
    echo "  got:      $GOT_SHA" >&2
    exit 2
}
GOT_OBJECT_SHA="$(sha256sum "$ROOT/bpf/warden.bpf.o" | cut -d' ' -f1)"
[ "$GOT_OBJECT_SHA" = "$EXPECTED_OBJECT_SHA" ] || {
    echo "ERROR: bpf/warden.bpf.o SHA-256 mismatch" >&2
    echo "  expected: $EXPECTED_OBJECT_SHA" >&2
    echo "  got:      $GOT_OBJECT_SHA" >&2
    exit 2
}
GOT_VERSION="$("$ARTIFACT" --version 2>&1 | head -1)"
[ "$GOT_VERSION" = "$EXPECTED_VERSION" ] || {
    echo "ERROR: artifact --version mismatch" >&2
    echo "  expected: $EXPECTED_VERSION" >&2
    echo "  got:      $GOT_VERSION" >&2
    exit 2
}
for b in "${!TESTBIN_SHA[@]}"; do
    got="$(sha256sum "$TEST_BIN_DIR/$b" | cut -d' ' -f1)"
    [ "$got" = "${TESTBIN_SHA[$b]}" ] || {
        echo "ERROR: test binary SHA-256 mismatch: $b" >&2
        echo "  expected: ${TESTBIN_SHA[$b]}" >&2
        echo "  got:      $got" >&2
        exit 2
    }
done

LSM_NOW="$(cat /sys/kernel/security/lsm 2>/dev/null || echo unavailable)"
case ",$LSM_NOW," in
    *,bpf,*) ;;
    *) echo "ERROR: bpf is not active in the boot LSM list: $LSM_NOW" >&2; exit 2 ;;
esac

mkdir -p "$EVIDENCE_DIR"
chmod 0755 "$EVIDENCE_DIR"
# Warden refuses configuration files whose intermediate ancestors are not
# root-owned (e.g. /home/<user>), so keep scratch configs under a root-owned
# /run directory and copy the logs into EVIDENCE_DIR after the run.
SCRATCH_ROOT="$(mktemp -d /run/warden-bare-host-rc9.XXXXXX)"
chmod 0700 "$SCRATCH_ROOT"
cleanup_scratch() { rm -rf "$SCRATCH_ROOT"; }
trap cleanup_scratch EXIT
ROW_WORK="$SCRATCH_ROOT/work-row"
EGRESS_WORK="$SCRATCH_ROOT/work-egress"
CRON_MASK="$SCRATCH_ROOT/cron.d"
install -d -m 0700 "$ROW_WORK"
install -d -m 0700 "$EGRESS_WORK"
# The scratch directory basename must stay "cron.d": the BPF dentry ladder
# walks raw dentries, so the bind-mounted directory must itself be named
# cron.d for userspace to see a cron.d path component.
install -d -m 0755 "$CRON_MASK"

HOST_CFG_SHA_BEFORE="$(sha256sum /etc/warden/warden.toml 2>/dev/null | cut -d' ' -f1 || true)"
[ -n "$HOST_CFG_SHA_BEFORE" ] || HOST_CFG_SHA_BEFORE="absent"

{
    echo "artifact=$ARTIFACT"
    echo "artifact_sha256=$GOT_SHA"
    echo "artifact_version=$GOT_VERSION"
    echo "object=$ROOT/bpf/warden.bpf.o"
    echo "object_sha256=$GOT_OBJECT_SHA"
    echo "object_size=$(stat -c '%s' "$ROOT/bpf/warden.bpf.o")"
    echo "built_from=$(cat "$ROOT/bpf/.built-from" 2>/dev/null || echo unavailable)"
    echo "testbin_dir=$TEST_BIN_DIR"
    for b in "${!TESTBIN_SHA[@]}"; do
        echo "testbin_$b=$(sha256sum "$TEST_BIN_DIR/$b" | cut -d' ' -f1)"
    done
} > "$EVIDENCE_DIR/ARTIFACT.txt"

{
    echo "host=$(hostname)"
    echo "kernel=$(uname -r)"
    echo "distribution=$(awk -F= '/^PRETTY_NAME=/{gsub(/\"/, \"\", $2); print $2}' /etc/os-release 2>/dev/null || echo unknown)"
    echo "lsm=$LSM_NOW"
    echo "glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unknown)"
    echo "cgroup2=$([ -f /sys/fs/cgroup/cgroup.controllers ] && echo present || echo absent)"
    echo "unprivileged_bpf_disabled=$(cat /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null || echo absent)"
    echo "host_config=/etc/warden/warden.toml"
    echo "host_config_sha256_before=$HOST_CFG_SHA_BEFORE"
} > "$EVIDENCE_DIR/HOST.txt"

run_step() {
    local name="$1"; shift
    local log="$EVIDENCE_DIR/$name.log"
    echo "=== $name ==="
    set +e
    "$@" >"$log" 2>&1
    local rc=$?
    set -e
    printf '%s_rc=%s\n' "$name" "$rc" >> "$EVIDENCE_DIR/rc.txt"
    grep -E '^CLASSIFICATION:' "$log" || true
    return 0
}

# guest_row.sh only. Mask /etc/warden so --self-test sees the same empty
# installed configuration as a fresh guest. Bind-mount a scratch cron.d over
# /etc/cron.d so its live persistence probe cannot write to the real host while
# its dentry ladder still carries the "cron.d" ancestor name the detector needs.
echo "=== row (guest_row.sh, clean-config mount namespace) ==="
set +e
unshare --mount --propagation private /bin/bash -c '
    set -euo pipefail
    mount -t tmpfs -o mode=0755 tmpfs /etc/warden
    mount --bind "$7" /etc/cron.d
    WARDEN_BIN="$1" \
    WORK="$2" \
    EXPECTED_SHA="$3" \
    EXPECTED_VERSION="$4" \
    TEST_BIN_DIR="$5" \
    bash "$6"
' _ "$ARTIFACT" "$ROW_WORK" "$EXPECTED_SHA" "$EXPECTED_VERSION" "$TEST_BIN_DIR" \
    "$ROOT/scripts/qualification/guest_row.sh" "$CRON_MASK" \
    >"$EVIDENCE_DIR/row.log" 2>&1
ROW_RC=$?
set -e
printf 'row_rc=%s\n' "$ROW_RC" >> "$EVIDENCE_DIR/rc.txt"
grep -E '^CLASSIFICATION:' "$EVIDENCE_DIR/row.log" || true

run_step egress bash "$ROOT/scripts/phase6_privileged_validation.sh" "$EGRESS_WORK" "$ARTIFACT"
run_step inode_guard env WARDEN_BIN="$ARTIFACT" bash "$ROOT/scripts/qualification/inode_guard_live.sh" "$EVIDENCE_DIR/inode-guard"
run_step kill_responder env WARDEN_BIN="$ARTIFACT" bash "$ROOT/scripts/qualification/kill_responder_live.sh" "$EVIDENCE_DIR/kill-responder"

cp -a "$ROW_WORK" "$EVIDENCE_DIR/work-row"
cp -a "$EGRESS_WORK" "$EVIDENCE_DIR/work-egress"

HOST_CFG_SHA_AFTER="$(sha256sum /etc/warden/warden.toml 2>/dev/null | cut -d' ' -f1 || true)"
[ -n "$HOST_CFG_SHA_AFTER" ] || HOST_CFG_SHA_AFTER="absent"
{
    echo "host_config_sha256_after=$HOST_CFG_SHA_AFTER"
    echo "host_config_unchanged=$([ "$HOST_CFG_SHA_BEFORE" = "$HOST_CFG_SHA_AFTER" ] && echo YES || echo NO)"
} >> "$EVIDENCE_DIR/HOST.txt"

pass_n=$(cat "$EVIDENCE_DIR"/*.log | grep -c 'CLASSIFICATION: EXECUTED AND PASSED' || true)
fail_n=$(cat "$EVIDENCE_DIR"/*.log | grep -c 'CLASSIFICATION: EXECUTED AND FAILED' || true)
blocked_n=$(cat "$EVIDENCE_DIR"/*.log | grep -c 'CLASSIFICATION: BLOCKED BY ENVIRONMENT' || true)
skipped_n=$(cat "$EVIDENCE_DIR"/*.log | grep -c 'CLASSIFICATION: SKIPPED' || true)
rc_nonzero=0
if grep -qvE '^[^=]+=0$' "$EVIDENCE_DIR/rc.txt"; then rc_nonzero=1; fi
host_cfg_ok=0
[ "$HOST_CFG_SHA_BEFORE" = "$HOST_CFG_SHA_AFTER" ] && host_cfg_ok=1
verdict=FAIL
if [ "$fail_n" -eq 0 ] && [ "$blocked_n" -eq 0 ] && [ "$skipped_n" -eq 0 ] && [ "$rc_nonzero" -eq 0 ] && [ "$host_cfg_ok" -eq 1 ]; then
    verdict=PASS
elif [ "$fail_n" -eq 0 ] && [ "$rc_nonzero" -eq 0 ] && [ "$host_cfg_ok" -eq 1 ]; then
    verdict=BLOCKED
fi

{
    echo "guest=bare-host"
    echo "kernel=$(uname -r)"
    echo "lsm=$LSM_NOW"
    echo "artifact_sha256=$GOT_SHA"
    cat "$EVIDENCE_DIR/rc.txt"
} > "$EVIDENCE_DIR/ROW.txt"

{
    echo "guest=bare-host"
    echo "pass=$pass_n"
    echo "fail=$fail_n"
    echo "blocked=$blocked_n"
    echo "skipped=$skipped_n"
    echo "host_config_unchanged=$([ "$host_cfg_ok" -eq 1 ] && echo YES || echo NO)"
    echo "verdict=$verdict"
} > "$EVIDENCE_DIR/RESULT.txt"
printf 'pass=%s fail=%s blocked=%s\n' "$pass_n" "$fail_n" "$blocked_n" > "$EVIDENCE_DIR/TOTALS.txt"

echo "--- bare-host: $pass_n PASS / $fail_n FAIL / $blocked_n BLOCKED / $skipped_n SKIPPED; verdict=$verdict"
echo "--- evidence: $EVIDENCE_DIR"

[ "$verdict" = PASS ] && exit 0
[ "$verdict" = BLOCKED ] && exit 2
exit 1
