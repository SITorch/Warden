#!/usr/bin/env bash
# WARDEN-PRQ-01 — one guest row for the rc.10 kernel matrix.
#
# Runs inside the guest. Emits one `CLASSIFICATION:` line per check, the same
# vocabulary as `scripts/phase6_privileged_validation.sh`, so a row can be read
# without trusting prose:
#   EXECUTED AND PASSED | EXECUTED AND FAILED | BLOCKED BY ENVIRONMENT
# A BLOCKED row is never a PASS.
#
# Inputs (environment):
#   WARDEN_BIN      path to the rc.10 artifact under test (required)
#   WORK            writable scratch directory (required, created if missing)
#   EXPECTED_SHA    expected SHA-256 of WARDEN_BIN (required)
#   TEST_BIN_DIR    directory holding the four privileged test binaries (optional)
#
# The privileged binaries are the ones `cargo test --release --no-run --test
# <name>` produces for this exact source tree: preopened_fd_guard,
# xdp_cgroup_privileged, rc2_network_and_lsm_matrix, freeze_thaw_privileged.
#
# SAFETY: run only inside a disposable isolated VM.
set -uo pipefail

BIN="${WARDEN_BIN:?WARDEN_BIN is required}"
WORK="${WORK:?WORK is required}"
EXPECTED_SHA="${EXPECTED_SHA:?EXPECTED_SHA is required}"
TEST_BIN_DIR="${TEST_BIN_DIR:-}"

# Refuse symlinked, non-root-owned, or group/world-accessible WORK directories.
if [ -L "$WORK" ]; then
    echo "ERROR: WORK path '$WORK' must not be a symlink" >&2
    exit 2
fi
if [ -e "$WORK" ]; then
    if [ ! -d "$WORK" ]; then
        echo "ERROR: WORK path '$WORK' exists and is not a directory" >&2
        exit 2
    fi
    if [ "$(stat -c '%u' "$WORK")" != "0" ]; then
        echo "ERROR: WORK path '$WORK' must be owned by root (uid 0)" >&2
        exit 2
    fi
    WORK_MODE="$(stat -c '%a' "$WORK")"
    if [ $(( 8#$WORK_MODE & 8#0077 )) -ne 0 ]; then
        echo "ERROR: WORK path '$WORK' has overly permissive mode $WORK_MODE" >&2
        exit 2
    fi
else
    ( umask 077; mkdir -p "$WORK" )
    if [ "$(stat -c '%u' "$WORK")" != "0" ]; then
        echo "ERROR: WORK path '$WORK' must be owned by root (uid 0)" >&2
        exit 2
    fi
fi
chmod 700 "$WORK"
FAILED=0
BLOCKED=0
OBS_PID=""
PERS_PID=""
CRON="/etc/cron.d/warden-qual-probe-$$"

cleanup() {
    rm -f "$CRON" 2>/dev/null || true
    for pid in "$OBS_PID" "$PERS_PID"; do
        if [ -n "$pid" ]; then
            kill -TERM "$pid" 2>/dev/null || true
            for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
            kill -KILL "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT

say() { printf '%s\n' "$*"; }
pass() { say "CLASSIFICATION: EXECUTED AND PASSED | $1 | $2"; }
fail() { say "CLASSIFICATION: EXECUTED AND FAILED | $1 | $2"; FAILED=1; }
blocked() { say "CLASSIFICATION: BLOCKED BY ENVIRONMENT | $1 | $2"; BLOCKED=$((BLOCKED + 1)); }
fact() { say "# fact: $*"; }

# ── host facts (not checks) ──────────────────────────────────────────────────
fact "kernel=$(uname -r)"
fact "distribution=$(awk -F= '/^PRETTY_NAME=/{gsub(/"/, "", $2); print $2}' /etc/os-release 2>/dev/null || echo unknown)"
fact "lsm=$(cat /sys/kernel/security/lsm 2>/dev/null || echo unavailable)"
fact "glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unknown)"
fact "cgroup2=$([ -f /sys/fs/cgroup/cgroup.controllers ] && echo present || echo absent)"
fact "io_uring_disabled=$(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo absent)"
fact "warden_sha256=$(sha256sum "$BIN" | cut -d' ' -f1)"

LSM_ACTIVE=0
grep -q 'bpf' /sys/kernel/security/lsm 2>/dev/null && LSM_ACTIVE=1

# ── artifact identity ────────────────────────────────────────────────────────
GOT_SHA="$(sha256sum "$BIN" | cut -d' ' -f1)"
if [ "$GOT_SHA" = "$EXPECTED_SHA" ]; then
    pass artifact.sha256 "$GOT_SHA"
else
    fail artifact.sha256 "expected $EXPECTED_SHA, got $GOT_SHA"
    say "RESULT row ABORTED sha256_mismatch failures=$FAILED blocked=$BLOCKED"
    exit 1
fi

VERSION_LINE="$("$BIN" --version 2>&1 | head -1)"
if printf '%s' "$VERSION_LINE" | grep -qE '^warden 0\.1\.0-rc\.[0-9]+ — eBPF object [0-9]+ bytes \(fnv-1a [0-9a-f]{16}\)$' \
   && { [ -z "${EXPECTED_VERSION:-}" ] || [ "$VERSION_LINE" = "$EXPECTED_VERSION" ]; }; then
    pass artifact.version "$VERSION_LINE"
else
    fail artifact.version "$VERSION_LINE"
fi

# ── read-only installation self-test ────────────────────────────────────────
SELFTEST="$WORK/selftest.out"
"$BIN" --self-test >"$SELFTEST" 2>&1
ST_RC=$?
[ "$ST_RC" -eq 0 ] || fail selftest.exit "$SELFTEST exited $ST_RC"
for row in binary artifact_integrity btf volume_hook_prototypes health_report; do
    if grep -q "^warden: PASS: $row" "$SELFTEST"; then
        pass "selftest.$row" "$(grep "^warden: PASS: $row" "$SELFTEST" | head -1 | cut -c8-)"
    else
        fail "selftest.$row" "no PASS line; see selftest.out"
    fi
done

# ── configuration surface ───────────────────────────────────────────────────
EMPTY="$WORK/empty.toml"
: > "$EMPTY"
if "$BIN" --check --config "$EMPTY" >"$WORK/check-empty.out" 2>&1; then
    pass config.default_inert "--check accepts an empty config (nothing armed by default)"
else
    fail config.default_inert "$(tail -3 "$WORK/check-empty.out" | tr '\n' ' ')"
fi

for profile in essential balanced advanced hardened; do
    CFG="$WORK/$profile.toml"
    if ! "$BIN" --profile "$profile" >"$CFG" 2>"$WORK/$profile.gen.err"; then
        fail "config.profile.$profile" "profile generation failed: $(tail -2 "$WORK/$profile.gen.err" | tr '\n' ' ')"
        continue
    fi
    if [ ! -s "$CFG" ]; then
        fail "config.profile.$profile" "profile generation produced an empty file"
        continue
    fi
    if ! "$BIN" --config-validate --strict --config "$CFG" >"$WORK/$profile.val.out" 2>&1; then
        fail "config.profile.$profile" "--config-validate --strict failed: $(tail -2 "$WORK/$profile.val.out" | tr '\n' ' ')"
        continue
    fi
    if ! "$BIN" --check --strict --config "$CFG" >"$WORK/$profile.check.out" 2>&1; then
        fail "config.profile.$profile" "--check --strict failed: $(tail -2 "$WORK/$profile.check.out" | tr '\n' ' ')"
        continue
    fi
    pass "config.profile.$profile" "generated, --config-validate --strict and --check --strict all exit 0"
done

# ── live observe start / attach / clean stop ────────────────────────────────
printf 'mode = "observe"\n' > "$WORK/observe.toml"
OBS_LOG="$WORK/observe.log"
: > "$OBS_LOG"
"$BIN" --config "$WORK/observe.toml" --debug >"$OBS_LOG" 2>&1 &
OBS_PID=$!
ATTACHED=0
for _ in $(seq 1 120); do
    if grep -q 'eBPF sensors attached' "$OBS_LOG" 2>/dev/null; then ATTACHED=1; break; fi
    kill -0 "$OBS_PID" 2>/dev/null || break
    sleep 0.5
done
if [ "$ATTACHED" -eq 1 ]; then
    HOOKS="$(grep -m1 'eBPF sensors attached' "$OBS_LOG" | sed 's/.*attached (//; s/).*//')"
    kill -TERM "$OBS_PID" 2>/dev/null
    for _ in $(seq 1 60); do kill -0 "$OBS_PID" 2>/dev/null || break; sleep 0.25; done
    kill -KILL "$OBS_PID" 2>/dev/null
    wait "$OBS_PID" 2>/dev/null
    OBS_RC=$?
    if [ "$OBS_RC" -eq 0 ]; then
        pass runtime.observe_attach "attached ($HOOKS) and exited 0 on SIGTERM"
    else
        fail runtime.observe_attach "attached ($HOOKS) but exited $OBS_RC on SIGTERM"
    fi
else
    kill -KILL "$OBS_PID" 2>/dev/null
    wait "$OBS_PID" 2>/dev/null
    fail runtime.observe_attach "sensors never reported attached; see observe.log"
fi

# ── live detector: a persistence drop must produce a finding ────────────────
PERS_LOG="$WORK/persistence.log"
: > "$PERS_LOG"
"$BIN" --config "$WORK/observe.toml" --debug >"$PERS_LOG" 2>&1 &
PERS_PID=$!
# Wait for the event loop, not merely the attached-sensors line: startup work
# happens between the two, and a drop written before the loop reads the ring
# buffer can be missed (the ring starts draining only in the event loop).
PERS_READY=0
for _ in $(seq 1 120); do
    if grep -q 'eBPF sensors attached' "$PERS_LOG" 2>/dev/null \
       && grep -q 'entering event loop' "$PERS_LOG" 2>/dev/null; then
        PERS_READY=1
        break
    fi
    kill -0 "$PERS_PID" 2>/dev/null || break
    sleep 0.5
done
CRON="/etc/cron.d/warden-qual-probe-$$"
FOUND=0
if [ "$PERS_READY" -eq 1 ]; then
    printf '* * * * * root true\n' > "$CRON" 2>/dev/null || PERS_READY=2
fi
if [ "$PERS_READY" -eq 1 ]; then
    for _ in $(seq 1 24); do
        if grep -q 'endpoint:persistence_chain' "$PERS_LOG" 2>/dev/null; then FOUND=1; break; fi
        sleep 0.5
    done
fi
rm -f "$CRON"
kill -TERM "$PERS_PID" 2>/dev/null
for _ in $(seq 1 60); do kill -0 "$PERS_PID" 2>/dev/null || break; sleep 0.25; done
kill -KILL "$PERS_PID" 2>/dev/null
wait "$PERS_PID" 2>/dev/null
if [ "$FOUND" -eq 1 ]; then
    pass sensor.persistence_live "a /etc/cron.d drop produced endpoint:persistence_chain"
else
    fail sensor.persistence_live "no persistence finding for the cron drop (ready=$PERS_READY); see persistence.log"
fi

# ── privileged test binaries ────────────────────────────────────────────────
run_priv() {
    local check="$1" bin="$2"
    if [ -z "$TEST_BIN_DIR" ] || [ ! -x "$TEST_BIN_DIR/$bin" ]; then
        blocked "$check" "test binary $bin not provided"
        return
    fi
    if [ "$LSM_ACTIVE" -ne 1 ] && [ "$check" != "privileged.xdp_cgroup" ] && [ "$check" != "privileged.freeze_thaw" ]; then
        blocked "$check" "the bpf LSM is not active on this kernel"
        return
    fi
    local out="$WORK/$bin.out"
    if "$TEST_BIN_DIR/$bin" --ignored --nocapture --test-threads=1 >"$out" 2>&1 \
        && grep -q 'test result: ok\. 1 passed; 0 failed' "$out"; then
        pass "$check" "1 passed; 0 failed"
    else
        fail "$check" "$(grep -E 'test result|panicked|FAILED' "$out" | head -2 | tr '\n' ' ')"
    fi
}

run_priv privileged.preopened_fd preopened_fd_guard
run_priv privileged.xdp_cgroup xdp_cgroup_privileged
run_priv privileged.udp6_lsm rc2_network_and_lsm_matrix
run_priv privileged.freeze_thaw freeze_thaw_privileged

say "RESULT row DONE failures=$FAILED blocked=$BLOCKED"
[ "$FAILED" -eq 0 ] && [ "$BLOCKED" -eq 0 ] || exit 1
exit 0
