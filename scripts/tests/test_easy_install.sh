#!/usr/bin/env bash
# Regression for the WARDEN one-command installer (root install.sh bootstrap
# plus the verified packaging/tarball/install.sh payload).
#
# Runs unprivileged in --test-mode under /tmp. It exercises:
#   * reproducible tarball build, epoch, and the root installer's pinned SHA-256
#   * --version, read-only --dry-run, prerequisite shims and failed preflight
#   * tarball SHA-256 refusal, payload tamper refusal, tar member validation
#   * flag/value/conflict rejection and test-mode service safety
#   * non-interactive install defaults, secrets stored but never printed
#   * interactive /dev/tty prompts with safe defaults and cancel path
#   * preservation of an existing policy, --replace-config backup, --mode
#     enforce leaving arm=false, rollback and --config validation refusal
#   * uninstall keeping policy/state and no systemctl invocation
#   * local HTTP --base-url download for loopback staging
set -euo pipefail
umask 022

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:-$REPO/target/release/warden}"
INSTALLER="$REPO/install.sh"
[ -x "$BIN" ] || { echo "missing warden binary: $BIN" >&2; exit 1; }
[ -x "$INSTALLER" ] || { echo "missing root installer: $INSTALLER" >&2; exit 1; }
command -v script >/dev/null 2>&1 || { echo "FAIL: util-linux script(1) is required for the pty test" >&2; exit 1; }

# shellcheck disable=SC1091
. "$REPO/packaging/artifact.env"

TOKEN="warden-easy-install"
WORK="$(mktemp -d "/tmp/warden-easy-install.XXXXXXXX")"
HTTP_PID=""
cleanup() {
    local rc=$?
    if [ -n "${HTTP_PID:-}" ]; then
        kill "$HTTP_PID" 2>/dev/null || true
        wait "$HTTP_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
    exit "$rc"
}
trap cleanup EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'ok: %s\n' "$*"; }
assert_contains() {
    local file=$1 needle=$2 msg=$3
    if ! grep -Fq -- "$needle" "$file"; then
        printf -- '--- %s ---\n' "$file" >&2
        cat "$file" >&2
        fail "$msg (missing: $needle)"
    fi
}
assert_not_contains() {
    local file=$1 needle=$2 msg=$3
    if grep -Fq -- "$needle" "$file"; then
        printf -- '--- %s ---\n' "$file" >&2
        cat "$file" >&2
        fail "$msg (found forbidden text)"
    fi
}
assert_no_arm_true() {
    local file=$1 msg=$2
    if grep -q '^arm = true' "$file"; then
        fail "$msg: generated policy must keep arm = false"
    fi
    [ "$(grep -c '^arm = false' "$file")" -ge 2 ] \
        || fail "$msg: expected enforce/egress arm = false entries"
}
setup_common() {
    local base=$1
    COMMON=(--test-mode --prefix "$base/prefix"
        --config-dir "$base/etc/warden"
        --unit-dir "$base/etc/systemd/system"
        --sysusers-dir "$base/etc/sysusers.d"
        --state-dir "$base/var/lib/warden"
        --doc-dir "$base/share/doc/warden")
}

unset WARDEN_BRIDGE_API_KEY WARDEN_HEARTBEAT_SECRET || true

# ── 1. Reproducible tarball, epoch and root pin ─────────────────────────────
DIST1="$WORK/dist1"
DIST2="$WORK/dist2"
WARDEN_BINARY="$BIN" "$REPO/packaging/build-tarball.sh" "$DIST1" \
    >"$WORK/build1.log" 2>&1 || { cat "$WORK/build1.log" >&2; fail "build-tarball.sh failed"; }
WARDEN_BINARY="$BIN" "$REPO/packaging/build-tarball.sh" "$DIST2" \
    >"$WORK/build2.log" 2>&1 || { cat "$WORK/build2.log" >&2; fail "second build-tarball.sh failed"; }
TARBALL_NAME="warden-${WARDEN_VERSION}-linux-x86_64.tar.gz"
ARCHIVE_DIR="warden-${WARDEN_VERSION}-linux-x86_64"
TARBALL="$DIST1/$TARBALL_NAME"
[ -f "$TARBALL" ] || fail "tarball not produced: $TARBALL"
SHA1=$(sha256sum "$TARBALL" | awk '{print $1}')
SHA2=$(sha256sum "$DIST2/$TARBALL_NAME" | awk '{print $1}')
[ "$SHA1" = "$SHA2" ] || fail "tarball build is not reproducible: $SHA1 != $SHA2"
mkdir -m 700 "$WORK/mtime"
tar -xzf "$TARBALL" -C "$WORK/mtime"
[ "$(stat -c '%Y' "$WORK/mtime/$ARCHIVE_DIR/warden")" = "1798416000" ] \
    || fail "tarball members do not use SOURCE_DATE_EPOCH=1798416000"
pass "reproducible tarball at epoch 1798416000"

"$INSTALLER" --version >"$WORK/version.log" 2>&1 || fail "install.sh --version failed"
assert_contains "$WORK/version.log" "warden-installer ${WARDEN_VERSION}" "--version identity"
assert_contains "$WORK/version.log" "tarball ${TARBALL_NAME}" "--version tarball name"
PIN=$(awk '$1 == "tarball-sha256" { print $2 }' "$WORK/version.log")
if [[ ! "$PIN" =~ ^[0-9a-f]{64}$ ]]; then
    fail "root installer pin is unresolved or malformed: '$PIN'"
fi
[ "$PIN" = "$SHA1" ] || fail "root installer pin $PIN != built tarball SHA-256 $SHA1"
if grep -Fq '@WARDEN_TARBALL_SHA256@' "$INSTALLER"; then
    fail "root installer still contains the tarball SHA placeholder"
fi
pass "root installer pin matches built tarball"

# ── 2. sysctl-free environment: record any accidental systemctl call ────────
SHIM_SYS="$WORK/shim-sys"
mkdir -m 755 "$SHIM_SYS"
cat >"$SHIM_SYS/systemctl" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$WORK/systemctl.log"
exit 0
EOF
chmod 755 "$SHIM_SYS/systemctl"
: >"$WORK/systemctl.log"

# ── 3. Dry run is read-only ─────────────────────────────────────────────────
PDRY="$WORK/pdry"
mkdir -m 700 "$PDRY"
setup_common "$PDRY"
"$INSTALLER" --dry-run "${COMMON[@]}" --tarball "$TARBALL" \
    >"$WORK/dry.log" 2>&1 || { cat "$WORK/dry.log" >&2; fail "dry-run failed"; }
assert_contains "$WORK/dry.log" "local tarball verified ($SHA1)" "dry-run tarball verification"
assert_contains "$WORK/dry.log" "dry-run complete: no changes were made" "dry-run marker"
assert_contains "$WORK/dry.log" "service=not enabled or started" "dry-run service default"
[ ! -e "$PDRY/prefix" ] && [ ! -e "$PDRY/etc" ] && [ ! -e "$PDRY/var" ] \
    || fail "dry-run wrote to the target tree"
pass "dry-run is read-only"

# ── 4. Tamper and traversal refusal ─────────────────────────────────────────
cp -- "$TARBALL" "$WORK/wrong.tar.gz"
printf 'tamper\n' >>"$WORK/wrong.tar.gz"
if "$INSTALLER" --dry-run --tarball "$WORK/wrong.tar.gz" >"$WORK/wrong.log" 2>&1; then
    fail "dry-run accepted a wrong tarball hash"
fi
assert_contains "$WORK/wrong.log" "local tarball SHA-256 mismatch" "wrong tarball hash refusal"

PT="$WORK/pt"
mkdir -m 700 "$PT"
setup_common "$PT"
if env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET \
    PATH="$SHIM_SYS:$PATH" "$INSTALLER" "${COMMON[@]}" --non-interactive \
    --tarball "$WORK/wrong.tar.gz" >"$WORK/wrong-install.log" 2>&1; then
    fail "install accepted a wrong tarball hash"
fi
assert_contains "$WORK/wrong-install.log" "tarball SHA-256 mismatch" "install wrong hash refusal"
[ ! -e "$PT/prefix" ] || fail "wrong-hash tarball created target files"

mkdir -m 700 "$WORK/tamper-src"
tar -xzf "$TARBALL" -C "$WORK/tamper-src"
printf '\ntampered\n' >>"$WORK/tamper-src/$ARCHIVE_DIR/README.md"
tar --sort=name --owner=0 --group=0 --numeric-owner -C "$WORK/tamper-src" \
    -czf "$WORK/tampered-payload.tar.gz" "$ARCHIVE_DIR"
TAMPER_SHA=$(sha256sum "$WORK/tampered-payload.tar.gz" | awk '{print $1}')
if env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET \
    PATH="$SHIM_SYS:$PATH" "$INSTALLER" "${COMMON[@]}" --non-interactive \
    --tarball "$WORK/tampered-payload.tar.gz" --tarball-sha256 "$TAMPER_SHA" \
    >"$WORK/payload-tamper.log" 2>&1; then
    fail "install accepted a payload with a broken SHA256SUMS"
fi
assert_contains "$WORK/payload-tamper.log" "payload verification failed" "payload tamper refusal"
[ ! -e "$PT/prefix" ] || fail "tampered payload created target files"

mkdir -m 700 "$WORK/badpath-src"
tar -xzf "$TARBALL" -C "$WORK/badpath-src"
printf 'outside\n' >"$WORK/badpath-src/evil.txt"
tar --sort=name --owner=0 --group=0 --numeric-owner -C "$WORK/badpath-src" \
    -czf "$WORK/bad-path.tar.gz" "$ARCHIVE_DIR" evil.txt
BADPATH_SHA=$(sha256sum "$WORK/bad-path.tar.gz" | awk '{print $1}')
if env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET \
    PATH="$SHIM_SYS:$PATH" "$INSTALLER" "${COMMON[@]}" --non-interactive \
    --tarball "$WORK/bad-path.tar.gz" --tarball-sha256 "$BADPATH_SHA" \
    >"$WORK/badpath.log" 2>&1; then
    fail "install accepted a tarball outside its top-level directory"
fi
assert_contains "$WORK/badpath.log" "unexpected path" "tar member validation"
[ ! -e "$PT/prefix" ] || fail "unexpected-member tarball created target files"
pass "tamper, payload and tar-member refusals"

# ── 5. Flag and value rejection ─────────────────────────────────────────────
reject_grep() {
    local desc=$1 needle=$2
    shift 2
    if "$INSTALLER" "$@" >"$WORK/reject.log" 2>&1; then
        fail "installer accepted: $desc"
    fi
    assert_contains "$WORK/reject.log" "$needle" "$desc"
}
HEX64="0000000000000000000000000000000000000000000000000000000000000000"
reject_grep "unknown flag" "unknown argument" --bogus --dry-run
reject_grep "invalid mode" "must be observe or enforce" --mode bogus --dry-run
reject_grep "invalid profile" "unknown profile" --profile bogus --dry-run
reject_grep "relative prefix" "prefix must be absolute" --prefix rel --dry-run
reject_grep "root prefix" "refusing '/' as installation prefix" --prefix / --dry-run
reject_grep "tarball/base-url conflict" "mutually exclusive" \
    --tarball "$TARBALL" --base-url http://127.0.0.1:9 --dry-run
reject_grep "unsafe base-url" "refusing unsafe URL" --base-url http://example.com --dry-run
reject_grep "base-url credentials" "must not embed credentials" \
    --base-url https://user:pass@example.com --dry-run
reject_grep "custom without config" "requires --config FILE" \
    --profile custom --non-interactive --dry-run
reject_grep "missing config" "configuration file not found" \
    --config "$WORK/nope.toml" --dry-run
reject_grep "tarball-sha256 without source" "requires --tarball PATH or --base-url URL" \
    --tarball-sha256 "$HEX64" --dry-run
reject_grep "malformed tarball-sha256" "must be 64 hex characters" \
    --tarball "$TARBALL" --tarball-sha256 abc --dry-run
reject_grep "no-bridge conflict" "conflicts with bridge options" \
    --no-bridge --bridge-url http://127.0.0.1:8443 --dry-run
reject_grep "no-heartbeat conflict" "conflicts with heartbeat options" \
    --no-heartbeat --heartbeat-url http://127.0.0.1:8444 --dry-run
reject_grep "https bridge needs mTLS" "requires all three" \
    --bridge-url https://bridge.example --dry-run
reject_grep "http bridge rejects TLS flags" "TLS options require an https:// URL" \
    --bridge-url http://127.0.0.1:8443 --bridge-tls-ca "$INSTALLER" --dry-run
reject_grep "invalid heartbeat interval" "positive integer" \
    --heartbeat-url http://127.0.0.1:8444 --heartbeat-interval 0 --dry-run
reject_grep "service conflict" "conflicts with" --enable-service --no-start --dry-run
reject_grep "test-mode service enable" "cannot enable or start services" \
    --test-mode --prefix "$WORK/tm" --enable-service --dry-run
reject_grep "override dirs outside test-mode" "require --test-mode" \
    --config-dir "$WORK/x" --dry-run
reject_grep "test-mode path outside /tmp" "must all resolve under /tmp" \
    --test-mode --prefix /home/warden-test --dry-run
reject_grep "rollback with uninstall" "cannot be combined" \
    --rollback-config "$TARBALL" --uninstall --dry-run
reject_grep "uninstall with config" "cannot be combined with installation" \
    --uninstall --profile balanced --dry-run
reject_grep "missing local tarball" "local tarball not found" \
    --dry-run --tarball "$WORK/missing.tar.gz" --tarball-sha256 "$HEX64"
pass "flag and value validation"

# ── 6. Preflight shims ──────────────────────────────────────────────────────
SHIM="$WORK/shim"
mkdir -m 755 "$SHIM"
REAL_UNAME=$(command -v uname)
REAL_GETCONF=$(command -v getconf)
cat >"$SHIM/uname" <<EOF
#!/bin/sh
case "\${1:-}" in
    -s) printf '%s\n' "\${FAKE_OS:-Linux}" ;;
    -m) printf '%s\n' "\${FAKE_ARCH:-x86_64}" ;;
    -r) printf '%s\n' "\${FAKE_KERNEL:-7.0.0}" ;;
    *) exec "$REAL_UNAME" "\$@" ;;
esac
EOF
cat >"$SHIM/getconf" <<EOF
#!/bin/sh
if [ "\${1:-}" = "GNU_LIBC_VERSION" ]; then
    printf '%s\n' "\${FAKE_GLIBC:-glibc 2.34}"
    exit 0
fi
exec "$REAL_GETCONF" "\$@"
EOF
cat >"$SHIM/df" <<'EOF'
#!/bin/sh
printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n'
printf 'fake 100000 99900 100 0%% /\n'
EOF
chmod 755 "$SHIM/uname" "$SHIM/getconf" "$SHIM/df"

preflight_reject() {
    local desc=$1 needle=$2
    shift 2
    if env PATH="$SHIM:$PATH" "$@" "$INSTALLER" --dry-run \
        >"$WORK/preflight.log" 2>&1; then
        fail "preflight accepted: $desc"
    fi
    assert_contains "$WORK/preflight.log" "$needle" "$desc"
}
preflight_reject "non-Linux OS" "Linux required" FAKE_OS=Darwin
preflight_reject "non-x86_64 arch" "x86_64 required" FAKE_ARCH=aarch64
preflight_reject "old kernel" "below the supported Linux 5.14 floor" FAKE_KERNEL=5.13.0
preflight_reject "old glibc" "older than the required 2.34 ABI floor" FAKE_GLIBC="glibc 2.33"
preflight_reject "low disk space" "insufficient free space"

MINBIN="$WORK/minbin"
mkdir -m 755 "$MINBIN"
for tool in sha256sum gzip install mktemp awk sed grep chmod chown cp rm mkdir \
            dirname basename id uname getconf df head tr date realpath cut \
            getent groupadd useradd cat hostname; do
    tool_path=$(command -v "$tool" 2>/dev/null || true)
    [ -n "$tool_path" ] && ln -s "$tool_path" "$MINBIN/$tool"
done
if PATH="$MINBIN" /bin/bash "$INSTALLER" --dry-run --tarball "$TARBALL" \
    >"$WORK/missing-tool.log" 2>&1; then
    fail "preflight accepted missing required tools"
fi
assert_contains "$WORK/missing-tool.log" "missing required command(s): tar" "missing required tool"

PEX="$WORK/pex"
mkdir -m 700 "$PEX"
setup_common "$PEX"
mkdir -p "$PEX/prefix/sbin"
: >"$PEX/prefix/sbin/warden"
"$INSTALLER" --dry-run "${COMMON[@]}" >"$WORK/existing.log" 2>&1 \
    || { cat "$WORK/existing.log" >&2; fail "preflight existing-install dry-run failed"; }
assert_contains "$WORK/existing.log" "existing install detected" "existing install warning"
pass "prerequisite checks and shims"

# ── 7. Non-interactive install, secrets never printed, no service start ─────
P1="$WORK/p1"
mkdir -m 700 "$P1"
setup_common "$P1"
BRIDGE_SECRET="bridge-secret-7f3a9c1e"
HEARTBEAT_SECRET="heartbeat-secret-2b8d4e6f"
env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET \
    PATH="$SHIM_SYS:$PATH" \
    WARDEN_BRIDGE_API_KEY="$BRIDGE_SECRET" \
    WARDEN_HEARTBEAT_SECRET="$HEARTBEAT_SECRET" \
    "$INSTALLER" "${COMMON[@]}" --non-interactive --tarball "$TARBALL" \
    --bridge-url http://127.0.0.1:8443 --bridge-host test-host \
    --heartbeat-url http://127.0.0.1:8444 --heartbeat-interval 15 \
    >"$WORK/basic.log" 2>&1 || { cat "$WORK/basic.log" >&2; fail "non-interactive install failed"; }
CONF1="$P1/etc/warden/warden.toml"
[ -x "$P1/prefix/sbin/warden" ] || fail "binary not installed"
grep -Fq "warden ${WARDEN_VERSION}" <("$P1/prefix/sbin/warden" --version) \
    || fail "installed binary version mismatch"
[ -f "$P1/etc/systemd/system/warden.service" ] || fail "warden.service not installed"
[ -f "$P1/etc/sysusers.d/warden.conf" ] || fail "sysusers entry not installed"
[ -f "$P1/share/doc/warden/README.md" ] || fail "docs not installed"
[ -f "$CONF1" ] || fail "configured policy not installed"
[ "$(stat -c '%a' "$CONF1")" = "600" ] || fail "test-mode config mode is not 0600"
grep -q '^mode = "observe"$' "$CONF1" || fail "default mode is not observe"
assert_no_arm_true "$CONF1" "non-interactive defaults"
grep -q '^\[bridge\]$' "$CONF1" || fail "bridge table missing"
grep -q '^\[heartbeat\]$' "$CONF1" || fail "heartbeat table missing"
grep -Fq "api_key = \"$BRIDGE_SECRET\"" "$CONF1" || fail "bridge secret not written to config"
grep -Fq "secret = \"$HEARTBEAT_SECRET\"" "$CONF1" || fail "heartbeat secret not written to config"
"$P1/prefix/sbin/warden" --config-validate --strict --config "$CONF1" >/dev/null \
    || fail "installed policy failed strict validation"
assert_not_contains "$WORK/basic.log" "$BRIDGE_SECRET" "bridge secret leaked to installer output"
assert_not_contains "$WORK/basic.log" "$HEARTBEAT_SECRET" "heartbeat secret leaked to installer output"
assert_contains "$WORK/basic.log" "service: not enabled or started" "service default message"
assert_contains "$WORK/basic.log" "installed warden ${WARDEN_VERSION}" "install completion message"
[ ! -s "$WORK/systemctl.log" ] || { cat "$WORK/systemctl.log" >&2; fail "systemctl was invoked"; }
pass "non-interactive install with secrets kept out of output"

# Invalid public plaintext endpoint: strict validation must fail without
# printing the generated secret-bearing policy.
P1B="$WORK/p1b"
mkdir -m 700 "$P1B"
setup_common "$P1B"
if env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET \
    PATH="$SHIM_SYS:$PATH" WARDEN_BRIDGE_API_KEY="$BRIDGE_SECRET" \
    "$INSTALLER" "${COMMON[@]}" --non-interactive --tarball "$TARBALL" \
    --bridge-url http://203.0.113.10:8443 >"$WORK/bad-endpoint.log" 2>&1; then
    fail "installer accepted un-attested public plaintext bridge"
fi
assert_contains "$WORK/bad-endpoint.log" "generated configuration failed strict validation" \
    "strict validation failure message"
assert_not_contains "$WORK/bad-endpoint.log" "$BRIDGE_SECRET" \
    "secret leaked on strict-validation failure"
[ ! -e "$P1B/prefix" ] && [ ! -e "$P1B/etc" ] || fail "failed validation changed targets"
pass "strict validation failure does not print secrets"

# ── 8. Interactive /dev/tty prompts, safe defaults and cancel ───────────────
P3="$WORK/p3"
mkdir -m 700 "$P3"
setup_common "$P3"
printf -v COMMON_STR '%q ' "${COMMON[@]}"
INTERACTIVE_CMD="env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET PATH='$SHIM_SYS:$PATH' /bin/bash '$INSTALLER' $COMMON_STR --tarball '$TARBALL'"
printf '\n\nn\nn\nn\ny\n' | script -qec "$INTERACTIVE_CMD" /dev/null \
    >"$WORK/interactive.log" 2>&1 || { cat "$WORK/interactive.log" >&2; fail "interactive install failed"; }
CONF3="$P3/etc/warden/warden.toml"
[ -f "$CONF3" ] || fail "interactive install did not write policy"
assert_contains "$WORK/interactive.log" "Profile [balanced]" "interactive profile prompt"
assert_contains "$WORK/interactive.log" "Mode (observe|enforce; observe is safest) [observe]" "interactive mode prompt"
assert_contains "$WORK/interactive.log" "Configure optional WardenCloud bridge? (safe default: off) [n]" "interactive bridge prompt"
assert_contains "$WORK/interactive.log" "Configure optional dead-man's-switch heartbeat? (safe default: off) [n]" "interactive heartbeat prompt"
assert_contains "$WORK/interactive.log" "Enable and start warden.service now? (safe default: no) [n]" "interactive service prompt"
assert_contains "$WORK/interactive.log" "Proceed with installation? (safe default: no) [n]" "interactive confirm prompt"
grep -q '^# warden profile: balanced$' "$CONF3" || fail "interactive default profile is not balanced"
grep -q '^mode = "observe"$' "$CONF3" || fail "interactive default mode is not observe"
if grep -qE '^\[(bridge|heartbeat)\]$' "$CONF3"; then fail "interactive default configured bridge/heartbeat"; fi
assert_no_arm_true "$CONF3" "interactive defaults"
assert_contains "$WORK/interactive.log" "service: not enabled or started" "interactive service default"
[ ! -s "$WORK/systemctl.log" ] || fail "interactive path invoked systemctl"
pass "interactive pty defaults"

P3C="$WORK/p3c"
mkdir -m 700 "$P3C"
setup_common "$P3C"
printf -v COMMON_STR '%q ' "${COMMON[@]}"
INTERACTIVE_CMD="env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET PATH='$SHIM_SYS:$PATH' /bin/bash '$INSTALLER' $COMMON_STR --tarball '$TARBALL'"
if printf '\n\nn\nn\nn\nn\n' | script -qec "$INTERACTIVE_CMD" /dev/null \
    >"$WORK/interactive-cancel.log" 2>&1; then
    fail "interactive cancel unexpectedly installed"
fi
assert_contains "$WORK/interactive-cancel.log" "installation cancelled; nothing was changed" "interactive cancel message"
[ ! -e "$P3C/prefix" ] && [ ! -e "$P3C/etc" ] || fail "cancelled interactive install wrote files"
pass "interactive cancel leaves host unchanged"

# ── 9. Preserve, replace, backup, rollback, uninstall, config refusal ───────
P2="$WORK/p2"
mkdir -m 700 "$P2"
setup_common "$P2"
env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET PATH="$SHIM_SYS:$PATH" \
    "$INSTALLER" "${COMMON[@]}" --non-interactive --tarball "$TARBALL" \
    >"$WORK/p2-install.log" 2>&1 || { cat "$WORK/p2-install.log" >&2; fail "p2 install failed"; }
CONF2="$P2/etc/warden/warden.toml"
[ -f "$CONF2" ] || fail "p2 policy missing"
printf '\n# OPERATOR_MARKER\n' >>"$CONF2"
OLD_SHA=$(sha256sum "$CONF2" | awk '{print $1}')

env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET PATH="$SHIM_SYS:$PATH" \
    "$INSTALLER" "${COMMON[@]}" --non-interactive --tarball "$TARBALL" \
    --profile hardened >"$WORK/p2-keep.log" 2>&1 || { cat "$WORK/p2-keep.log" >&2; fail "reinstall failed"; }
assert_contains "$WORK/p2-keep.log" "kept existing $CONF2" "existing policy preservation"
[ "$(sha256sum "$CONF2" | awk '{print $1}')" = "$OLD_SHA" ] || fail "reinstall modified existing policy"
grep -q 'OPERATOR_MARKER' "$CONF2" || fail "operator marker lost on preserve"
[ -f "$P2/etc/warden/warden.toml.sample" ] || fail "preserved install did not write sample"

env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET PATH="$SHIM_SYS:$PATH" \
    "$INSTALLER" "${COMMON[@]}" --non-interactive --tarball "$TARBALL" \
    --profile hardened --mode enforce --replace-config \
    >"$WORK/p2-replace.log" 2>&1 || { cat "$WORK/p2-replace.log" >&2; fail "replace-config install failed"; }
BAK=$(find "$P2/etc/warden" -maxdepth 1 -name 'warden.toml.bak.*' -print -quit)
[ -n "$BAK" ] || fail "replace-config did not create a backup"
[ "$(sha256sum "$BAK" | awk '{print $1}')" = "$OLD_SHA" ] || fail "backup is not byte-identical to prior policy"
[ "$(sha256sum "$CONF2" | awk '{print $1}')" != "$OLD_SHA" ] || fail "replace-config did not replace policy"
grep -q '^mode = "enforce"$' "$CONF2" || fail "--mode enforce did not rewrite top-level mode"
assert_no_arm_true "$CONF2" "--mode enforce"
"$P2/prefix/sbin/warden" --config-validate --strict --config "$CONF2" >/dev/null \
    || fail "replaced policy failed validation"
pass "policy preservation and verified backup"

env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET PATH="$SHIM_SYS:$PATH" \
    "$INSTALLER" "${COMMON[@]}" --non-interactive --tarball "$TARBALL" \
    --rollback-config "$BAK" >"$WORK/p2-rollback.log" 2>&1 \
    || { cat "$WORK/p2-rollback.log" >&2; fail "config rollback failed"; }
assert_contains "$WORK/p2-rollback.log" "configuration rollback completed" "rollback message"
[ "$(sha256sum "$CONF2" | awk '{print $1}')" = "$OLD_SHA" ] || fail "rollback did not restore prior policy"
grep -q 'OPERATOR_MARKER' "$CONF2" || fail "rollback lost operator marker"
"$P2/prefix/sbin/warden" --config-validate --strict --config "$CONF2" >/dev/null \
    || fail "rolled-back policy failed validation"
pass "configuration rollback"

printf 'this is not a valid warden configuration\n' >"$WORK/bad-custom.toml"
chmod 600 "$WORK/bad-custom.toml"
if env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET PATH="$SHIM_SYS:$PATH" \
    "$INSTALLER" "${COMMON[@]}" --non-interactive --tarball "$TARBALL" \
    --config "$WORK/bad-custom.toml" --replace-config \
    >"$WORK/bad-custom.log" 2>&1; then
    fail "installer accepted an invalid custom configuration"
fi
assert_contains "$WORK/bad-custom.log" "generated configuration failed strict validation" \
    "invalid custom config refusal"
[ "$(sha256sum "$CONF2" | awk '{print $1}')" = "$OLD_SHA" ] || fail "invalid custom config changed policy"
[ "$(find "$P2/etc/warden" -maxdepth 1 -name 'warden.toml.bak.*' | wc -l)" -eq 1 ] \
    || fail "invalid custom config created an extra backup"
pass "invalid custom configuration refused without changes"

env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET PATH="$SHIM_SYS:$PATH" \
    "$INSTALLER" "${COMMON[@]}" --non-interactive --tarball "$TARBALL" --uninstall \
    >"$WORK/p2-uninstall.log" 2>&1 || { cat "$WORK/p2-uninstall.log" >&2; fail "uninstall failed"; }
[ ! -e "$P2/prefix/sbin/warden" ] || fail "binary survived uninstall"
[ ! -e "$P2/etc/systemd/system/warden.service" ] || fail "unit survived uninstall"
[ ! -e "$P2/etc/sysusers.d/warden.conf" ] || fail "sysusers entry survived uninstall"
[ ! -e "$P2/share/doc/warden/README.md" ] || fail "docs survived uninstall"
[ -f "$CONF2" ] || fail "uninstall removed policy"
[ "$(sha256sum "$CONF2" | awk '{print $1}')" = "$OLD_SHA" ] || fail "uninstall modified policy"
[ -d "$P2/var/lib/warden" ] || fail "uninstall removed state directory"
[ ! -s "$WORK/systemctl.log" ] || fail "uninstall/install sequence invoked systemctl in test-mode"
pass "uninstall keeps policy and state"

# Valid custom configuration is installed byte-for-byte (no default rewrite).
P5="$WORK/p5"
mkdir -m 700 "$P5"
setup_common "$P5"
"$BIN" --profile essential >"$WORK/custom.toml"
chmod 600 "$WORK/custom.toml"
CUSTOM_SHA=$(sha256sum "$WORK/custom.toml" | awk '{print $1}')
env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET PATH="$SHIM_SYS:$PATH" \
    "$INSTALLER" "${COMMON[@]}" --non-interactive --tarball "$TARBALL" \
    --config "$WORK/custom.toml" >"$WORK/custom-install.log" 2>&1 \
    || { cat "$WORK/custom-install.log" >&2; fail "custom config install failed"; }
[ "$(sha256sum "$P5/etc/warden/warden.toml" | awk '{print $1}')" = "$CUSTOM_SHA" ] \
    || fail "custom configuration was modified during install"
pass "valid custom configuration installed"

# ── 10. Loopback HTTP --base-url staging download ───────────────────────────
PORT=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$DIST1" \
    >"$WORK/http.log" 2>&1 &
HTTP_PID=$!
ready=0
for _ in $(seq 1 50); do
    if curl -fsS "http://127.0.0.1:$PORT/" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.1
done
[ "$ready" -eq 1 ] || { cat "$WORK/http.log" >&2; fail "local HTTP server did not start"; }
P4="$WORK/p4"
mkdir -m 700 "$P4"
setup_common "$P4"
env -u WARDEN_BRIDGE_API_KEY -u WARDEN_HEARTBEAT_SECRET PATH="$SHIM_SYS:$PATH" \
    "$INSTALLER" "${COMMON[@]}" --non-interactive \
    --base-url "http://127.0.0.1:$PORT" >"$WORK/http-install.log" 2>&1 \
    || { cat "$WORK/http-install.log" >&2; fail "loopback HTTP base-url install failed"; }
assert_contains "$WORK/http-install.log" "tarball SHA-256 verified: $SHA1" "HTTP download verification"
[ -x "$P4/prefix/sbin/warden" ] || fail "HTTP base-url install did not install binary"
[ -f "$P4/etc/warden/warden.toml" ] || fail "HTTP base-url install did not install policy"
kill "$HTTP_PID" 2>/dev/null || true
wait "$HTTP_PID" 2>/dev/null || true
HTTP_PID=""
pass "loopback HTTP base-url download"

echo "ok: easy installer regression passed"
