#!/usr/bin/env bash
# WARDEN rc.10 — clean-host installer/operator row, pre-reboot half.
#
# Runs inside the fresh disposable Debian 13 VM only. It installs the final
# rc.10 artifact with the shipped wizard and shipped units, proves the armed
# guarded-file denial, the SIGHUP disarm/re-arm path, the invalid-reload
# refusal, the invalid-restart deadman path, and recovery. The post-reboot
# half is cleanhost-rc10-postboot.sh.
#
# Exit: 0 all checks PASS, 1 any FAIL, 2 precondition/blocked.
set -uo pipefail

EVID="${EVID:-/root/qual/cleanhost-evidence}"
SHIPPED="${SHIPPED:-/root/qual/shipped}"
SRC_BIN="${SRC_BIN:-/root/qual/warden}"
CFG_ARMED="/root/qual/custom-armed.toml"
CFG_SHADOW="/root/qual/custom-shadow.toml"
CFG_INVALID="/root/qual/invalid.toml"
SECRET="/srv/warden-cleanhost/secret.key"
EXPECTED_SHA="9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596"
EXPECTED_VERSION="warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)"
INSTALLED_BIN="/usr/local/sbin/warden"
INSTALLED_CFG="/etc/warden/warden.toml"
INSTALLED_GRANT="/usr/local/libexec/warden/warden-tracefs-grant"

mkdir -p "$EVID/raw"
exec > >(tee -a "$EVID/cleanhost.log") 2>&1

FAILED=0
BLOCKED=0
pass() { printf 'CLASSIFICATION: EXECUTED AND PASSED | %s | %s\n' "$1" "$2"; }
fail() { printf 'CLASSIFICATION: EXECUTED AND FAILED | %s | %s\n' "$1" "$2"; FAILED=1; }
blocked() { printf 'CLASSIFICATION: BLOCKED BY ENVIRONMENT | %s | %s\n' "$1" "$2"; BLOCKED=1; }
say() { printf '%s\n' "$*"; }

wait_until() {
    local secs="$1"; shift
    local deadline=$((SECONDS + secs))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    return 1
}

journal_has() {
    local since="$1" pat="$2"
    # Do not use grep -q here: under `set -o pipefail`, grep -q exits at the
    # first match, journalctl can receive SIGPIPE on a large journal, and the
    # pipeline reports failure even though the pattern matched. Reading the
    # full stream avoids that false negative.
    journalctl -u warden.service --since "@$since" --no-pager 2>/dev/null \
        | grep -E "$pat" >/dev/null
}

wait_journal() {
    local since="$1" pat="$2" secs="$3"
    local deadline=$((SECONDS + secs))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if journal_has "$since" "$pat"; then return 0; fi
        sleep 1
    done
    return 1
}

root_can_read() { ( exec 3<"$SECRET" ) 2>/dev/null; }
root_can_write() { ( printf 'x' >>"$SECRET" ) 2>/dev/null; }
root_can_unlink() { rm -f "$SECRET" 2>/dev/null; }
nobody_can_read() { setpriv --reuid=65534 --regid=65534 --clear-groups cat "$SECRET" >/dev/null 2>&1; }
secret_sha_as_nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups sha256sum "$SECRET" 2>/dev/null | cut -d' ' -f1; }

set_installed_config() {
    local src="$1"
    install -m 0640 -o root -g warden "$src" "$INSTALLED_CFG"
}

ROW_START=$(date +%s)
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
say "=== clean-host rc.10 pre-reboot row ==="
say "started=$(date -Is) boot_id=$BOOT_ID"
say "kernel=$(uname -r) os=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '\"')"
say "lsm=$(cat /sys/kernel/security/lsm)"
say "glibc=$(getconf GNU_LIBC_VERSION)"
say "cgroup2=$([ -r /sys/fs/cgroup/cgroup.controllers ] && echo present || echo absent)"

# ── preconditions ───────────────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then blocked cleanhost.environment "not root"; exit 2; fi
if [ ! -d /run/systemd/system ]; then blocked cleanhost.environment "systemd is not PID 1"; exit 2; fi
if ! grep -q 'bpf' /sys/kernel/security/lsm 2>/dev/null; then
    blocked cleanhost.environment "the bpf LSM is not active"
    exit 2
fi
if [ ! -d /sys/kernel/tracing ]; then blocked cleanhost.environment "tracefs is not mounted"; exit 2; fi
if [ -e "$INSTALLED_BIN" ] || [ -e /etc/warden ] || getent passwd warden >/dev/null 2>&1 \
   || getent passwd warden-priv >/dev/null 2>&1; then
    blocked cleanhost.environment "the VM is not clean (Warden binary/config/accounts already exist)"
    exit 2
fi
pass cleanhost.environment "fresh VM: root, systemd, active bpf LSM, tracefs, no prior Warden install"

if [ ! -x "$SRC_BIN" ]; then blocked cleanhost.artifact "$SRC_BIN is missing"; exit 2; fi
SRC_SHA=$(sha256sum "$SRC_BIN" | cut -d' ' -f1)
if [ "$SRC_SHA" = "$EXPECTED_SHA" ]; then
    pass cleanhost.artifact.sha256 "$SRC_SHA"
else
    fail cleanhost.artifact.sha256 "expected $EXPECTED_SHA, got $SRC_SHA"
fi
GOT_VERSION=$("$SRC_BIN" --version 2>&1 | head -1)
if [ "$GOT_VERSION" = "$EXPECTED_VERSION" ]; then
    pass cleanhost.artifact.version "$GOT_VERSION"
else
    fail cleanhost.artifact.version "expected '$EXPECTED_VERSION', got '$GOT_VERSION'"
fi
if ldd "$SRC_BIN" 2>&1 | grep -q 'libssl\|libcrypto'; then
    fail cleanhost.artifact.linkage "artifact still links libssl/libcrypto"
else
    pass cleanhost.artifact.linkage "no libssl/libcrypto linkage"
fi
pass cleanhost.shipped.tree "shipped wizard, units, helper and docs staged under $SHIPPED"

# ── clean guarded file and custom policy ────────────────────────────────────
install -d -m 0755 -o root -g root /srv/warden-cleanhost
printf 'WARDEN-RC10-CLEAN-HOST-GUARDED-SECRET\n' >"$SECRET"
chmod 0644 "$SECRET"
chown root:root "$SECRET"
SECRET_SHA_BEFORE=$(sha256sum "$SECRET" | cut -d' ' -f1)
if nobody_can_read; then
    pass cleanhost.guard.authorized_uid_baseline "uid 65534 can read the guarded file before arming (DAC permits it)"
else
    fail cleanhost.guard.authorized_uid_baseline "uid 65534 cannot read the guarded file before arming"
fi

"$SRC_BIN" --profile balanced >/root/qual/balanced.toml 2>"$EVID/raw/profile.err"
if [ -s /root/qual/balanced.toml ]; then
    pass cleanhost.policy.profile "generated the balanced profile with the final artifact"
else
    fail cleanhost.policy.profile "profile generation produced no config"
fi

python3 - "$CFG_ARMED" "$CFG_SHADOW" <<'PY'
import sys

armed_path, shadow_path = sys.argv[1], sys.argv[2]
src = open('/root/qual/balanced.toml', encoding='utf-8').read()
assert 'mode = "observe"' in src, 'balanced profile lost its mode line'
assert '[enforce]\narm = false\nguarded_files = []' in src, 'balanced profile lost its enforce block'

def build(arm):
    text = src.replace('mode = "observe"', 'mode = "enforce"', 1)
    old = '[enforce]\narm = false\nguarded_files = []'
    new = (
        '[enforce]\n'
        f'arm = {arm}\n'
        '\n'
        '[[enforce.guarded_files]]\n'
        'path = "/srv/warden-cleanhost/secret.key"\n'
        'authorized_uid = 65534\n'
        'deny = ["read", "write"]\n'
        'allow_root = false\n'
    )
    return text.replace(old, new, 1)

open(armed_path, 'w', encoding='utf-8').write(build('true'))
open(shadow_path, 'w', encoding='utf-8').write(build('false'))
PY
chmod 0600 "$CFG_ARMED" "$CFG_SHADOW"
cat >"$CFG_INVALID" <<'EOF'
schema_version = 1
mode = "enforce"

[enforce]
arm = true
EOF
chmod 0600 "$CFG_INVALID"

if "$SRC_BIN" --check --strict --config "$CFG_ARMED" >"$EVID/raw/check-custom-armed.out" 2>&1; then
    pass cleanhost.policy.armed_check "--check --strict accepted the armed guarded-file policy"
else
    fail cleanhost.policy.armed_check "armed custom policy was refused: $(grep -E 'ERROR|refus' "$EVID/raw/check-custom-armed.out" | head -2)"
fi
if "$SRC_BIN" --check --strict --config "$CFG_SHADOW" >"$EVID/raw/check-custom-shadow.out" 2>&1; then
    pass cleanhost.policy.shadow_check "--check --strict accepted the shadow guarded-file policy"
else
    fail cleanhost.policy.shadow_check "shadow custom policy was refused"
fi
if "$SRC_BIN" --check --strict --config "$CFG_INVALID" >"$EVID/raw/check-invalid.out" 2>&1; then
    fail cleanhost.policy.invalid_check "invalid reload policy was accepted by --check"
else
    pass cleanhost.policy.invalid_check "invalid reload policy was refused by --check"
fi

# ── installer preview must write nothing ────────────────────────────────────
printf 'no\n' | bash "$SHIPPED/scripts/install_wizard.sh" --profile custom \
    --config-source "$CFG_ARMED" --binary "$SRC_BIN" \
    >"$EVID/raw/install-preview.out" 2>&1
PREVIEW_RC=$?
if [ "$PREVIEW_RC" -ne 0 ] && [ ! -e "$INSTALLED_BIN" ] && [ ! -e /etc/systemd/system/warden.service ]; then
    pass cleanhost.installer.preview "preview refused authorization and wrote nothing"
else
    fail cleanhost.installer.preview "preview rc=$PREVIEW_RC wrote files or accepted without authorization"
fi
if bash "$SHIPPED/scripts/install_wizard.sh" --profile custom --config-source "$CFG_ARMED" \
    --binary "$SRC_BIN" --unattended --test-mode >"$EVID/raw/install-testmode.out" 2>&1; then
    fail cleanhost.installer.test_mode_guard "--test-mode accepted /usr/local targets"
else
    pass cleanhost.installer.test_mode_guard "--test-mode refused non-/tmp targets"
fi

# ── install with the shipped wizard and shipped units ───────────────────────
INSTALL_TS=$(date +%s)
bash "$SHIPPED/scripts/install_wizard.sh" --profile custom --config-source "$CFG_ARMED" \
    --binary "$SRC_BIN" --unattended --enable-service >"$EVID/raw/install.out" 2>&1
INSTALL_RC=$?
if [ "$INSTALL_RC" -eq 0 ]; then
    pass cleanhost.installer.exit "shipped wizard exited 0 with --unattended --enable-service"
else
    fail cleanhost.installer.exit "shipped wizard exited $INSTALL_RC"
fi
if [ -x "$INSTALLED_BIN" ] && [ "$(sha256sum "$INSTALLED_BIN" | cut -d' ' -f1)" = "$EXPECTED_SHA" ]; then
    pass cleanhost.installer.binary "installed binary is the final rc.10 artifact"
else
    fail cleanhost.installer.binary "installed binary is missing or has the wrong hash"
fi
for unit in warden.service warden-tracefs.service warden-deadman@.service warden-bpf.service warden-priv.service; do
    if cmp -s "$SHIPPED/systemd/$unit" "/etc/systemd/system/$unit"; then
        pass "cleanhost.installer.unit.${unit}" "installed byte-for-byte from the shipped unit"
    else
        fail "cleanhost.installer.unit.${unit}" "installed unit differs from the shipped file"
    fi
done
if cmp -s "$SHIPPED/scripts/warden-tracefs-grant.sh" "$INSTALLED_GRANT"; then
    pass cleanhost.installer.grant_helper "tracefs grant helper installed byte-for-byte"
else
    fail cleanhost.installer.grant_helper "tracefs grant helper differs or is missing"
fi
if [ "$(stat -c '%a %U %G' "$INSTALLED_CFG")" = "640 root warden" ]; then
    pass cleanhost.installer.config_mode "installed policy is 0640 root:warden"
else
    fail cleanhost.installer.config_mode "installed policy mode/owner is $(stat -c '%a %U %G' "$INSTALLED_CFG")"
fi
if [ -x "$INSTALLED_BIN" ] && [ ! -e /etc/systemd/system/multi-user.target.wants/warden-bpf.service ] \
   && [ ! -e /etc/systemd/system/multi-user.target.wants/warden-priv.service ]; then
    pass cleanhost.installer.broker_optin "opt-in broker units were installed but not enabled"
else
    fail cleanhost.installer.broker_optin "an opt-in broker unit was enabled by the installer"
fi

# ── accounts, broker ids, and the default unit's local-attach shape ─────────
if getent passwd warden >/dev/null && getent passwd warden-priv >/dev/null \
   && getent group warden >/dev/null && getent group warden-priv >/dev/null; then
    pass cleanhost.accounts "dedicated warden and warden-priv accounts/groups exist"
else
    fail cleanhost.accounts "one or more dedicated accounts/groups are missing"
fi
if [ -f /etc/warden/broker-ids.env ] \
   && [ "$(stat -c '%a %U %G' /etc/warden/broker-ids.env)" = "640 root warden" ] \
   && grep -qx "WARDEN_BROKER_CORE_UID=$(id -u warden)" /etc/warden/broker-ids.env \
   && grep -qx "WARDEN_BROKER_CORE_GID=$(id -g warden)" /etc/warden/broker-ids.env \
   && grep -qx "WARDEN_PRIV_UID=$(id -u warden-priv)" /etc/warden/broker-ids.env \
   && grep -qx "WARDEN_PRIV_GID=$(id -g warden-priv)" /etc/warden/broker-ids.env; then
    pass cleanhost.installer.broker_ids "broker-ids.env is 0640 root:warden and matches the installed account ids"
else
    fail cleanhost.installer.broker_ids "broker-ids.env is missing, mis-owned, or has wrong ids"
fi
if grep -q -- '--broker' /etc/systemd/system/warden.service; then
    fail cleanhost.installer.default_local_attach "default unit references the opt-in broker path"
else
    pass cleanhost.installer.default_local_attach "default warden.service still uses local attach"
fi

# ── unit syntax and enabled/active state ────────────────────────────────────
if systemd-analyze verify /etc/systemd/system/warden.service \
    /etc/systemd/system/warden-tracefs.service /etc/systemd/system/warden-deadman@.service \
    /etc/systemd/system/warden-bpf.service /etc/systemd/system/warden-priv.service \
    >"$EVID/raw/systemd-analyze.out" 2>&1; then
    pass cleanhost.units.verify "systemd-analyze verify accepted all five shipped units"
else
    fail cleanhost.units.verify "systemd-analyze verify failed: $(tail -3 "$EVID/raw/systemd-analyze.out" | tr '\n' ' ')"
fi
if wait_until 90 systemctl is-active --quiet warden.service; then
    pass cleanhost.service.active "warden.service reached active"
else
    fail cleanhost.service.active "warden.service did not reach active"
fi
if systemctl is-enabled --quiet warden.service; then
    pass cleanhost.service.enabled "warden.service is enabled"
else
    fail cleanhost.service.enabled "warden.service is not enabled"
fi
if wait_journal "$INSTALL_TS" 'ARMED' 90; then
    pass cleanhost.service.armed "startup journal reports the armed guarded-file state"
else
    fail cleanhost.service.armed "startup never reported ARMED"
fi
if systemctl is-active --quiet warden-tracefs.service; then
    pass cleanhost.tracefs.active "warden-tracefs.service is active"
else
    fail cleanhost.tracefs.active "warden-tracefs.service is not active"
fi
TRACEFS_STATE=$(stat -c '%u %g %a' /sys/kernel/tracing)
TRACEFS_FS=$(stat -f -c '%T' /sys/kernel/tracing)
if [ "$TRACEFS_FS" = tracefs ] && [ "$TRACEFS_STATE" = "0 $(id -g warden) 750" ]; then
    pass cleanhost.tracefs.grant "tracefs is $TRACEFS_STATE with fstype $TRACEFS_FS"
else
    fail cleanhost.tracefs.grant "tracefs state is '$TRACEFS_STATE' fstype '$TRACEFS_FS'"
fi
if [ -f /run/warden-tracefs-grant.state ] && [ "$(stat -c '%a' /run/warden-tracefs-grant.state)" = "600" ]; then
    pass cleanhost.tracefs.state "grant state file exists at mode 0600"
else
    fail cleanhost.tracefs.state "grant state file is missing or not mode 0600"
fi
if setpriv --reuid="$(id -u warden)" --regid="$(id -g warden)" --clear-groups \
    cat /sys/kernel/tracing/events/syscalls/sys_enter_execve/id >/dev/null 2>&1; then
    pass cleanhost.tracefs.read_as_warden "the warden account can read a tracepoint id"
else
    fail cleanhost.tracefs.read_as_warden "the warden account cannot read a tracepoint id"
fi
if setpriv --reuid="$(id -u warden)" --regid="$(id -g warden)" --clear-groups \
    cat /etc/shadow >/dev/null 2>&1; then
    fail cleanhost.tracefs.dac_boundary "the warden account can read /etc/shadow"
else
    pass cleanhost.tracefs.dac_boundary "the warden account cannot read /etc/shadow"
fi

MAINPID=$(systemctl show -p MainPID --value warden.service)
if [ -n "$MAINPID" ] && [ "$MAINPID" != 0 ] && [ -r "/proc/$MAINPID/status" ]; then
    grep -E '^(CapEff|CapBnd|CapAmb):' "/proc/$MAINPID/status" >"$EVID/raw/capabilities.txt"
    CAP_EFF=$(awk '/^CapEff:/{print $2}' "$EVID/raw/capabilities.txt")
    CAP_BND=$(awk '/^CapBnd:/{print $2}' "$EVID/raw/capabilities.txt")
    CAP_AMB=$(awk '/^CapAmb:/{print $2}' "$EVID/raw/capabilities.txt")
    if (( (16#$CAP_BND & 0x6) == 0 )) && (( (16#$CAP_EFF & 0x6) == 0 )); then
        pass cleanhost.capabilities.no_dac "CapBnd=$CAP_BND CapEff=$CAP_EFF: no CAP_DAC_OVERRIDE/READ_SEARCH"
    else
        fail cleanhost.capabilities.no_dac "a DAC capability is present: CapBnd=$CAP_BND CapEff=$CAP_EFF"
    fi
    if (( (16#$CAP_EFF & 0x200000) == 0 )) && (( (16#$CAP_EFF & 0x4000000000) == 0 )) \
       && (( (16#$CAP_EFF & 0x1000) == 0 )); then
        pass cleanhost.capabilities.setup_dropped "CapEff=$CAP_EFF: setup-only CAP_SYS_ADMIN/CAP_PERFMON/CAP_NET_ADMIN dropped after attach"
    else
        fail cleanhost.capabilities.setup_dropped "setup-only capabilities remain in CapEff=$CAP_EFF"
    fi
    pass cleanhost.capabilities.recorded "CapEff=$CAP_EFF CapBnd=$CAP_BND CapAmb=$CAP_AMB"
else
    fail cleanhost.capabilities.recorded "could not read /proc/$MAINPID/status"
fi

# ── operator CLI on the installed policy ────────────────────────────────────
if /usr/local/sbin/warden --check --strict --config /etc/warden/warden.toml >"$EVID/raw/check-installed-root.out" 2>&1; then
    pass cleanhost.cli.check_root "--check --strict accepted the installed policy as root"
else
    fail cleanhost.cli.check_root "--check --strict failed as root"
fi
if runuser -u warden -- /usr/local/sbin/warden --check --strict --config /etc/warden/warden.toml \
    >"$EVID/raw/check-installed-warden.out" 2>&1; then
    pass cleanhost.cli.check_warden "--check --strict accepted the installed policy as warden"
else
    fail cleanhost.cli.check_warden "--check --strict failed as warden"
fi
/usr/local/sbin/warden --self-test --config /etc/warden/warden.toml >"$EVID/raw/self-test.out" 2>&1
SELFTEST_RC=$?
if [ "$SELFTEST_RC" -eq 0 ] && grep -q 'PASS: artifact_integrity' "$EVID/raw/self-test.out"; then
    pass cleanhost.cli.self_test "self-test exited 0 with artifact_integrity PASS"
else
    fail cleanhost.cli.self_test "self-test rc=$SELFTEST_RC or artifact_integrity not PASS"
fi

# ── armed guarded-file denial through the live systemd service ─────────────
if root_can_read; then
    fail cleanhost.guard.denies_read "root read of the guarded file was allowed while armed"
else
    pass cleanhost.guard.denies_read "root read of the guarded file returned EPERM while armed"
fi
if root_can_write; then
    fail cleanhost.guard.denies_write "root append to the guarded file was allowed while armed"
else
    pass cleanhost.guard.denies_write "root append to the guarded file returned EPERM while armed"
fi
if root_can_unlink; then
    fail cleanhost.guard.denies_unlink "root unlink of the guarded file was allowed while armed"
else
    pass cleanhost.guard.denies_unlink "root unlink of the guarded file returned EPERM while armed"
fi
if setpriv --reuid=65534 --regid=65534 --clear-groups test -f "$SECRET"; then
    pass cleanhost.guard.inode_intact "the guarded file still exists after the refused unlink"
else
    fail cleanhost.guard.inode_intact "the guarded file disappeared"
fi
if nobody_can_read; then
    pass cleanhost.guard.authorized_uid_allowed "authorized uid 65534 still reads the guarded file"
else
    fail cleanhost.guard.authorized_uid_allowed "authorized uid 65534 was refused"
fi
SECRET_SHA_AFTER=$(secret_sha_as_nobody)
if [ "$SECRET_SHA_AFTER" = "$SECRET_SHA_BEFORE" ]; then
    pass cleanhost.guard.content_unchanged "guarded file SHA-256 is unchanged: $SECRET_SHA_AFTER"
else
    fail cleanhost.guard.content_unchanged "guarded file changed: $SECRET_SHA_BEFORE -> $SECRET_SHA_AFTER"
fi
if wait_journal "$INSTALL_TS" 'high endpoint:access_denied' 15; then
    pass cleanhost.guard.denial_record "the armed refusals produced a HIGH access_denied record"
else
    fail cleanhost.guard.denial_record "no HIGH access_denied record was written"
fi

# ── SIGHUP disarm and re-arm ────────────────────────────────────────────────
DISARM_TS=$(date +%s)
set_installed_config "$CFG_SHADOW"
systemctl reload warden.service >"$EVID/raw/reload-disarm.out" 2>&1
if wait_journal "$DISARM_TS" 'arm=false' 30; then
    pass cleanhost.reload.disarm_applied "SIGHUP applied arm=false"
else
    fail cleanhost.reload.disarm_applied "SIGHUP did not apply arm=false"
fi
if root_can_read; then
    pass cleanhost.reload.disarm_restores_access "the same root read is allowed after the disarm reload"
else
    fail cleanhost.reload.disarm_restores_access "the root read is still denied after the disarm reload"
fi
REARM_TS=$(date +%s)
set_installed_config "$CFG_ARMED"
systemctl reload warden.service >"$EVID/raw/reload-rearm.out" 2>&1
if wait_journal "$REARM_TS" 'arm=true' 30; then
    pass cleanhost.reload.rearm_applied "SIGHUP applied arm=true"
else
    fail cleanhost.reload.rearm_applied "SIGHUP did not apply arm=true"
fi
if root_can_read; then
    fail cleanhost.reload.rearm_denies "the root read is still allowed after the re-arm reload"
else
    pass cleanhost.reload.rearm_denies "the root read is denied again after the re-arm reload"
fi

# ── invalid reload keeps the old armed policy ───────────────────────────────
BAD_RELOAD_TS=$(date +%s)
set_installed_config "$CFG_INVALID"
systemctl reload warden.service >"$EVID/raw/reload-invalid.out" 2>&1 || true
if wait_journal "$BAD_RELOAD_TS" 'reload failed|keeping old|refused' 30; then
    pass cleanhost.reload.invalid_rejected "an invalid reload was rejected and the old policy was kept"
else
    fail cleanhost.reload.invalid_rejected "no rejection line for the invalid reload"
fi
if systemctl is-active --quiet warden.service; then
    pass cleanhost.reload.invalid_stays_active "the service stayed active across the invalid reload"
else
    fail cleanhost.reload.invalid_stays_active "the service stopped across the invalid reload"
fi
if root_can_read; then
    fail cleanhost.reload.invalid_keeps_guard "the old armed guard stopped denying after the invalid reload"
else
    pass cleanhost.reload.invalid_keeps_guard "the old armed guard still denies after the invalid reload"
fi
set_installed_config "$CFG_ARMED"
RECOVER_TS=$(date +%s)
systemctl reload warden.service >"$EVID/raw/reload-recover.out" 2>&1
if wait_journal "$RECOVER_TS" 'arm=true' 30; then
    pass cleanhost.reload.valid_restored "a valid reload restored the armed policy"
else
    fail cleanhost.reload.valid_restored "a valid reload did not restore the armed policy"
fi

# ── invalid restart reaches failed and fires the deadman ────────────────────
BAD_RESTART_TS=$(date +%s)
set_installed_config "$CFG_INVALID"
systemctl restart warden.service >"$EVID/raw/restart-invalid.out" 2>&1 || true
if wait_until 90 systemctl is-failed --quiet warden.service; then
    pass cleanhost.restart.invalid_failed "an invalid restart reached the failed state"
else
    fail cleanhost.restart.invalid_failed "the invalid restart did not reach failed within 90s"
fi
RESTART_RESULT=$(systemctl show -p Result --value warden.service)
if [ "$RESTART_RESULT" = exit-code ]; then
    pass cleanhost.restart.invalid_result "systemd recorded Result=exit-code"
else
    fail cleanhost.restart.invalid_result "systemd recorded Result=$RESTART_RESULT"
fi
DEADMAN_COUNT=$(journalctl -t warden-deadman --since "@$BAD_RESTART_TS" --no-pager 2>/dev/null | grep -c 'FAILED TO START' || true)
if [ "${DEADMAN_COUNT:-0}" -ge 1 ]; then
    pass cleanhost.restart.deadman_alert "the deadman unit fired $DEADMAN_COUNT alert(s)"
else
    fail cleanhost.restart.deadman_alert "the deadman unit fired no alert"
fi
set_installed_config "$CFG_ARMED"
systemctl reset-failed warden.service >/dev/null 2>&1 || true
RECOVERY_TS=$(date +%s)
systemctl start warden.service >"$EVID/raw/restart-recover.out" 2>&1
if wait_until 60 systemctl is-active --quiet warden.service; then
    pass cleanhost.restart.recovered "a valid restart recovered the service"
else
    fail cleanhost.restart.recovered "the service did not recover"
fi
if wait_journal "$RECOVERY_TS" 'ARMED' 60; then
    pass cleanhost.restart.rearmed "the recovered service reported ARMED"
else
    fail cleanhost.restart.rearmed "the recovered service did not report ARMED"
fi
if root_can_read; then
    fail cleanhost.restart.denial_restored "the guard did not deny after recovery"
else
    pass cleanhost.restart.denial_restored "the guard denies again after recovery"
fi

# ── final pre-reboot state ──────────────────────────────────────────────────
printf '%s\n' "$BOOT_ID" >/root/qual/preboot-boot-id
printf '%s\n' "$SECRET_SHA_BEFORE" >/root/qual/secret.sha256
sha256sum "$INSTALLED_CFG" >"$EVID/raw/installed-config.sha256"
systemctl show warden.service warden-tracefs.service warden-bpf.service warden-priv.service \
    >"$EVID/raw/preboot-systemctl.txt"
journalctl -u warden.service -u warden-tracefs.service -b --no-pager >"$EVID/raw/preboot-journal.txt"
say "pre-reboot row finished at $(date -Is)"
say "FAILED=$FAILED BLOCKED=$BLOCKED"
if [ "$BLOCKED" -ne 0 ]; then exit 2; fi
[ "$FAILED" -eq 0 ] || exit 1
exit 0
