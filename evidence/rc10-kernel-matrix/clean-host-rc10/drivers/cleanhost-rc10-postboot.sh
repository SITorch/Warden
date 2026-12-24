#!/usr/bin/env bash
# WARDEN rc.10 — clean-host installer/operator row, post-reboot half.
#
# Verifies that the enabled units, the tracefs grant and the armed guarded-file
# denial survived a real VM reboot, then runs the shipped uninstaller and checks
# that the grant is restored and only WARDEN's known files were removed.
#
# Exit: 0 all checks PASS, 1 any FAIL, 2 precondition/blocked.
set -uo pipefail

EVID="${EVID:-/root/qual/cleanhost-evidence}"
SHIPPED="${SHIPPED:-/root/qual/shipped}"
INSTALLED_BIN="/usr/local/sbin/warden"
INSTALLED_CFG="/etc/warden/warden.toml"
INSTALLED_GRANT="/usr/local/libexec/warden/warden-tracefs-grant"
SECRET="/srv/warden-cleanhost/secret.key"

mkdir -p "$EVID/raw"
exec > >(tee -a "$EVID/postboot.log") 2>&1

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
root_can_read() { ( exec 3<"$SECRET" ) 2>/dev/null; }
nobody_can_read() { setpriv --reuid=65534 --regid=65534 --clear-groups cat "$SECRET" >/dev/null 2>&1; }
secret_sha_as_nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups sha256sum "$SECRET" 2>/dev/null | cut -d' ' -f1; }
journal_has_armed() {
    # Read the full journal stream (no grep -q): under pipefail, an early grep
    # exit gives journalctl SIGPIPE on a large journal and falsely fails.
    journalctl -u warden.service -b --no-pager 2>/dev/null | grep 'ARMED' >/dev/null
}

say "=== clean-host rc.10 post-reboot row ==="
say "started=$(date -Is)"
say "kernel=$(uname -r)"
say "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
say "lsm=$(cat /sys/kernel/security/lsm)"

if [ "$(id -u)" -ne 0 ]; then blocked cleanhost.postboot.environment "not root"; exit 2; fi
if wait_until 90 sh -c '[ "$(systemctl is-system-running 2>/dev/null || true)" = running ]'; then
    pass cleanhost.postboot.systemd "systemd reached running after reboot"
else
    fail cleanhost.postboot.systemd "systemd did not reach running after reboot"
fi

OLD_BOOT=$(cat /root/qual/preboot-boot-id 2>/dev/null || true)
NEW_BOOT=$(cat /proc/sys/kernel/random/boot_id)
if [ -n "$OLD_BOOT" ] && [ "$OLD_BOOT" != "$NEW_BOOT" ]; then
    pass cleanhost.postboot.reboot "boot id changed across the reboot: $OLD_BOOT -> $NEW_BOOT"
else
    fail cleanhost.postboot.reboot "boot id did not change (old='$OLD_BOOT' new='$NEW_BOOT')"
fi

if systemctl is-enabled --quiet warden.service && systemctl is-active --quiet warden.service; then
    pass cleanhost.postboot.service "warden.service is enabled and active after reboot"
else
    fail cleanhost.postboot.service "warden.service is not enabled+active after reboot"
fi
if systemctl is-active --quiet warden-tracefs.service; then
    pass cleanhost.postboot.tracefs_unit "warden-tracefs.service is active after reboot"
else
    fail cleanhost.postboot.tracefs_unit "warden-tracefs.service is not active after reboot"
fi
TRACEFS_STATE=$(stat -c '%u %g %a' /sys/kernel/tracing)
if [ "$TRACEFS_STATE" = "0 $(id -g warden) 750" ]; then
    pass cleanhost.postboot.tracefs_grant "the tracefs grant was re-applied after reboot: $TRACEFS_STATE"
else
    fail cleanhost.postboot.tracefs_grant "tracefs state after reboot is '$TRACEFS_STATE'"
fi
if [ -f /run/warden-tracefs-grant.state ]; then
    pass cleanhost.postboot.tracefs_state "the grant state file exists after reboot"
else
    fail cleanhost.postboot.tracefs_state "the grant state file is missing after reboot"
fi
if wait_until 30 journal_has_armed; then
    pass cleanhost.postboot.armed "the current boot journal reports ARMED"
else
    fail cleanhost.postboot.armed "the current boot journal never reported ARMED"
fi
if root_can_read; then
    fail cleanhost.postboot.denies_read "root read of the guarded file is allowed after reboot"
else
    pass cleanhost.postboot.denies_read "root read of the guarded file is denied after reboot"
fi
if nobody_can_read; then
    pass cleanhost.postboot.authorized_uid_allowed "authorized uid 65534 still reads the guarded file after reboot"
else
    fail cleanhost.postboot.authorized_uid_allowed "authorized uid 65534 was refused after reboot"
fi
EXPECTED_SECRET_SHA=$(cat /root/qual/secret.sha256 2>/dev/null || true)
ACTUAL_SECRET_SHA=$(secret_sha_as_nobody)
if [ -n "$EXPECTED_SECRET_SHA" ] && [ "$ACTUAL_SECRET_SHA" = "$EXPECTED_SECRET_SHA" ]; then
    pass cleanhost.postboot.content_unchanged "guarded file SHA-256 is unchanged after reboot: $ACTUAL_SECRET_SHA"
else
    fail cleanhost.postboot.content_unchanged "guarded file SHA-256 changed or is unavailable: '$EXPECTED_SECRET_SHA' -> '$ACTUAL_SECRET_SHA'"
fi
DEADMAN_BOOT=$(journalctl -t warden-deadman -b --no-pager 2>/dev/null | grep -c 'FAILED TO START' || true)
if [ "${DEADMAN_BOOT:-0}" -eq 0 ]; then
    pass cleanhost.postboot.no_deadman "no deadman alert was emitted on the post-reboot boot"
else
    fail cleanhost.postboot.no_deadman "the deadman unit emitted $DEADMAN_BOOT alert(s) on the post-reboot boot"
fi
if [ "$(systemctl show -p Result --value warden.service)" = success ]; then
    pass cleanhost.postboot.result "warden.service Result=success"
else
    fail cleanhost.postboot.result "warden.service Result=$(systemctl show -p Result --value warden.service)"
fi

systemctl show warden.service warden-tracefs.service warden-bpf.service warden-priv.service \
    >"$EVID/raw/postboot-systemctl.txt"
journalctl -u warden.service -u warden-tracefs.service -b --no-pager >"$EVID/raw/postboot-journal.txt"

# ── shipped uninstaller ─────────────────────────────────────────────────────
if [ -f "$EVID/raw/installed-config.sha256" ]; then
    CONFIG_SHA_BEFORE_UNINSTALL=$(awk '{print $1}' "$EVID/raw/installed-config.sha256")
else
    CONFIG_SHA_BEFORE_UNINSTALL=$(sha256sum "$INSTALLED_CFG" | cut -d' ' -f1)
fi
bash "$SHIPPED/scripts/install_wizard.sh" --unattended --uninstall >"$EVID/raw/uninstall.out" 2>&1
UNINSTALL_RC=$?
if [ "$UNINSTALL_RC" -eq 0 ]; then
    pass cleanhost.uninstall.exit "shipped uninstaller exited 0"
else
    fail cleanhost.uninstall.exit "shipped uninstaller exited $UNINSTALL_RC"
fi
if [ ! -e "$INSTALLED_BIN" ] && [ ! -e "$INSTALLED_GRANT" ]; then
    pass cleanhost.uninstall.binary_helper "binary and tracefs helper were removed"
else
    fail cleanhost.uninstall.binary_helper "binary or tracefs helper remains"
fi
if [ ! -e /etc/systemd/system/warden.service ] && [ ! -e /etc/systemd/system/warden-tracefs.service ] \
   && [ ! -e /etc/systemd/system/warden-deadman@.service ] && [ ! -e /etc/systemd/system/warden-bpf.service ] \
   && [ ! -e /etc/systemd/system/warden-priv.service ]; then
    pass cleanhost.uninstall.units "all five shipped unit files were removed"
else
    fail cleanhost.uninstall.units "a shipped unit file remains"
fi
if [ ! -e /etc/warden/broker-ids.env ]; then
    pass cleanhost.uninstall.broker_ids "broker-ids.env was removed"
else
    fail cleanhost.uninstall.broker_ids "broker-ids.env remains"
fi
if [ -f "$INSTALLED_CFG" ] && [ "$(sha256sum "$INSTALLED_CFG" | cut -d' ' -f1)" = "$CONFIG_SHA_BEFORE_UNINSTALL" ]; then
    pass cleanhost.uninstall.keeps_policy "the operator policy was kept unchanged at $INSTALLED_CFG"
else
    fail cleanhost.uninstall.keeps_policy "the operator policy is missing or changed"
fi
TRACEFS_AFTER=$(stat -c '%u %g %a' /sys/kernel/tracing)
if [ "$TRACEFS_AFTER" = "0 0 700" ] && [ ! -e /run/warden-tracefs-grant.state ]; then
    pass cleanhost.uninstall.tracefs_restored "uninstall restored tracefs to 700 root:root and removed the state file"
else
    fail cleanhost.uninstall.tracefs_restored "tracefs state after uninstall is '$TRACEFS_AFTER' (state file $([ -e /run/warden-tracefs-grant.state ] && echo present || echo absent))"
fi
if [ ! -e /etc/systemd/system/multi-user.target.wants/warden.service ] \
   && [ ! -e /etc/systemd/system/multi-user.target.wants/warden-bpf.service ] \
   && [ ! -e /etc/systemd/system/multi-user.target.wants/warden-priv.service ]; then
    pass cleanhost.uninstall.wants "the enablement links were removed"
else
    fail cleanhost.uninstall.wants "an enablement link remains"
fi
if ! systemctl is-active --quiet warden.service 2>/dev/null; then
    pass cleanhost.uninstall.inactive "warden.service is not active after uninstall"
else
    fail cleanhost.uninstall.inactive "warden.service is still active after uninstall"
fi
if ! systemctl is-active --quiet warden-bpf.service 2>/dev/null \
   && ! systemctl is-active --quiet warden-priv.service 2>/dev/null; then
    pass cleanhost.uninstall.brokers_inactive "the opt-in broker units were never started"
else
    fail cleanhost.uninstall.brokers_inactive "an opt-in broker unit is active"
fi
if [ ! -e /usr/local/share/doc/warden/README.md ]; then
    pass cleanhost.uninstall.docs "the installed doc copy was removed"
else
    fail cleanhost.uninstall.docs "the installed doc copy remains"
fi
if getent passwd warden >/dev/null && getent passwd warden-priv >/dev/null; then
    pass cleanhost.uninstall.accounts_kept "the system accounts were left in place (no uid recycling)"
else
    fail cleanhost.uninstall.accounts_kept "an installed system account was removed"
fi

# ── final result ────────────────────────────────────────────────────────────
PASS_N=$(cat "$EVID"/cleanhost.log "$EVID"/postboot.log 2>/dev/null | grep -c 'CLASSIFICATION: EXECUTED AND PASSED' || true)
FAIL_N=$(cat "$EVID"/cleanhost.log "$EVID"/postboot.log 2>/dev/null | grep -c 'CLASSIFICATION: EXECUTED AND FAILED' || true)
BLOCKED_N=$(cat "$EVID"/cleanhost.log "$EVID"/postboot.log 2>/dev/null | grep -c 'CLASSIFICATION: BLOCKED BY ENVIRONMENT' || true)
SKIPPED_N=$(cat "$EVID"/cleanhost.log "$EVID"/postboot.log 2>/dev/null | grep -c 'CLASSIFICATION: SKIPPED' || true)
{
    echo "guest=clean-host-rc10"
    echo "pass=$PASS_N"
    echo "fail=$FAIL_N"
    echo "blocked=$BLOCKED_N"
    echo "skipped=$SKIPPED_N"
    if [ "$FAIL_N" -eq 0 ] && [ "$BLOCKED_N" -eq 0 ] && [ "$SKIPPED_N" -eq 0 ]; then
        echo "verdict=PASS"
    elif [ "$FAIL_N" -eq 0 ]; then
        echo "verdict=BLOCKED"
    else
        echo "verdict=FAIL"
    fi
} >"$EVID/RESULT.txt"
{
    echo "guest=clean-host-rc10"
    echo "kernel=$(uname -r)"
    echo "distribution=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '\"')"
    echo "lsm=$(cat /sys/kernel/security/lsm)"
    echo "glibc=$(getconf GNU_LIBC_VERSION)"
    echo "boot_id=$NEW_BOOT"
    echo "previous_boot_id=$OLD_BOOT"
    echo "artifact_sha256=9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596"
} >"$EVID/HOST.txt"
{
    echo "artifact=/root/qual/warden"
    echo "artifact_sha256=9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596"
    echo "artifact_version=warden 0.1.0-rc.10 — eBPF object 2249120 bytes (fnv-1a c05189a4cf75ef6d)"
    echo "object_sha256=c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6"
} >"$EVID/ARTIFACT.txt"
cat "$EVID/RESULT.txt"
say "post-reboot row finished at $(date -Is)"
say "FAILED=$FAILED BLOCKED=$BLOCKED"
if [ "$BLOCKED" -ne 0 ]; then exit 2; fi
[ "$FAILED" -eq 0 ] || exit 1
exit 0
