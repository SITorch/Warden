#!/usr/bin/env bash
# Read-only verification of the WARDEN Secure Boot + lockdown=integrity
# deployment hardening profile.
#
# This script NEVER modifies Secure Boot keys, bootloaders, kernel command
# lines, IMA policy, or dm-verity tables. It reads sysfs/efivarfs only and
# reports explicit states:
#
#   PROFILE_MET     Secure Boot is enabled and lockdown is integrity or stronger.
#   PROFILE_NOT_MET A known gap exists (Secure Boot disabled/setup mode/
#                   unsupported, or lockdown absent/below integrity).
#   UNKNOWN         Evidence could not be determined (permission denied,
#                   malformed variables, unparseable lockdown file). UNKNOWN is
#                   never reported as PROFILE_MET.
#
# Exit codes: 0 = PROFILE_MET, 1 = PROFILE_NOT_MET, 2 = UNKNOWN.
#
# Environment:
#   WARDEN_SYS_ROOT   Override /sys for fixture testing (default: /sys).
#
# For IMA/dm-verity posture and the full Warden tier, run `warden --doctor`.
set -u

SYS_ROOT="${WARDEN_SYS_ROOT:-/sys}"
EFIVARS_DIR="$SYS_ROOT/firmware/efi/efivars"
SECURE_BOOT_VAR="$EFIVARS_DIR/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
SETUP_MODE_VAR="$EFIVARS_DIR/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c"
LOCKDOWN_FILE="$SYS_ROOT/kernel/security/lockdown"

read_efi_byte() {
    local path="$1"
    if [ -L "$path" ]; then
        echo "unknown"
        return
    fi
    if [ ! -e "$path" ]; then
        # An existing efivars directory without the variable is missing
        # evidence, matching the daemon's Unknown; Unsupported is reserved
        # for a host whose efivars directory itself is absent.
        echo "unknown"
        return
    fi
    if [ ! -r "$path" ] || [ ! -f "$path" ]; then
        echo "unknown"
        return
    fi
    local size
    size=$(wc -c <"$path" 2>/dev/null) || {
        echo "unknown"
        return
    }
    size=${size//[[:space:]]/}
    if [ "$size" != "5" ]; then
        echo "unknown"
        return
    fi
    local value
    value=$(od -An -tu1 -j4 -N1 -v "$path" 2>/dev/null | tr -d '[:space:]') || {
        echo "unknown"
        return
    }
    case "$value" in
        0|1) echo "$value" ;;
        *) echo "unknown" ;;
    esac
}

probe_secure_boot() {
    if [ -L "$EFIVARS_DIR" ]; then
        echo "unknown"
        return
    fi
    if [ ! -e "$EFIVARS_DIR" ]; then
        echo "unsupported"
        return
    fi
    if [ ! -d "$EFIVARS_DIR" ] || [ ! -r "$EFIVARS_DIR" ] || [ ! -x "$EFIVARS_DIR" ]; then
        echo "unknown"
        return
    fi
    local secure_boot setup_mode
    secure_boot=$(read_efi_byte "$SECURE_BOOT_VAR")
    setup_mode=$(read_efi_byte "$SETUP_MODE_VAR")
    if [ "$setup_mode" = "1" ]; then
        echo "setup_mode"
    elif [ "$secure_boot" = "0" ] && [ "$setup_mode" = "0" ]; then
        echo "disabled"
    elif [ "$secure_boot" = "1" ] && [ "$setup_mode" = "0" ]; then
        echo "enabled"
    else
        echo "unknown"
    fi
}

probe_lockdown() {
    if [ -L "$LOCKDOWN_FILE" ]; then
        echo "status=unknown active_mode=unknown"
        return
    fi
    if [ ! -e "$LOCKDOWN_FILE" ]; then
        echo "status=unsupported active_mode=unsupported"
        return
    fi
    if [ ! -r "$LOCKDOWN_FILE" ] || [ ! -f "$LOCKDOWN_FILE" ]; then
        echo "status=unknown active_mode=unknown"
        return
    fi
    local content tokens count token mode
    content=$(head -c 256 "$LOCKDOWN_FILE" 2>/dev/null) || {
        echo "status=unknown active_mode=unknown"
        return
    }
    tokens=$(printf '%s\n' "$content" | grep -o '\[[^][]*\]' || true)
    count=$(printf '%s\n' "$tokens" | grep -c '^\[.*\]$' || true)
    if [ "$count" != "1" ]; then
        echo "status=unknown active_mode=unknown"
        return
    fi
    token=$tokens
    mode=${token#\[}
    mode=${mode%\]}
    case "$mode" in
        none|integrity|confidentiality)
            echo "status=observed active_mode=$mode"
            ;;
        *)
            echo "status=unknown active_mode=unknown"
            ;;
    esac
}

secure_boot=$(probe_secure_boot)
lockdown_line=$(probe_lockdown)
lockdown_status=${lockdown_line#status=}
lockdown_status=${lockdown_status%% *}
lockdown_mode=${lockdown_line#*active_mode=}

echo "hardening-profile: secure_boot=$secure_boot"
echo "hardening-profile: lockdown_status=$lockdown_status lockdown_active_mode=$lockdown_mode"
echo "hardening-profile: requirement=secure_boot=enabled, lockdown>=integrity"

if [ "$lockdown_status" = "unknown" ] || [ "$lockdown_mode" = "unknown" ] || [ "$secure_boot" = "unknown" ]; then
    echo "hardening-profile: result=UNKNOWN"
    exit 2
fi

if [ "$secure_boot" = "enabled" ] &&
    { [ "$lockdown_mode" = "integrity" ] || [ "$lockdown_mode" = "confidentiality" ]; }; then
    echo "hardening-profile: result=PROFILE_MET"
    exit 0
fi

echo "hardening-profile: result=PROFILE_NOT_MET"
exit 1
