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
while [ "${SYS_ROOT%/}" != "$SYS_ROOT" ] && [ "$SYS_ROOT" != "/" ]; do
    SYS_ROOT="${SYS_ROOT%/}"
done
EFIVARS_DIR="$SYS_ROOT/firmware/efi/efivars"
SECURE_BOOT_VAR="$EFIVARS_DIR/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
SETUP_MODE_VAR="$EFIVARS_DIR/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c"
LOCKDOWN_FILE="$SYS_ROOT/kernel/security/lockdown"

# On a live host (/sys), verify the opened path resides on the expected kernel
# pseudo-filesystem via its statfs magic. Fixture roots are exempt because they
# live on ordinary test filesystems.
require_live_fs_magic() {
    local path="$1" expected="$2" magic
    if [ "$SYS_ROOT" != "/sys" ]; then
        return 0
    fi
    magic=$(stat -f -c '%t' "$path" 2>/dev/null) || return 1
    magic=${magic#0x}
    magic=$(printf '%s' "$magic" | tr 'A-F' 'a-f')
    [ "$magic" = "$expected" ]
}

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
    if ! require_live_fs_magic "$path" "de5e81e4"; then
        echo "unknown"
        return
    fi
    # R20-T3-04: Read up to 6 bytes in a single pass via od(1) to eliminate the
    # TOCTOU window between wc -c and od while strictly verifying length == 5.
    local raw_bytes
    raw_bytes=$(od -An -tu1 -N6 -v "$path" 2>/dev/null) || {
        echo "unknown"
        return
    }
    local -a bytes=()
    # shellcheck disable=SC2206
    bytes=($raw_bytes)
    if [ "${#bytes[@]}" -ne 5 ]; then
        echo "unknown"
        return
    fi
    local value="${bytes[4]}"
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
    if ! require_live_fs_magic "$EFIVARS_DIR" "de5e81e4"; then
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
    local security_dir="$SYS_ROOT/kernel/security"
    if [ -L "$security_dir" ]; then
        echo "status=unknown active_mode=unknown"
        return
    fi
    if [ ! -e "$security_dir" ]; then
        echo "status=unsupported active_mode=unsupported"
        return
    fi
    if [ ! -d "$security_dir" ] || [ ! -r "$security_dir" ] || [ ! -x "$security_dir" ]; then
        echo "status=unknown active_mode=unknown"
        return
    fi
    if ! require_live_fs_magic "$security_dir" "73636673"; then
        echo "status=unknown active_mode=unknown"
        return
    fi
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
    if ! require_live_fs_magic "$LOCKDOWN_FILE" "73636673"; then
        echo "status=unknown active_mode=unknown"
        return
    fi
    local content normalized token count=0 mode=""
    content=$(head -c 256 "$LOCKDOWN_FILE" 2>/dev/null) || {
        echo "status=unknown active_mode=unknown"
        return
    }
    normalized=$(printf '%s' "$content" | tr -s '[:space:]' '\n') || {
        echo "status=unknown active_mode=unknown"
        return
    }
    while IFS= read -r token; do
        [ -z "$token" ] && continue
        case "$token" in
            \[*\])
                token=${token#\[}
                token=${token%\]}
                if [[ ! "$token" =~ ^[a-z0-9_-]+$ ]]; then
                    count=2
                    break
                fi
                count=$((count + 1))
                if [ "$count" -gt 1 ]; then
                    break
                fi
                mode=$token
                ;;
        esac
    done <<< "$normalized"
    if [ "$count" -ne 1 ]; then
        echo "status=unknown active_mode=unknown"
        return
    fi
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
