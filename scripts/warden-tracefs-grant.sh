#!/bin/sh
# Apply, verify and restore the scoped tracefs read grant used by Warden.
#
# The Warden daemon runs as the unprivileged `warden` account, and aya needs to
# list `/sys/kernel/tracing` and read tracepoint `id` files before the first
# sensor can attach. A stock kernel mounts tracefs `0700 root:root`, so the
# grant is a remount with `gid=warden,mode=0750`: the tracefs root becomes
# traversable/listable for the service group, and the existing `0440`/`0640`
# leaves become group-readable without becoming world-readable.
#
# A remount is not persistent: any later `mount -o remount` by an operator or
# another tool resets the options. The unit therefore re-applies the grant when
# it is (re)started, and `warden.service` runs `check` as the service account
# before it starts, so a reset produces one clear error instead of a confusing
# aya attach failure.
#
# `restore` exists because a grant that outlives the service is a standing
# permission. It puts the recorded pre-grant owner/mode back and is called from
# the unit's ExecStop and from uninstall, so removing the `warden` user/group
# cannot leave a recycled gid with read access to tracefs.
set -eu

# R34-T3-02: When executing as root, never honor ambient environment overrides
# (e.g. via `sudo -E` or env_keep) for the mount binary or tracefs/state paths.
if [ "$(id -u)" -eq 0 ]; then
    TARGET="/sys/kernel/tracing"
    STATE="/run/warden-tracefs-grant.state"
    GROUP="warden"
    if [ -x /bin/mount ]; then
        MOUNT="/bin/mount"
    else
        MOUNT="/usr/bin/mount"
    fi
else
    TARGET="${WARDEN_TRACEFS_PATH:-/sys/kernel/tracing}"
    STATE="${WARDEN_TRACEFS_STATE:-/run/warden-tracefs-grant.state}"
    GROUP="${WARDEN_TRACEFS_GROUP:-warden}"
    MOUNT="${WARDEN_MOUNT:-/bin/mount}"
fi

say() { printf 'warden-tracefs-grant: %s\n' "$*"; }
die() { printf 'warden-tracefs-grant: ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
usage: warden-tracefs-grant.sh apply|check|restore

  apply    record the pre-grant tracefs root owner/mode (once) and remount
           with gid=warden,mode=0750; safe to run repeatedly.
  check    verify, as the current user, that the grant is active and tracefs
           is readable; exits non-zero with an actionable message otherwise.
  restore  remount the recorded pre-grant owner/mode and drop the state file.
EOF
}

require_tracefs() {
    [ ! -L "$TARGET" ] || die "$TARGET is a symlink; refusing to operate on symlinked tracefs path"
    [ -d "$TARGET" ] || die "$TARGET is missing; tracefs is not mounted (start sys-kernel-tracing.mount first)"
    fs="$(stat -f -c '%T' "$TARGET" 2>/dev/null || true)"
    [ "$fs" = "tracefs" ] || die "$TARGET is not a tracefs mount (fstype '${fs:-unknown}'); refusing to change it"
}

group_gid() {
    getent group "$GROUP" 2>/dev/null | cut -d: -f3
}

read_state() {
    [ -r "$STATE" ] || die "recorded grant state $STATE is unreadable"
    uid=""
    gid=""
    mode=""
    while IFS='=' read -r key value; do
        case "$key" in
            uid) uid="$value" ;;
            gid) gid="$value" ;;
            mode) mode="$value" ;;
        esac
    done <"$STATE"
    [ -n "$uid" ] && [ -n "$gid" ] && [ -n "$mode" ] \
        || die "recorded grant state $STATE is incomplete"
    case "$uid$gid" in
        *[!0-9]*) die "recorded grant state $STATE has a non-numeric uid/gid" ;;
    esac
    case "$mode" in
        *[!0-7]*) die "recorded grant state $STATE has a non-octal mode" ;;
    esac
}

apply_grant() {
    require_tracefs
    gid="$(group_gid)" || true
    [ -n "$gid" ] \
        || die "group '$GROUP' does not exist; run the installer or 'groupadd --system $GROUP' before starting Warden"

    [ ! -L "$STATE" ] || die "grant state path $STATE is a symlink; refusing to trust it"
    if [ ! -e "$STATE" ]; then
        uid="$(stat -c '%u' "$TARGET")"
        old_gid="$(stat -c '%g' "$TARGET")"
        old_mode="$(stat -c '%a' "$TARGET")"
        case "$uid$old_gid" in
            *[!0-9]*) die "could not read the pre-grant tracefs uid/gid; refusing to guess" ;;
        esac
        case "$old_mode" in
            *[!0-7]*) die "could not read the pre-grant tracefs mode; refusing to guess" ;;
        esac
        state_dir="$(dirname "$STATE")"
        [ ! -L "$state_dir" ] || die "grant state dir $state_dir is a symlink; refusing to write"
        tmp="$(umask 077 && mktemp "$state_dir/.warden-tracefs-grant.XXXXXX")"
        chmod 0600 "$tmp"
        printf 'uid=%s\ngid=%s\nmode=%s\n' "$uid" "$old_gid" "$old_mode" >"$tmp"
        mv -f "$tmp" "$STATE"
        say "recorded pre-grant tracefs root owner uid=$uid gid=$old_gid mode=$old_mode"
    fi

    "$MOUNT" -o "remount,gid=$gid,mode=0750" "$TARGET" \
        || die "remount of $TARGET with gid=$gid,mode=0750 failed"

    now_gid="$(stat -c '%g' "$TARGET")"
    now_mode="$(stat -c '%a' "$TARGET")"
    [ "$now_gid" = "$gid" ] \
        || die "grant verification failed: tracefs root gid is $now_gid, expected $gid"
    case "$now_mode" in
        750|0750) ;;
        *) die "grant verification failed: tracefs root mode is $now_mode, expected 750" ;;
    esac
    say "tracefs grant active: gid=$gid mode=$now_mode"
}

check_grant() {
    require_tracefs
    gid="$(group_gid)" || true
    [ -n "$gid" ] \
        || die "group '$GROUP' does not exist; the service account is missing (reinstall Warden)"

    now_gid="$(stat -c '%g' "$TARGET")"
    now_mode="$(stat -c '%a' "$TARGET")"
    [ "$now_gid" = "$gid" ] \
        || die "tracefs grant is not active: root gid is $now_gid, expected $gid. A remount may have reset it; run 'systemctl restart warden-tracefs.service' (or restart warden) and retry"
    case "$now_mode" in
        750|0750) ;;
        *) die "tracefs grant is not active: root mode is $now_mode, expected 750. A remount may have reset it; run 'systemctl restart warden-tracefs.service' (or restart warden) and retry" ;;
    esac
    [ -r "$TARGET" ] && [ -x "$TARGET" ] \
        || die "tracefs is not readable as $(id -un); the scoped group grant is missing or was reset by a remount"
    [ -r "$TARGET/events" ] && [ -x "$TARGET/events" ] \
        || die "tracefs events directory is not readable as $(id -un); the scoped group grant does not cover it"
    say "tracefs grant verified: gid=$gid mode=$now_mode (readable as $(id -un))"
}

restore_grant() {
    [ ! -L "$STATE" ] || die "grant state path $STATE is a symlink; refusing to trust it"
    [ ! -L "$(dirname "$STATE")" ] || die "grant state dir $(dirname "$STATE") is a symlink; refusing to trust it"
    [ ! -L "$TARGET" ] || die "$TARGET is a symlink; refusing to operate on symlinked tracefs path"
    if [ ! -e "$STATE" ]; then
        say "no recorded grant state; nothing to restore"
        return 0
    fi
    read_state

    if [ ! -d "$TARGET" ]; then
        rm -f "$STATE"
        say "$TARGET is gone; removed the stale grant state"
        return 0
    fi
    fs="$(stat -f -c '%T' "$TARGET" 2>/dev/null || true)"
    if [ "$fs" != "tracefs" ]; then
        say "$TARGET is no longer tracefs (fstype '${fs:-unknown}'); keeping $STATE for inspection"
        return 1
    fi

    "$MOUNT" -o "remount,uid=$uid,gid=$gid,mode=$mode" "$TARGET" \
        || die "restore remount of $TARGET failed; state kept at $STATE"

    now_uid="$(stat -c '%u' "$TARGET")"
    now_gid="$(stat -c '%g' "$TARGET")"
    now_mode="$(stat -c '%a' "$TARGET")"
    if [ "$now_uid" != "$uid" ] || [ "$now_gid" != "$gid" ] || [ "$now_mode" != "$mode" ]; then
        die "restore verification failed: root uid/gid/mode is $now_uid/$now_gid/$now_mode, expected $uid/$gid/$mode; state kept at $STATE"
    fi
    rm -f "$STATE"
    say "restored tracefs root owner uid=$uid gid=$gid mode=$mode"
}

case "${1:-}" in
    apply) apply_grant ;;
    check) check_grant ;;
    restore) restore_grant ;;
    --help|-h|'') usage; [ -n "${1:-}" ] || exit 2 ;;
    *) usage >&2; exit 2 ;;
esac
