#!/usr/bin/env bash
# Self-test for the candidate package layout. Builds into a temporary
# directory, inspects the result, and deletes it. No root, no install.
#
#   ./packaging/test.sh
set -euo pipefail
# lib.sh sits next to this script; ShellCheck cannot resolve $0-relative paths.
# shellcheck disable=SC1091
. "$(dirname "$0")/lib.sh"

command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is required"
check_version
# Validate the qualified artifact without capturing its path; this script only
# tests the packages the build scripts produce.
resolve_binary >/dev/null

WORK=$(make_workdir)
trap 'rm -rf "$WORK"' EXIT
OUT="$WORK/out"
mkdir -p "$OUT"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

"$PKG_DIR/build-deb.sh" "$OUT" >/dev/null 2>&1 || fail "build-deb.sh"
env -u SOURCE_DATE_EPOCH "$PKG_DIR/build-tarball.sh" "$OUT" >/dev/null 2>&1 \
    || fail "build-tarball.sh"

DEB=$(find "$OUT" -maxdepth 1 -name '*.deb' -print -quit)
TARBALL=$(find "$OUT" -maxdepth 1 -name '*.tar.gz' -print -quit)
[ -n "$DEB" ] || fail "no .deb produced"
[ -n "$TARBALL" ] || fail "no tarball produced"

# 1. Version and architecture in the control file.
dpkg-deb -f "$DEB" Version | grep -qx '0.1.0~rc.14-1' || fail "deb version"
dpkg-deb -f "$DEB" Architecture | grep -qx 'amd64' || fail "deb architecture"

# 2. The payload binary is byte-identical to the qualified artifact.
dpkg-deb -x "$DEB" "$WORK/root"
dpkg-deb -e "$DEB" "$WORK/control"
GOT=$(sha256sum "$WORK/root/usr/sbin/warden" | awk '{print $1}')
[ "$GOT" = "$WARDEN_ARTIFACT_SHA256" ] || fail "deb payload hash $GOT"

# 3. Modes and FHS paths.
[ "$(stat -c %a "$WORK/root/etc/warden")" = "750" ] || fail "/etc/warden mode"
[ "$(stat -c %a "$WORK/root/etc/warden/warden.toml")" = "640" ] || fail "config mode"
grep -q '^ExecStart=/usr/sbin/warden ' \
    "$WORK/root/usr/lib/systemd/system/warden.service" || fail "unit ExecStart path"
grep -q '^ExecStartPre=/usr/libexec/warden/warden-tracefs-grant check$' \
    "$WORK/root/usr/lib/systemd/system/warden.service" || fail "unit ExecStartPre tracefs path"
grep -q '^ExecStart=/usr/libexec/warden/warden-tracefs-grant apply$' \
    "$WORK/root/usr/lib/systemd/system/warden-tracefs.service" || fail "tracefs unit ExecStart path"
[ -x "$WORK/root/usr/libexec/warden/warden-tracefs-grant" ] || fail "tracefs grant helper missing"
grep -q '^Documentation=file:/usr/share/doc/warden/README.md$' \
    "$WORK/root/usr/lib/systemd/system/warden.service" || fail "unit Documentation path"

# 3a. Broker/priv units, sockets and Documentation paths are rewritten for FHS
# packages; no staged unit may retain the make-install /usr/local prefix.
SYSTEMD_DIR="$WORK/root/usr/lib/systemd/system"
for unit in warden.service warden-tracefs.service warden-deadman@.service \
            warden-bpf.service warden-bpf.socket warden-priv.service warden-priv.socket; do
    [ -f "$SYSTEMD_DIR/$unit" ] || fail "packaged unit missing: $unit"
    if grep -Fq '/usr/local' "$SYSTEMD_DIR/$unit"; then
        fail "packaged unit retains /usr/local: $unit"
    fi
done
grep -Eq '^ExecStart=/usr/sbin/warden --broker --broker-socket /run/warden-bpf/bpf\.sock ' \
    "$SYSTEMD_DIR/warden-bpf.service" || fail "warden-bpf.service ExecStart path"
grep -Eq '^ExecStart=/usr/sbin/warden --priv-broker --priv-socket /run/warden-priv/priv\.sock ' \
    "$SYSTEMD_DIR/warden-priv.service" || fail "warden-priv.service ExecStart path"
grep -Fxq 'EnvironmentFile=/etc/warden/broker-ids.env' \
    "$SYSTEMD_DIR/warden-bpf.service" || fail "warden-bpf.service EnvironmentFile path"
grep -Fxq 'EnvironmentFile=/etc/warden/broker-ids.env' \
    "$SYSTEMD_DIR/warden-priv.service" || fail "warden-priv.service EnvironmentFile path"
grep -Fxq 'Sockets=warden-bpf.socket' \
    "$SYSTEMD_DIR/warden-bpf.service" || fail "warden-bpf.service Sockets directive"
grep -Fxq 'Sockets=warden-priv.socket' \
    "$SYSTEMD_DIR/warden-priv.service" || fail "warden-priv.service Sockets directive"
grep -Fxq 'ListenSequentialPacket=/run/warden-bpf/bpf.sock' \
    "$SYSTEMD_DIR/warden-bpf.socket" || fail "warden-bpf.socket listener path"
grep -Fxq 'ListenSequentialPacket=/run/warden-priv/priv.sock' \
    "$SYSTEMD_DIR/warden-priv.socket" || fail "warden-priv.socket listener path"
grep -Fxq 'SocketGroup=warden' "$SYSTEMD_DIR/warden-bpf.socket" \
    || fail "warden-bpf.socket group"
grep -Fxq 'SocketGroup=warden' "$SYSTEMD_DIR/warden-priv.socket" \
    || fail "warden-priv.socket group"
grep -Fxq 'SocketMode=0660' "$SYSTEMD_DIR/warden-bpf.socket" \
    || fail "warden-bpf.socket mode"
grep -Fxq 'SocketMode=0660' "$SYSTEMD_DIR/warden-priv.socket" \
    || fail "warden-priv.socket mode"
grep -Fq 'for unit in warden.service warden-tracefs.service warden-deadman@.service warden-bpf.service warden-bpf.socket warden-priv.service warden-priv.socket; do' \
    "$PKG_DIR/tarball/install.sh" || fail "tarball installer unit rewrite loop omits broker units"
grep -Fq 'sed "s|/usr/local|${ESC_PREFIX}|g"' "$PKG_DIR/tarball/install.sh" \
    || fail "tarball installer unit prefix rewrite"
grep -Fq "echo \"$WARDEN_ARTIFACT_SHA256  %{buildroot}/usr/sbin/warden\" | sha256sum -c -" \
    "$PKG_DIR/rpm/warden.spec" || fail "rpm spec %check artifact pin is stale"

# 3b. L5-01/L5-02: every teardown path stops activation sockets before broker
# services in one systemctl transaction and disables all six shipped units.
# Join backslash continuations after removing full-line comments so a commented
# example can never satisfy the assertion.
normalized() {
    awk '!/^[[:space:]]*#/' "$1" \
        | sed -e ':a' -e 'N' -e '$!ba' -e 's/\\\n[[:space:]]*/ /g' \
        | tr -s '[:blank:]' ' '
}

assert_teardown() {
    local label=$1 file=$2 text
    [ -f "$file" ] || fail "$label: teardown source missing"
    text=$(normalized "$file")
    grep -Fq 'systemctl stop warden.service warden-bpf.socket warden-priv.socket warden-bpf.service warden-priv.service warden-tracefs.service' <<<"$text" \
        || fail "$label: systemctl stop must stop sockets before services in one transaction"
    grep -Fq 'systemctl disable warden.service warden-bpf.socket warden-priv.socket warden-bpf.service warden-priv.service warden-tracefs.service' <<<"$text" \
        || fail "$label: systemctl disable must cover all six shipped units"
}

assert_teardown "deb prerm" "$WORK/control/prerm"
assert_teardown "rpm spec %preun" "$PKG_DIR/rpm/warden.spec"
assert_teardown "tarball install.sh" "$PKG_DIR/tarball/install.sh"
assert_teardown "Makefile uninstall" "$REPO_ROOT/Makefile"
assert_teardown "install_wizard.sh uninstall" "$REPO_ROOT/scripts/install_wizard.sh"
grep -Fq '/usr/lib/sysusers.d/warden.conf' "$REPO_ROOT/Makefile" \
    || fail "Makefile uninstall must remove the sysusers entry"

# 3c. L5-05: every non-wizard install path provisions warden-priv and writes the
# broker ids atomically with root:warden 0640 ownership and all four variables.
assert_priv_account() {
    local label=$1 file=$2 text
    [ -f "$file" ] || fail "$label: account setup source missing"
    text=$(normalized "$file")
    grep -Eq 'groupadd[[:space:]].*warden-priv' <<<"$text" \
        || fail "$label: missing warden-priv groupadd fallback"
    grep -Eq 'useradd[[:space:]].*warden-priv' <<<"$text" \
        || fail "$label: missing warden-priv useradd fallback"
}

assert_broker_ids() {
    local label=$1 file=$2 tmp_pat=$3 move_pat=$4 text var
    [ -f "$file" ] || fail "$label: broker ids source missing"
    text=$(normalized "$file")
    for var in WARDEN_BROKER_CORE_UID WARDEN_BROKER_CORE_GID WARDEN_PRIV_UID WARDEN_PRIV_GID; do
        grep -Fq "$var" <<<"$text" \
            || fail "$label: broker-ids.env omits $var"
    done
    grep -Fq "mktemp $tmp_pat" <<<"$text" \
        || fail "$label: broker ids must use a same-directory mktemp"
    grep -Fq 'chmod 0640' <<<"$text" \
        || fail "$label: broker-ids.env must be chmod 0640"
    grep -Fq 'chown root:warden' <<<"$text" \
        || fail "$label: broker-ids.env must be root:warden"
    grep -Fq "mv -f $move_pat" <<<"$text" \
        || fail "$label: broker-ids.env must be installed by atomic rename"
}

assert_priv_account "deb postinst" "$WORK/control/postinst"
assert_broker_ids "deb postinst" "$WORK/control/postinst" \
    '/etc/warden/.broker-ids.env.XXXXXX' \
    '"$BROKER_IDS_TMP" /etc/warden/broker-ids.env'

assert_priv_account "rpm spec" "$PKG_DIR/rpm/warden.spec"
assert_broker_ids "rpm spec" "$PKG_DIR/rpm/warden.spec" \
    '/etc/warden/.broker-ids.env.XXXXXX' \
    '"$BROKER_IDS_TMP" /etc/warden/broker-ids.env'

assert_priv_account "tarball install.sh" "$PKG_DIR/tarball/install.sh"
grep -Fq 'CONFDIR=/etc/warden' "$PKG_DIR/tarball/install.sh" \
    || fail "tarball install.sh CONFDIR"
assert_broker_ids "tarball install.sh" "$PKG_DIR/tarball/install.sh" \
    '"$CONFDIR/.broker-ids.env.XXXXXX"' \
    '"$BROKER_IDS_TMP" "$CONFDIR/broker-ids.env"'

assert_priv_account "Makefile install" "$REPO_ROOT/Makefile"
grep -Eq '^CONFDIR[[:blank:]]*:=[[:blank:]]*/etc/warden$' "$REPO_ROOT/Makefile" \
    || fail "Makefile CONFDIR"
assert_broker_ids "Makefile install" "$REPO_ROOT/Makefile" \
    '$(CONFDIR)/.broker-ids.env.XXXXXX' \
    '"$$tmp" $(CONFDIR)/broker-ids.env'

# The wizard is the existing reference path and must keep all four ids.
wizard_text=$(normalized "$REPO_ROOT/scripts/install_wizard.sh")
for var in WARDEN_BROKER_CORE_UID WARDEN_BROKER_CORE_GID WARDEN_PRIV_UID WARDEN_PRIV_GID; do
    printf '%s\n' "$wizard_text" | grep -Fq "$var" \
        || fail "install_wizard.sh: broker ids omit $var"
done
grep -Fq 'TARGET_BROKER_IDS="$CONFIG_DIR/broker-ids.env"' "$REPO_ROOT/scripts/install_wizard.sh" \
    || fail "install_wizard.sh: broker-ids.env target"

# 4. The maintainer script must not enable or start the service.
if grep -vE '^[[:space:]]*(echo|#)' "$PKG_DIR/debian/postinst" \
    | grep -qE 'systemctl[[:space:]]+(enable|start)'; then
    fail "postinst enables or starts the service"
fi
grep -q 'try-restart' "$PKG_DIR/debian/postinst" || fail "upgrade restart hook missing"

# 5. Tarball checksums and installer.
tar xzf "$TARBALL" -C "$WORK"
DIR=$(basename "$TARBALL" .tar.gz)
(
    cd "$WORK/$DIR"
    sha256sum -c SHA256SUMS >/dev/null
) || fail "tarball SHA256SUMS"
[ -x "$WORK/$DIR/install.sh" ] || fail "tarball install.sh missing"
[ -x "$WORK/$DIR/libexec/warden-tracefs-grant" ] || fail "tarball tracefs grant helper missing"
[ -f "$WORK/$DIR/systemd/warden-tracefs.service" ] || fail "tarball warden-tracefs.service missing"
[ "$(sha256sum "$WORK/$DIR/warden" | awk '{print $1}')" = "$WARDEN_ARTIFACT_SHA256" ] \
    || fail "tarball payload hash"
[ "$(stat -c '%Y' "$WORK/$DIR/warden")" = "1798502400" ] \
    || fail "tarball member mtime is not the fixed SOURCE_DATE_EPOCH=1798502400"

# 5a. Rebuilding the tarball from the same tree is byte-identical, and the root
# easy installer pins exactly that tarball SHA-256.
OUT2="$WORK/out2"
mkdir -p "$OUT2"
env -u SOURCE_DATE_EPOCH "$PKG_DIR/build-tarball.sh" "$OUT2" >/dev/null 2>&1 \
    || fail "second build-tarball.sh"
TARBALL2=$(find "$OUT2" -maxdepth 1 -name '*.tar.gz' -print -quit)
[ -n "$TARBALL2" ] || fail "no tarball produced on rebuild"
TARBALL_SHA=$(sha256sum "$TARBALL" | awk '{print $1}')
TARBALL_SHA2=$(sha256sum "$TARBALL2" | awk '{print $1}')
[ "$TARBALL_SHA" = "$TARBALL_SHA2" ] \
    || fail "tarball rebuild is not byte-identical: $TARBALL_SHA != $TARBALL_SHA2"
ROOT_INSTALLER="$REPO_ROOT/install.sh"
[ -x "$ROOT_INSTALLER" ] || fail "root easy installer missing: install.sh"
if grep -Fq '@WARDEN_TARBALL_SHA256@' "$ROOT_INSTALLER"; then
    fail "root install.sh still carries the tarball SHA-256 placeholder"
fi
PIN=$(sed -n 's/^PINNED_TARBALL_SHA256="\([0-9a-f]\{64\}\)"$/\1/p' "$ROOT_INSTALLER")
[ -n "$PIN" ] || fail "root install.sh PINNED_TARBALL_SHA256 is missing or malformed"
[ "$PIN" = "$TARBALL_SHA" ] \
    || fail "root install.sh pin $PIN != built tarball SHA-256 $TARBALL_SHA"
"$ROOT_INSTALLER" --version >"$WORK/root-version.txt" 2>&1 \
    || fail "root install.sh --version"
grep -Fqx "tarball-sha256 $PIN" "$WORK/root-version.txt" \
    || fail "root install.sh --version does not report its pin"

# 6. The installer verifies the payload itself and refuses tampering.
if grep -q '@WARDEN_BINARY_SHA256@' "$WORK/$DIR/install.sh"; then
    fail "installer hash placeholder was not substituted"
fi
"$WORK/$DIR/install.sh" --verify-only >/dev/null || fail "install.sh --verify-only"
rm -rf "$WORK/tamper"
cp -a "$WORK/$DIR" "$WORK/tamper"
printf '\ntampered\n' >>"$WORK/tamper/README.md"
if "$WORK/tamper/install.sh" --verify-only >/dev/null 2>&1; then
    fail "installer accepted a tampered payload"
fi

echo "packaging self-test: PASS"
echo "  deb     $(basename "$DEB")"
echo "  tarball $(basename "$TARBALL")"
