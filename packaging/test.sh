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
"$PKG_DIR/build-tarball.sh" "$OUT" >/dev/null 2>&1 || fail "build-tarball.sh"

DEB=$(find "$OUT" -maxdepth 1 -name '*.deb' -print -quit)
TARBALL=$(find "$OUT" -maxdepth 1 -name '*.tar.gz' -print -quit)
[ -n "$DEB" ] || fail "no .deb produced"
[ -n "$TARBALL" ] || fail "no tarball produced"

# 1. Version and architecture in the control file.
dpkg-deb -f "$DEB" Version | grep -qx '0.1.0~rc.11-1' || fail "deb version"
dpkg-deb -f "$DEB" Architecture | grep -qx 'amd64' || fail "deb architecture"

# 2. The payload binary is byte-identical to the qualified artifact.
dpkg-deb -x "$DEB" "$WORK/root"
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
