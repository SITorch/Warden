#!/usr/bin/env bash
# Build the candidate Debian package from the verified portable artifact.
#
#   ./packaging/build-deb.sh [OUTPUT_DIR]
#
# Requires dpkg-deb only. Runs as an ordinary user; the archive records
# root:root and the maintainer script fixes root:warden at install time.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

OUT=${1:-$REPO_ROOT/dist}
check_version
BIN=$(resolve_binary)
mkdir -p "$OUT"

DEB_VERSION="${WARDEN_VERSION/-/\~}-1"   # 0.1.0-rc.13 -> 0.1.0~rc.13-1
ARCH=amd64

WORK=$(make_workdir)
trap 'rm -rf "$WORK"' EXIT
ROOT="$WORK/root"
stage_tree "$ROOT" "$BIN"

# Debian-only documentation.
install -m 0644 "$PKG_DIR/debian/copyright" "$ROOT/usr/share/doc/warden/copyright"
install -d -m 0755 "$ROOT/usr/share/doc/warden"
gzip -9n -c "$PKG_DIR/debian/changelog" >"$WORK/changelog.Debian.gz"
install -m 0644 "$WORK/changelog.Debian.gz" "$ROOT/usr/share/doc/warden/changelog.Debian.gz"

install -d -m 0755 "$ROOT/DEBIAN"
INSTALLED_SIZE=$(du -sk --exclude=DEBIAN "$ROOT" | awk '{print $1}')
sed -e "s/@VERSION@/$DEB_VERSION/" \
    -e "s/@ARCH@/$ARCH/" \
    -e "s/@INSTALLED_SIZE@/$INSTALLED_SIZE/" \
    "$PKG_DIR/debian/control.in" >"$ROOT/DEBIAN/control"

install -m 0644 "$PKG_DIR/debian/conffiles" "$ROOT/DEBIAN/conffiles"
install -m 0755 "$PKG_DIR/debian/postinst" "$ROOT/DEBIAN/postinst"
install -m 0755 "$PKG_DIR/debian/prerm" "$ROOT/DEBIAN/prerm"
install -m 0755 "$PKG_DIR/debian/postrm" "$ROOT/DEBIAN/postrm"

(
    cd "$ROOT"
    find . -type f ! -path './DEBIAN/*' -print0 \
        | sort -z \
        | xargs -0 md5sum \
        | sed 's|  \./|  |' >"$ROOT/DEBIAN/md5sums"
)

DEB="$OUT/warden_${DEB_VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$DEB" >/dev/null
log "built $DEB"
sha256sum "$DEB"
