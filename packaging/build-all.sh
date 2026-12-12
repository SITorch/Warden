#!/usr/bin/env bash
# Build every candidate package this host can build.
#
#   ./packaging/build-all.sh [OUTPUT_DIR]
#
# The .rpm step is skipped with a clear message when rpmbuild is absent; the
# .deb can be built on any Debian/Ubuntu host with dpkg-deb. Nothing here needs
# root, network access, or a compiler.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

OUT=${1:-$REPO_ROOT/dist}
check_version
BIN=$(resolve_binary)
export WARDEN_BINARY="$BIN"
mkdir -p "$OUT"

"$PKG_DIR/build-deb.sh" "$OUT"
"$PKG_DIR/build-tarball.sh" "$OUT"
if command -v rpmbuild >/dev/null 2>&1; then
    "$PKG_DIR/build-rpm.sh" "$OUT"
else
    log "rpmbuild not found: .rpm NOT built on this host"
    log "  build it where rpm-build is installed, with the same binary:"
    log "  ./packaging/build-rpm.sh $OUT"
fi

(
    cd "$OUT"
    find . -maxdepth 1 -type f \
        \( -name 'warden_*.deb' -o -name 'warden-*.rpm' -o -name 'warden-*.tar.gz' \) \
        -print0 \
        | sort -z \
        | xargs -0 -r sha256sum \
        | sed 's|  \./|  |' >SHA256SUMS
)

COMMIT=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)
cat >"$OUT/PROVENANCE.txt" <<EOF
Warden candidate packages
=========================

version          $WARDEN_VERSION
artifact sha256  $WARDEN_ARTIFACT_SHA256
object sha256    $WARDEN_OBJECT_SHA256
object fnv-1a    $WARDEN_OBJECT_FNV
source commit    $COMMIT
built (UTC)      $(date -u +%Y-%m-%dT%H:%M:%SZ)
binary           $BIN

These are release-candidate packages. They are not a public release.
Production status is NOT QUALIFIED: the kernel matrix is partial (6 of 7 rows)
and no soak has been run. The service is not enabled or started by any package.
EOF

log "output: $OUT"
cat "$OUT/SHA256SUMS"
