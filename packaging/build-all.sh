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

# R38-T3-09: Stage current-run artifacts in a fresh temp dir before moving into $OUT
# so an unverified run never relabels pre-existing verified artifacts in $OUT.
RUN_STAGE=$(mktemp -d "${OUT}/.build-all-stage.XXXXXX")
trap 'rm -rf "$RUN_STAGE"' EXIT

"$PKG_DIR/build-deb.sh" "$RUN_STAGE"
"$PKG_DIR/build-tarball.sh" "$RUN_STAGE"
if command -v rpmbuild >/dev/null 2>&1; then
    "$PKG_DIR/build-rpm.sh" "$RUN_STAGE"
else
    log "rpmbuild not found: .rpm NOT built on this host"
    log "  build it where rpm-build is installed, with the same binary:"
    log "  ./packaging/build-rpm.sh $OUT"
fi

# R34-T3-01: Record the ACTUAL binary SHA-256 and mark unverified builds
# explicitly in both artifact filenames and PROVENANCE.txt so an unverified
# build can never masquerade as a qualified release artifact.
ACTUAL_SHA=$(sha256sum "$BIN" | awk '{print $1}')
if [ "$ACTUAL_SHA" = "$WARDEN_ARTIFACT_SHA256" ]; then
    VERIFICATION_STATUS="VERIFIED"
else
    VERIFICATION_STATUS="UNVERIFIED (expected $WARDEN_ARTIFACT_SHA256)"
    for pkg in "$RUN_STAGE"/warden_*.deb "$RUN_STAGE"/warden-*.rpm "$RUN_STAGE"/warden-*.tar.gz; do
        [ -f "$pkg" ] || continue
        case "$pkg" in
            *-unverified.deb|*-unverified.rpm|*-unverified.tar.gz) continue ;;
            *.tar.gz) mv -f "$pkg" "${pkg%.tar.gz}-unverified.tar.gz" ;;
            *.deb) mv -f "$pkg" "${pkg%.deb}-unverified.deb" ;;
            *.rpm) mv -f "$pkg" "${pkg%.rpm}-unverified.rpm" ;;
        esac
    done
fi
for pkg in "$RUN_STAGE"/warden_*.deb "$RUN_STAGE"/warden-*.rpm "$RUN_STAGE"/warden-*.tar.gz; do
    [ -f "$pkg" ] || continue
    mv -f "$pkg" "$OUT/"
done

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
verification     $VERIFICATION_STATUS
artifact sha256  $ACTUAL_SHA
object sha256    $WARDEN_OBJECT_SHA256
object fnv-1a    $WARDEN_OBJECT_FNV
source commit    $COMMIT
built (UTC)      $(date -u +%Y-%m-%dT%H:%M:%SZ)
binary           $BIN

These are release-candidate packages. They are not a public release.
Production status is NOT QUALIFIED: the Release Candidate 14 candidate has
not been requalified; the full five-kernel guest matrix PASSed 5/5 on the
rebuilt artifact/object (1,260 PASS / 0 FAIL / 0 BLOCKED;
evidence/rc14-kernel-matrix-rebuilt/), while standalone egress/kill matrices,
bare-host, clean-host and soak remain NOT_RUN. Historical rc.10 matrix/soak
evidence applies only to the rc.10 artifact/object.
The service is not enabled or started by any package.
EOF

log "output: $OUT"
cat "$OUT/SHA256SUMS"
