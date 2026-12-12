#!/usr/bin/env bash
# Build the candidate RPM from the verified portable artifact.
#
#   ./packaging/build-rpm.sh [OUTPUT_DIR]
#
# Requires rpmbuild (package `rpm-build` on RHEL/Fedora/Rocky, `rpm` on Debian).
# The spec disables strip/build-id and verifies the staged binary hash in
# %check, so the RPM payload byte-matches the qualified artifact.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

OUT=${1:-$REPO_ROOT/dist}
check_version
BIN=$(resolve_binary)
command -v rpmbuild >/dev/null 2>&1 || die "rpmbuild not found; install rpm-build"

mkdir -p "$OUT"
WORK=$(make_workdir)
trap 'rm -rf "$WORK"' EXIT

TOP="$WORK/rpmbuild"
mkdir -p "$TOP"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
stage_tree "$TOP/SOURCES/root" "$BIN"
# `cp -a` in %install needs read/execute on every parent; the build user owns
# the whole temporary tree already.
install -m 0644 "$PKG_DIR/rpm/warden.spec" "$TOP/SPECS/warden.spec"

rpmbuild -bb \
    --define "_topdir $TOP" \
    --define "_build_id_links none" \
    --define "debug_package %{nil}" \
    "$TOP/SPECS/warden.spec"

RPM=$(find "$TOP/RPMS" -type f -name '*.rpm' -print -quit)
[ -n "$RPM" ] || die "rpmbuild produced no RPM"
cp -p "$RPM" "$OUT/"
log "built $OUT/$(basename "$RPM")"
sha256sum "$OUT/$(basename "$RPM")"
