#!/usr/bin/env bash
# Build the portable tarball from the verified artifact.
#
#   ./packaging/build-tarball.sh [OUTPUT_DIR]
#
# Reproducible by construction: sorted member order, root:root ownership,
# a fixed mtime from SOURCE_DATE_EPOCH (default: 1798502400 =
# 2026-12-29T00:00:00Z, the rc.14 candidate epoch, so the tarball SHA-256 is
# stable across rebuilds) and `gzip -9n` so the archive carries no timestamp.
set -euo pipefail
# A fixed umask keeps generated helper files (SHA256SUMS) at a stable mode,
# so the tarball SHA-256 does not depend on the caller's umask.
umask 0022
# lib.sh sits next to this script; ShellCheck cannot resolve $0-relative paths.
# shellcheck disable=SC1091
. "$(dirname "$0")/lib.sh"

OUT=${1:-$REPO_ROOT/dist}
check_version
BIN=$(resolve_binary)
mkdir -p "$OUT"

NAME="warden-${WARDEN_VERSION}-linux-x86_64"
WORK=$(make_workdir)
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/$NAME"

install -d -m 0755 "$STAGE"/{libexec,systemd,config,docs/security}
install -m 0755 "$BIN" "$STAGE/warden"
install -m 0755 "$REPO_ROOT/scripts/warden-tracefs-grant.sh" "$STAGE/libexec/warden-tracefs-grant"
install -m 0644 "$REPO_ROOT/systemd/warden.service" "$STAGE/systemd/warden.service"
install -m 0644 "$REPO_ROOT/systemd/warden-tracefs.service" \
    "$STAGE/systemd/warden-tracefs.service"
install -m 0644 "$REPO_ROOT/systemd/warden-deadman@.service" \
    "$STAGE/systemd/warden-deadman@.service"
install -m 0644 "$REPO_ROOT/systemd/warden-bpf.service" \
    "$STAGE/systemd/warden-bpf.service"
install -m 0644 "$REPO_ROOT/systemd/warden-bpf.socket" \
    "$STAGE/systemd/warden-bpf.socket"
install -m 0644 "$REPO_ROOT/systemd/warden-priv.service" \
    "$STAGE/systemd/warden-priv.service"
install -m 0644 "$REPO_ROOT/systemd/warden-priv.socket" \
    "$STAGE/systemd/warden-priv.socket"
install -m 0644 "$REPO_ROOT/systemd/warden.sysusers" "$STAGE/systemd/warden.sysusers"
install -m 0644 "$REPO_ROOT/config/warden.toml" "$STAGE/config/warden.toml"
install -m 0644 "$REPO_ROOT/README.md" "$STAGE/README.md"
install -m 0644 "$REPO_ROOT/CHANGELOG.md" "$STAGE/CHANGELOG.md"
install -m 0644 "$REPO_ROOT/LICENSE" "$STAGE/LICENSE"
install -m 0644 "$REPO_ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/THIRD_PARTY_NOTICES.md"
install -m 0644 "$REPO_ROOT/docs/security/warden_coverage_matrix.md" \
    "$STAGE/docs/security/warden_coverage_matrix.md"
install -m 0644 "$REPO_ROOT/docs/security/warden_phase7_egress_enforcement.md" \
    "$STAGE/docs/security/warden_phase7_egress_enforcement.md"
install -m 0755 "$PKG_DIR/tarball/install.sh" "$STAGE/install.sh"
# Bake the qualified binary hash into the installer so it can refuse a payload
# whose SHA256SUMS was tampered with alongside the binary.
sed -i "s|@WARDEN_BINARY_SHA256@|$WARDEN_ARTIFACT_SHA256|g" "$STAGE/install.sh"
if grep -q '@WARDEN_BINARY_SHA256@' "$STAGE/install.sh"; then
    die "installer hash placeholder was not substituted"
fi

# Normalise modes: `install -d` creates parents with 0777 & ~umask.
find "$STAGE" -type d -exec chmod 0755 {} +
find "$STAGE" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGE/warden" "$STAGE/install.sh" "$STAGE/libexec/warden-tracefs-grant"

(
    cd "$STAGE"
    find . -type f ! -name 'SHA256SUMS*' -print0 \
        | sort -z \
        | xargs -0 sha256sum \
        | sed 's|  \./|  |' >SHA256SUMS.new
    mv SHA256SUMS.new SHA256SUMS
    chmod 0644 SHA256SUMS
)

EPOCH=${SOURCE_DATE_EPOCH:-1798502400}
case "$EPOCH" in
    ''|*[!0-9]*) die "SOURCE_DATE_EPOCH must be a Unix timestamp, got '$EPOCH'" ;;
esac

TARBALL="$OUT/$NAME.tar.gz"
tar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@$EPOCH" -C "$WORK" -cf - "$NAME" \
    | gzip -9n >"$TARBALL"

log "built $TARBALL"
sha256sum "$TARBALL"
