#!/usr/bin/env bash
# Shared helpers for the Warden candidate package builds.
#
# The scripts in this directory wrap the already-built release artifact. They
# never compile Warden, never touch the network, and never install anything on
# the machine that runs them: they only assemble staging trees and archives.
#
# FHS layout used by every package:
#   /usr/sbin/warden
#   /usr/libexec/warden/warden-tracefs-grant
#   /etc/warden/warden.toml              (preserved policy)
#   /usr/lib/systemd/system/warden.service
#   /usr/lib/systemd/system/warden-tracefs.service
#   /usr/lib/systemd/system/warden-deadman@.service
#   /usr/lib/systemd/system/warden-bpf.service
#   /usr/lib/systemd/system/warden-bpf.socket
#   /usr/lib/systemd/system/warden-priv.service
#   /usr/lib/systemd/system/warden-priv.socket
#   /usr/lib/sysusers.d/warden.conf
#   /usr/share/doc/warden/
#
# The source units in systemd/ are written for `make install` (PREFIX=/usr/local).
# Packages patch /usr/local -> /usr at assembly time; the repository copies are
# left untouched so the existing install path and its tests keep their contract.

set -euo pipefail

PKG_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$PKG_DIR/.." && pwd)
# shellcheck source=artifact.env
. "$PKG_DIR/artifact.env"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*" >&2; }

# Version declared in Cargo.toml. artifact.env is the packaging authority, but a
# mismatch means the tree moved on and the package would carry a stale identity.
cargo_version() {
    awk -F'"' '/^version = / { print $2; exit }' "$REPO_ROOT/Cargo.toml"
}

check_version() {
    local have
    have=$(cargo_version)
    [ "$have" = "$WARDEN_VERSION" ] || die \
        "Cargo.toml version '$have' != packaging/artifact.env '$WARDEN_VERSION'"
}

# Resolve the binary to package and refuse anything that is not the pinned
# candidate artifact. WARDEN_BINARY may point at a copy; the hash check is what
# matters.
resolve_binary() {
    local bin=${WARDEN_BINARY:-$REPO_ROOT/target/release/warden}
    [ -f "$bin" ] || die "binary not found: $bin (set WARDEN_BINARY=...)"
    [ -x "$bin" ] || die "binary is not executable: $bin"

    local sha
    sha=$(sha256sum "$bin" | awk '{print $1}')
    if [ "$sha" != "$WARDEN_ARTIFACT_SHA256" ]; then
        if [ "${WARDEN_ALLOW_UNVERIFIED:-0}" = "1" ]; then
            log "WARNING: packaging an UNVERIFIED binary"
            log "  expected $WARDEN_ARTIFACT_SHA256"
            log "  actual   $sha"
            log "  this package must not be published"
        else
            die "binary is not the pinned RC.11 candidate artifact
  expected $WARDEN_ARTIFACT_SHA256
  actual   $sha
Set WARDEN_ALLOW_UNVERIFIED=1 only for a deliberately unqualified build."
        fi
    fi

    # The binary's own --version must agree too; a hash match already proves it,
    # but this catches a broken wrapper or a partially copied file.
    local reported
    reported=$("$bin" --version 2>/dev/null || true)
    case "$reported" in
        "warden $WARDEN_VERSION "*) : ;;
        *) die "unexpected --version output: '$reported'" ;;
    esac

    printf '%s\n' "$bin"
}

# Rewrite the /usr/local paths baked into the `make install` units.
patch_unit() {
    local src=$1 dst=$2
    install -d -m 0755 "$(dirname "$dst")"
    sed \
        -e 's#/usr/local/sbin/warden#/usr/sbin/warden#g' \
        -e 's#/usr/local/libexec/warden/warden-tracefs-grant#/usr/libexec/warden/warden-tracefs-grant#g' \
        -e 's#/usr/local/share/doc/warden#/usr/share/doc/warden#g' \
        "$src" >"$dst"
    chmod 0644 "$dst"
}

# Assemble a complete FHS staging tree at $1 from the verified binary $2.
stage_tree() {
    local dest=$1 bin=$2

    rm -rf "$dest"
    install -d -m 0755 "$dest"

    install -D -m 0755 "$bin" "$dest/usr/sbin/warden"
    install -D -m 0755 "$REPO_ROOT/scripts/warden-tracefs-grant.sh" \
        "$dest/usr/libexec/warden/warden-tracefs-grant"
    install -D -m 0640 "$REPO_ROOT/config/warden.toml" "$dest/etc/warden/warden.toml"

    patch_unit "$REPO_ROOT/systemd/warden.service" \
        "$dest/usr/lib/systemd/system/warden.service"
    patch_unit "$REPO_ROOT/systemd/warden-bpf.service" \
        "$dest/usr/lib/systemd/system/warden-bpf.service"
    patch_unit "$REPO_ROOT/systemd/warden-bpf.socket" \
        "$dest/usr/lib/systemd/system/warden-bpf.socket"
    patch_unit "$REPO_ROOT/systemd/warden-priv.service" \
        "$dest/usr/lib/systemd/system/warden-priv.service"
    patch_unit "$REPO_ROOT/systemd/warden-priv.socket" \
        "$dest/usr/lib/systemd/system/warden-priv.socket"
    patch_unit "$REPO_ROOT/systemd/warden-tracefs.service" \
        "$dest/usr/lib/systemd/system/warden-tracefs.service"
    patch_unit "$REPO_ROOT/systemd/warden-deadman@.service" \
        "$dest/usr/lib/systemd/system/warden-deadman@.service"
    install -D -m 0644 "$REPO_ROOT/systemd/warden.sysusers" \
        "$dest/usr/lib/sysusers.d/warden.conf"

    install -D -m 0644 "$REPO_ROOT/README.md" "$dest/usr/share/doc/warden/README.md"
    install -D -m 0644 "$REPO_ROOT/CHANGELOG.md" "$dest/usr/share/doc/warden/CHANGELOG.md"
    install -D -m 0644 "$REPO_ROOT/LICENSE" "$dest/usr/share/doc/warden/LICENSE"
    install -D -m 0644 "$REPO_ROOT/THIRD_PARTY_NOTICES.md" \
        "$dest/usr/share/doc/warden/THIRD_PARTY_NOTICES.md"
    install -D -m 0644 "$REPO_ROOT/docs/security/warden_coverage_matrix.md" \
        "$dest/usr/share/doc/warden/security/warden_coverage_matrix.md"
    install -D -m 0644 "$REPO_ROOT/docs/security/warden_phase7_egress_enforcement.md" \
        "$dest/usr/share/doc/warden/security/warden_phase7_egress_enforcement.md"
    # A pristine copy for operators who want to diff their policy against the
    # shipped defaults. /etc/warden/warden.toml itself is a conffile.
    install -D -m 0644 "$REPO_ROOT/config/warden.toml" \
        "$dest/usr/share/doc/warden/examples/warden.toml"

    # `install -D` creates missing parents with 0777 & ~umask, so an ordinary
    # user's umask leaks 0775 directories into the archive. Normalise every
    # directory, then apply the one non-default mode the policy needs.
    find "$dest" -type d -exec chmod 0755 {} +
    chmod 0750 "$dest/etc/warden"
}

# True when the shell verb is an uninstall/removal, not an upgrade.
is_removal() {
    [ "${1:-}" = "0" ] || [ "${1:-}" = "remove" ]
}

make_workdir() {
    mktemp -d "${TMPDIR:-/tmp}/warden-pkg.XXXXXX"
}
