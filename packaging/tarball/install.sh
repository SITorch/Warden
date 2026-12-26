#!/bin/sh
# Install the Warden portable tarball on an FHS host.
#
#   sudo ./install.sh [--prefix /usr/local]
#   sudo ./install.sh --uninstall
#
# Deliberately conservative:
#   * verifies SHA256SUMS and the qualified binary hash before writing anything;
#   * never enables or starts the service;
#   * never overwrites an existing /etc/warden/warden.toml (a .sample is written);
#   * --uninstall keeps policy and state.
set -eu

# build-tarball.sh replaces this marker with the SHA-256 of the qualified
# artifact. A copy that still carries the marker therefore refuses to install:
# fail closed beats installing bytes nobody vouched for.
EXPECTED_BINARY_SHA256="@WARDEN_BINARY_SHA256@"

PREFIX=/usr/local
UNINSTALL=0
VERIFY_ONLY=0

usage() {
    cat <<'EOF'
usage: install.sh [--prefix DIR] [--uninstall] [--verify-only]

  --prefix DIR   installation prefix (default /usr/local; /usr gives the
                 distribution layout)
  --uninstall    remove the binary, units, sysusers entry and docs; policy
                 under /etc/warden and state under /var/lib/warden are kept.
                 Pass the same --prefix used at install (default /usr/local).
  --verify-only  verify SHA256SUMS and the binary hash, then exit; needs no
                 root and writes nothing

The payload is checked before installation. These checks prove integrity, not
authenticity: SHA256SUMS travels inside the same unsigned tarball, so compare
the tarball's own SHA-256 with the value published on the release page first.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix)
            [ $# -ge 2 ] || { echo "error: --prefix needs a value" >&2; exit 2; }
            PREFIX=$2
            shift 2
            ;;
        --prefix=*)
            PREFIX=${1#*=}
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --verify-only)
            VERIFY_ONLY=1
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$PREFIX" in
    /) echo "error: refusing to install into /" >&2; exit 2 ;;
    *..*|*[[:space:]]*) echo "error: prefix must not contain '..' or whitespace: $PREFIX" >&2; exit 2 ;;
    /*) : ;;
    *) echo "error: prefix must be absolute: $PREFIX" >&2; exit 2 ;;
esac

SELF_DIR=$(cd "$(dirname "$0")" && pwd)

verify_payload() {
    [ -f "$SELF_DIR/SHA256SUMS" ] || {
        echo "error: SHA256SUMS is missing; refusing to install unverified files" >&2
        exit 1
    }
    ( cd "$SELF_DIR" && sha256sum -c --quiet --strict SHA256SUMS ) || {
        echo "error: payload checksum verification failed; refusing to install" >&2
        exit 1
    }
    got=$(sha256sum "$SELF_DIR/warden" | awk '{print $1}')
    [ "$got" = "$EXPECTED_BINARY_SHA256" ] || {
        echo "error: warden binary hash $got does not match the expected $EXPECTED_BINARY_SHA256" >&2
        exit 1
    }
}

if [ "$VERIFY_ONLY" -eq 1 ]; then
    verify_payload
    echo "payload verified: $EXPECTED_BINARY_SHA256"
    exit 0
fi

[ "$UNINSTALL" -eq 1 ] || verify_payload

[ "$(id -u)" -eq 0 ] || { echo "error: run as root (sudo $0 ...)" >&2; exit 1; }

SBINDIR="$PREFIX/sbin"
LIBEXECDIR="$PREFIX/libexec/warden"
DOCDIR="$PREFIX/share/doc/warden"
CONFDIR=/etc/warden
UNITDIR=/usr/lib/systemd/system
SYSUSERSDIR=/usr/lib/sysusers.d

daemon_reload() {
    [ -d /run/systemd/system ] || return 0
    systemctl daemon-reload >/dev/null 2>&1 || true
}

if [ "$UNINSTALL" -eq 1 ]; then
    daemon_reload
    if [ -d /run/systemd/system ]; then
        # L5-01: stop sockets before services in one transaction so a queued
        # connection cannot respawn a broker while files are being removed.
        systemctl stop warden.service warden-bpf.socket warden-priv.socket \
            warden-bpf.service warden-priv.service warden-tracefs.service \
            >/dev/null 2>&1 || true
        # L5-02: disable every shipped unit so no dangling symlink remains.
        systemctl disable warden.service warden-bpf.socket warden-priv.socket \
            warden-bpf.service warden-priv.service warden-tracefs.service \
            >/dev/null 2>&1 || true
    fi
    if [ -x "$LIBEXECDIR/warden-tracefs-grant" ]; then
        "$LIBEXECDIR/warden-tracefs-grant" restore >/dev/null 2>&1 || true
    fi
    if [ ! -e "$SBINDIR/warden" ]; then
        echo "warning: no binary at $SBINDIR/warden; --uninstall uses the same --prefix as the install (default /usr/local)" >&2
    fi
    rm -f "$SBINDIR/warden" \
          "$LIBEXECDIR/warden-tracefs-grant" \
          "$UNITDIR/warden.service" \
          "$UNITDIR/warden-tracefs.service" \
          "$UNITDIR/warden-deadman@.service" \
          "$UNITDIR/warden-bpf.service" \
          "$UNITDIR/warden-bpf.socket" \
          "$UNITDIR/warden-priv.service" \
          "$UNITDIR/warden-priv.socket" \
          "$SYSUSERSDIR/warden.conf" \
          "$DOCDIR/README.md" \
          "$DOCDIR/CHANGELOG.md" \
          "$DOCDIR/LICENSE" \
          "$DOCDIR/THIRD_PARTY_NOTICES.md" \
          "$DOCDIR/security/warden_coverage_matrix.md" \
          "$DOCDIR/security/warden_phase7_egress_enforcement.md" \
          "$DOCDIR/install.sh"
    rmdir "$LIBEXECDIR" 2>/dev/null || true
    rmdir "$DOCDIR/security" 2>/dev/null || true
    rmdir "$DOCDIR" 2>/dev/null || true
    daemon_reload
    echo "removed Warden. /etc/warden and /var/lib/warden were kept."
    exit 0
fi

getent group warden >/dev/null 2>&1 || groupadd --system warden
id -u warden >/dev/null 2>&1 || useradd --system --gid warden \
    --home-dir /var/lib/warden --no-create-home --shell /usr/sbin/nologin warden
# H-01: dedicated account for the optional responder broker, provisioned as a
# fallback for hosts without systemd-sysusers.
getent group warden-priv >/dev/null 2>&1 || groupadd --system warden-priv
id -u warden-priv >/dev/null 2>&1 || useradd --system --gid warden-priv \
    --home-dir /var/lib/warden-priv --no-create-home --shell /usr/sbin/nologin warden-priv

for d in "$CONFDIR" /var/lib/warden "$SBINDIR" "$LIBEXECDIR" "$DOCDIR" "$DOCDIR/security" "$UNITDIR" "$SYSUSERSDIR"; do
    if [ -L "$d" ]; then
        echo "error: refusing to install through symlinked directory $d" >&2
        exit 1
    fi
done
install -d -m 0755 "$SBINDIR" "$LIBEXECDIR" "$DOCDIR" "$DOCDIR/security"
install -d -m 0750 -o root -g warden "$CONFDIR"
install -d -m 0700 -o warden -g warden /var/lib/warden
install -m 0755 "$SELF_DIR/warden" "$SBINDIR/warden"
install -m 0755 "$SELF_DIR/libexec/warden-tracefs-grant" "$LIBEXECDIR/warden-tracefs-grant"

if [ -f "$CONFDIR/warden.toml" ]; then
    install -m 0640 -o root -g warden "$SELF_DIR/config/warden.toml" \
        "$CONFDIR/warden.toml.sample"
    echo "kept existing $CONFDIR/warden.toml (new sample: $CONFDIR/warden.toml.sample)"
else
    install -m 0640 -o root -g warden "$SELF_DIR/config/warden.toml" \
        "$CONFDIR/warden.toml"
fi

# The shipped units use the default /usr/local prefix. Rewrite only when the
# operator chose a different one (NSD-011: escape sed replacement metacharacters
# and install atomically via temporary file).
install -d -m 0755 "$UNITDIR" "$SYSUSERSDIR"
ESC_PREFIX=$(printf '%s' "$PREFIX" | sed -e 's/[\\&|]/\\&/g')
for unit in warden.service warden-tracefs.service warden-deadman@.service warden-bpf.service warden-bpf.socket warden-priv.service warden-priv.socket; do
    if [ "$PREFIX" = /usr/local ]; then
        install -m 0644 "$SELF_DIR/systemd/$unit" "$UNITDIR/$unit"
    else
        TMP_UNIT=$(mktemp "$UNITDIR/.${unit}.XXXXXX")
        sed "s|/usr/local|${ESC_PREFIX}|g" "$SELF_DIR/systemd/$unit" >"$TMP_UNIT"
        chmod 0644 "$TMP_UNIT"
        mv -f "$TMP_UNIT" "$UNITDIR/$unit"
    fi
done
install -m 0644 "$SELF_DIR/systemd/warden.sysusers" "$SYSUSERSDIR/warden.conf"

# L5-05: resolve numeric account ids once for the opt-in broker units and write
# atomically (same-directory tempfile + rename) as root:warden 0640.
if getent passwd warden >/dev/null 2>&1 && getent passwd warden-priv >/dev/null 2>&1; then
    CORE_UID=$(id -u warden)
    CORE_GID=$(getent group warden | cut -d: -f3)
    PRIV_UID=$(id -u warden-priv)
    PRIV_GID=$(getent group warden-priv | cut -d: -f3)
    BROKER_IDS_TMP=$(mktemp "$CONFDIR/.broker-ids.env.XXXXXX")
    printf 'WARDEN_BROKER_CORE_UID=%s\nWARDEN_BROKER_CORE_GID=%s\nWARDEN_PRIV_UID=%s\nWARDEN_PRIV_GID=%s\n' \
        "$CORE_UID" "$CORE_GID" "$PRIV_UID" "$PRIV_GID" >"$BROKER_IDS_TMP"
    chmod 0640 "$BROKER_IDS_TMP"
    chown root:warden "$BROKER_IDS_TMP"
    mv -f "$BROKER_IDS_TMP" "$CONFDIR/broker-ids.env"
fi

install -m 0644 "$SELF_DIR/README.md" "$DOCDIR/README.md"
install -m 0644 "$SELF_DIR/CHANGELOG.md" "$DOCDIR/CHANGELOG.md"
install -m 0644 "$SELF_DIR/LICENSE" "$DOCDIR/LICENSE"
install -m 0644 "$SELF_DIR/THIRD_PARTY_NOTICES.md" "$DOCDIR/THIRD_PARTY_NOTICES.md"
install -m 0644 "$SELF_DIR/docs/security/warden_coverage_matrix.md" \
    "$DOCDIR/security/warden_coverage_matrix.md"
install -m 0644 "$SELF_DIR/docs/security/warden_phase7_egress_enforcement.md" \
    "$DOCDIR/security/warden_phase7_egress_enforcement.md"
install -m 0644 "$SELF_DIR/install.sh" "$DOCDIR/install.sh"

daemon_reload
echo
echo "installed $("$SBINDIR/warden" --version)"
echo "the service is NOT enabled or started. next:"
echo "  \$EDITOR $CONFDIR/warden.toml"
echo "  systemctl enable --now warden"
