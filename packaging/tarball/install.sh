#!/bin/sh
# Install the Warden portable tarball on an FHS host.
#
#   sudo ./install.sh [--prefix /usr/local]
#   sudo ./install.sh --uninstall
#
# Deliberately conservative:
#   * never enables or starts the service;
#   * never overwrites an existing /etc/warden/warden.toml (a .sample is written);
#   * --uninstall keeps policy and state.
set -eu

PREFIX=/usr/local
UNINSTALL=0

usage() {
    cat <<'EOF'
usage: install.sh [--prefix DIR] [--uninstall]

  --prefix DIR   installation prefix (default /usr/local; /usr gives the
                 distribution layout)
  --uninstall    remove the binary, units, sysusers entry and docs; policy
                 under /etc/warden and state under /var/lib/warden are kept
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
    /*) : ;;
    *) echo "error: prefix must be absolute: $PREFIX" >&2; exit 2 ;;
esac

[ "$(id -u)" -eq 0 ] || { echo "error: run as root (sudo $0 ...)" >&2; exit 1; }

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
SBINDIR="$PREFIX/sbin"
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
        systemctl stop warden.service >/dev/null 2>&1 || true
        systemctl disable warden.service >/dev/null 2>&1 || true
    fi
    rm -f "$SBINDIR/warden" \
          "$UNITDIR/warden.service" \
          "$UNITDIR/warden-deadman@.service" \
          "$SYSUSERSDIR/warden.conf" \
          "$DOCDIR/README.md" \
          "$DOCDIR/CHANGELOG.md" \
          "$DOCDIR/LICENSE" \
          "$DOCDIR/THIRD_PARTY_NOTICES.md" \
          "$DOCDIR/security/warden_coverage_matrix.md" \
          "$DOCDIR/security/warden_phase7_egress_enforcement.md" \
          "$DOCDIR/install.sh"
    rmdir "$DOCDIR/security" 2>/dev/null || true
    rmdir "$DOCDIR" 2>/dev/null || true
    daemon_reload
    echo "removed Warden. /etc/warden and /var/lib/warden were kept."
    exit 0
fi

getent group warden >/dev/null 2>&1 || groupadd --system warden
id -u warden >/dev/null 2>&1 || useradd --system --gid warden \
    --home-dir /var/lib/warden --no-create-home --shell /usr/sbin/nologin warden

install -d -m 0755 "$SBINDIR" "$DOCDIR" "$DOCDIR/security"
install -d -m 0750 -o root -g warden "$CONFDIR"
install -d -m 0700 -o warden -g warden /var/lib/warden
install -m 0755 "$SELF_DIR/warden" "$SBINDIR/warden"

if [ -f "$CONFDIR/warden.toml" ]; then
    install -m 0640 -o root -g warden "$SELF_DIR/config/warden.toml" \
        "$CONFDIR/warden.toml.sample"
    echo "kept existing $CONFDIR/warden.toml (new sample: $CONFDIR/warden.toml.sample)"
else
    install -m 0640 -o root -g warden "$SELF_DIR/config/warden.toml" \
        "$CONFDIR/warden.toml"
fi

# The shipped units use the default /usr/local prefix. Rewrite only when the
# operator chose a different one.
install -d -m 0755 "$UNITDIR" "$SYSUSERSDIR"
for unit in warden.service warden-deadman@.service; do
    if [ "$PREFIX" = /usr/local ]; then
        install -m 0644 "$SELF_DIR/systemd/$unit" "$UNITDIR/$unit"
    else
        sed "s#/usr/local#${PREFIX}#g" "$SELF_DIR/systemd/$unit" >"$UNITDIR/$unit"
        chmod 0644 "$UNITDIR/$unit"
    fi
done
install -m 0644 "$SELF_DIR/systemd/warden.sysusers" "$SYSUSERSDIR/warden.conf"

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
