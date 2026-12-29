#!/bin/sh
# Install the Warden portable tarball on an FHS host.
#
#   sudo ./install.sh [--prefix /usr/local]
#   sudo ./install.sh --config /path/to/warden.toml [--replace-config]
#   sudo ./install.sh --uninstall
#
# Deliberately conservative:
#   * verifies SHA256SUMS and the qualified binary hash before writing anything;
#   * validates a supplied configuration with the verified payload binary;
#   * writes configuration atomically, preserves an existing policy by default,
#     and makes a verified backup before any explicit replacement;
#   * never enables or starts the service;
#   * --uninstall keeps policy and state.
set -eu

# build-tarball.sh replaces this marker with the SHA-256 of the qualified
# artifact. A copy that still carries the marker therefore refuses to install:
# fail closed beats installing bytes nobody vouched for.
EXPECTED_BINARY_SHA256="@WARDEN_BINARY_SHA256@"

PREFIX=/usr/local
UNINSTALL=0
VERIFY_ONLY=0
CONFIG_SRC=""
REPLACE_CONFIG=0
TEST_MODE=0
CONFDIR=/etc/warden
UNITDIR=/usr/lib/systemd/system
SYSUSERSDIR=/usr/lib/sysusers.d
STATEDIR=/var/lib/warden
DOCDIR=""

usage() {
    cat <<'USAGE'
usage: install.sh [options]

  --prefix DIR          installation prefix (default /usr/local; /usr gives
                        the distribution layout)
  --config FILE         install this validated configuration instead of the
                        shipped default; use '-' is not accepted (pass a file)
  --replace-config      overwrite an existing /etc/warden/warden.toml only
                        after verifying and atomically storing a backup
  --uninstall           remove the binary, units, sysusers entry, broker ids
                        and docs; policy under /etc/warden and state under
                        /var/lib/warden are kept. Pass the same --prefix used
                        at install (default /usr/local).
  --verify-only         verify SHA256SUMS and the binary hash, then exit; needs
                        no root and writes nothing
  --test-mode           unprivileged CI/test mode: all target directories must
                        resolve under /tmp; no accounts, service or daemon
                        reload are touched (never use on a real host)
  --config-dir DIR      override /etc/warden (test-mode only)
  --unit-dir DIR        override /usr/lib/systemd/system (test-mode only)
  --sysusers-dir DIR    override /usr/lib/sysusers.d (test-mode only)
  --state-dir DIR       override /var/lib/warden (test-mode only)
  --doc-dir DIR         override PREFIX/share/doc/warden (test-mode only)

The payload is checked before installation. These checks prove integrity, not
authenticity: SHA256SUMS travels inside the same unsigned tarball, so compare
the tarball's own SHA-256 with the value published on the release page first.
USAGE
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
        --config)
            [ $# -ge 2 ] || { echo "error: --config needs a value" >&2; exit 2; }
            CONFIG_SRC=$2
            shift 2
            ;;
        --config=*)
            CONFIG_SRC=${1#*=}
            shift
            ;;
        --replace-config)
            REPLACE_CONFIG=1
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
        --test-mode)
            TEST_MODE=1
            shift
            ;;
        --config-dir)
            [ $# -ge 2 ] || { echo "error: --config-dir needs a value" >&2; exit 2; }
            CONFDIR=$2
            shift 2
            ;;
        --unit-dir)
            [ $# -ge 2 ] || { echo "error: --unit-dir needs a value" >&2; exit 2; }
            UNITDIR=$2
            shift 2
            ;;
        --sysusers-dir)
            [ $# -ge 2 ] || { echo "error: --sysusers-dir needs a value" >&2; exit 2; }
            SYSUSERSDIR=$2
            shift 2
            ;;
        --state-dir)
            [ $# -ge 2 ] || { echo "error: --state-dir needs a value" >&2; exit 2; }
            STATEDIR=$2
            shift 2
            ;;
        --doc-dir)
            [ $# -ge 2 ] || { echo "error: --doc-dir needs a value" >&2; exit 2; }
            DOCDIR=$2
            shift 2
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

if [ -z "$DOCDIR" ]; then
    DOCDIR="$PREFIX/share/doc/warden"
fi

case "$PREFIX" in
    /) echo "error: refusing to install into /" >&2; exit 2 ;;
    *..*|*[[:space:]]*) echo "error: prefix must not contain '..' or whitespace: $PREFIX" >&2; exit 2 ;;
    /*) : ;;
    *) echo "error: prefix must be absolute: $PREFIX" >&2; exit 2 ;;
esac

for _p in "$CONFDIR" "$UNITDIR" "$SYSUSERSDIR" "$STATEDIR" "$DOCDIR"; do
    case "$_p" in
        "") echo "error: empty installation path" >&2; exit 2 ;;
        *..*|*[[:space:]]*) echo "error: installation path must not contain '..' or whitespace: $_p" >&2; exit 2 ;;
        /*) : ;;
        *) echo "error: installation path must be absolute: $_p" >&2; exit 2 ;;
    esac
done

if [ "$UNINSTALL" -eq 1 ] && [ "$REPLACE_CONFIG" -eq 1 ]; then
    echo "error: --replace-config is invalid with --uninstall" >&2
    exit 2
fi
if [ "$UNINSTALL" -eq 1 ] && [ -n "$CONFIG_SRC" ]; then
    echo "error: --config is invalid with --uninstall" >&2
    exit 2
fi
if [ "$VERIFY_ONLY" -eq 1 ] && [ "$UNINSTALL" -eq 1 ]; then
    echo "error: --verify-only is invalid with --uninstall" >&2
    exit 2
fi
if [ "$VERIFY_ONLY" -eq 1 ] && { [ -n "$CONFIG_SRC" ] || [ "$REPLACE_CONFIG" -eq 1 ]; }; then
    echo "error: --config/--replace-config are invalid with --verify-only" >&2
    exit 2
fi
if [ "$TEST_MODE" -eq 0 ]; then
    [ "$CONFDIR" = /etc/warden ] || { echo "error: --config-dir requires --test-mode" >&2; exit 2; }
    [ "$UNITDIR" = /usr/lib/systemd/system ] || { echo "error: --unit-dir requires --test-mode" >&2; exit 2; }
    [ "$SYSUSERSDIR" = /usr/lib/sysusers.d ] || { echo "error: --sysusers-dir requires --test-mode" >&2; exit 2; }
    [ "$STATEDIR" = /var/lib/warden ] || { echo "error: --state-dir requires --test-mode" >&2; exit 2; }
    [ "$DOCDIR" = "$PREFIX/share/doc/warden" ] || { echo "error: --doc-dir requires --test-mode" >&2; exit 2; }
fi

if [ "$TEST_MODE" -eq 1 ]; then
    for _p in "$PREFIX" "$CONFDIR" "$UNITDIR" "$SYSUSERSDIR" "$STATEDIR" "$DOCDIR"; do
        _r=$(realpath -m -- "$_p")
        case "$_r" in
            /tmp/*) : ;;
            *) echo "error: --test-mode target escapes /tmp: $_p -> $_r" >&2; exit 2 ;;
        esac
    done
fi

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

if [ "$UNINSTALL" -eq 0 ] && [ "$TEST_MODE" -eq 0 ]; then
    [ "$(id -u)" -eq 0 ] || { echo "error: run as root (sudo $0 ...)" >&2; exit 1; }
fi
if [ "$UNINSTALL" -eq 1 ] && [ "$TEST_MODE" -eq 0 ]; then
    [ "$(id -u)" -eq 0 ] || { echo "error: run as root (sudo $0 ...)" >&2; exit 1; }
fi

SBINDIR="$PREFIX/sbin"
LIBEXECDIR="$PREFIX/libexec/warden"

if [ "$UNINSTALL" -eq 0 ]; then
    if [ -z "$CONFIG_SRC" ]; then
        CONFIG_SRC="$SELF_DIR/config/warden.toml"
    fi
    [ -f "$CONFIG_SRC" ] || { echo "error: configuration file not found: $CONFIG_SRC" >&2; exit 1; }
    [ -r "$CONFIG_SRC" ] || { echo "error: configuration file is not readable: $CONFIG_SRC" >&2; exit 1; }
    [ ! -L "$CONFIG_SRC" ] || { echo "error: refusing a symlinked configuration source: $CONFIG_SRC" >&2; exit 1; }
    if ! "$SELF_DIR/warden" --config-validate --strict --config "$CONFIG_SRC" >/dev/null 2>&1; then
        echo "error: configuration failed strict validation; refusing to install (run the verified warden binary with --config-validate for details)" >&2
        exit 1
    fi
fi

daemon_reload() {
    [ "$TEST_MODE" -eq 1 ] && return 0
    [ -d /run/systemd/system ] || return 0
    systemctl daemon-reload >/dev/null 2>&1 || true
}

if [ "$UNINSTALL" -eq 1 ]; then
    daemon_reload
    if [ "$TEST_MODE" -eq 0 ] && [ -d /run/systemd/system ]; then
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
    if [ "$TEST_MODE" -eq 0 ] && [ -x "$LIBEXECDIR/warden-tracefs-grant" ]; then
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
          "$CONFDIR/broker-ids.env" \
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
    echo "removed Warden. $CONFDIR and $STATEDIR were kept."
    exit 0
fi

if [ "$TEST_MODE" -eq 0 ]; then
    getent group warden >/dev/null 2>&1 || groupadd --system warden
    id -u warden >/dev/null 2>&1 || useradd --system --gid warden \
        --home-dir /var/lib/warden --no-create-home --shell /usr/sbin/nologin warden
    # H-01: dedicated account for the optional responder broker, provisioned as a
    # fallback for hosts without systemd-sysusers.
    getent group warden-priv >/dev/null 2>&1 || groupadd --system warden-priv
    id -u warden-priv >/dev/null 2>&1 || useradd --system --gid warden-priv \
        --home-dir /var/lib/warden-priv --no-create-home --shell /usr/sbin/nologin warden-priv
fi

check_no_symlink_ancestors() {
    _cn_target="$1"
    _cn_cur=""
    _cn_old_ifs="$IFS"
    IFS='/'
    for _cn_part in $_cn_target; do
        [ -n "$_cn_part" ] || continue
        _cn_cur="$_cn_cur/$_cn_part"
        if [ -L "$_cn_cur" ]; then
            _cn_link=$(readlink "$_cn_cur" 2>/dev/null || true)
            _cn_allowed=0
            # WRD-D-07: Allowlist canonical root-owned FHS/usrmerge symlinks.
            case "$_cn_cur:$_cn_link" in
                /var/run:/run|/bin:usr/bin|/sbin:usr/sbin|/usr/sbin:bin|/lib:usr/lib|/lib64:usr/lib64)
                    _cn_uid=$(stat -c '%u' "$_cn_cur" 2>/dev/null || echo "")
                    _cn_tmode=$(stat -L -c '%a' "$_cn_cur" 2>/dev/null || echo "")
                    _cn_tuid=$(stat -L -c '%u' "$_cn_cur" 2>/dev/null || echo "")
                    if [ "$_cn_uid" = "0" ] && [ "$_cn_tuid" = "0" ]; then
                        case "$_cn_tmode" in
                            *[0145][0145]) _cn_allowed=1 ;;
                        esac
                    fi
                    ;;
            esac
            if [ "$_cn_allowed" -ne 1 ]; then
                IFS="$_cn_old_ifs"
                echo "error: refusing to install through symlinked path component $_cn_cur (target: $_cn_target)" >&2
                exit 1
            fi
        fi
    done
    IFS="$_cn_old_ifs"
}

TARGET_CONF="$CONFDIR/warden.toml"
TARGET_SAMPLE="$CONFDIR/warden.toml.sample"
for _d in "$CONFDIR" "$STATEDIR" "$SBINDIR" "$LIBEXECDIR" "$DOCDIR" "$DOCDIR/security" "$UNITDIR" "$SYSUSERSDIR"; do
    check_no_symlink_ancestors "$_d"
done
for _f in "$SBINDIR/warden" "$LIBEXECDIR/warden-tracefs-grant" \
          "$TARGET_CONF" "$TARGET_SAMPLE" \
          "$UNITDIR/warden.service" "$UNITDIR/warden-tracefs.service" \
          "$UNITDIR/warden-deadman@.service" "$UNITDIR/warden-bpf.service" \
          "$UNITDIR/warden-bpf.socket" "$UNITDIR/warden-priv.service" \
          "$UNITDIR/warden-priv.socket" "$SYSUSERSDIR/warden.conf" \
          "$CONFDIR/broker-ids.env"; do
    if [ -L "$_f" ]; then
        echo "error: refusing to overwrite symlink target $_f" >&2
        exit 1
    fi
done

CONF_MODE=0640
if [ "$TEST_MODE" -eq 1 ]; then
    CONF_MODE=0600
    install -d -m 0755 "$SBINDIR" "$LIBEXECDIR" "$DOCDIR" "$DOCDIR/security"
    install -d -m 0750 "$CONFDIR"
    install -d -m 0700 "$STATEDIR"
else
    install -d -m 0755 "$SBINDIR" "$LIBEXECDIR" "$DOCDIR" "$DOCDIR/security"
    install -d -m 0750 -o root -g warden "$CONFDIR"
    install -d -m 0700 -o warden -g warden "$STATEDIR"
fi
install -m 0755 "$SELF_DIR/warden" "$SBINDIR/warden"
install -m 0755 "$SELF_DIR/libexec/warden-tracefs-grant" "$LIBEXECDIR/warden-tracefs-grant"

atomic_install_file() {
    _src=$1
    _dst=$2
    _mode=$3
    _tmp=$(mktemp "$CONFDIR/.$4.XXXXXX")
    if [ "$TEST_MODE" -eq 1 ]; then
        if ! install -m "$_mode" "$_src" "$_tmp"; then
            rm -f "$_tmp"
            echo "error: could not stage $_dst; nothing was replaced" >&2
            exit 1
        fi
    else
        if ! install -m "$_mode" -o root -g warden "$_src" "$_tmp"; then
            rm -f "$_tmp"
            echo "error: could not stage $_dst; nothing was replaced" >&2
            exit 1
        fi
    fi
    if ! mv -f "$_tmp" "$_dst"; then
        rm -f "$_tmp"
        echo "error: could not atomically install $_dst" >&2
        exit 1
    fi
}

check_config_target() {
    "$SELF_DIR/warden" --config-validate --strict --config "$TARGET_CONF" >/dev/null 2>&1
}

if [ -f "$TARGET_CONF" ]; then
    if [ "$REPLACE_CONFIG" -eq 0 ]; then
        atomic_install_file "$CONFIG_SRC" "$TARGET_SAMPLE" "$CONF_MODE" warden.toml.sample
        echo "kept existing $TARGET_CONF (new sample: $TARGET_SAMPLE)"
    else
        _stamp=$(date -u +%Y%m%dT%H%M%SZ)
        _backup=$(mktemp "$CONFDIR/warden.toml.bak.$_stamp.XXXXXX")
        if [ "$TEST_MODE" -eq 1 ]; then
            install -m "$CONF_MODE" "$TARGET_CONF" "$_backup"
        else
            install -m "$CONF_MODE" -o root -g warden "$TARGET_CONF" "$_backup"
        fi
        if [ "$(sha256sum "$TARGET_CONF" | awk '{print $1}')" != "$(sha256sum "$_backup" | awk '{print $1}')" ]; then
            rm -f "$_backup"
            echo "error: backup verification failed; existing policy was not changed" >&2
            exit 1
        fi
        atomic_install_file "$CONFIG_SRC" "$TARGET_CONF" "$CONF_MODE" warden.toml
        if ! check_config_target; then
            atomic_install_file "$_backup" "$TARGET_CONF" "$CONF_MODE" warden.toml
            echo "error: installed policy failed post-install verification; restored previous policy from $_backup" >&2
            exit 1
        fi
        echo "backed up previous policy to $_backup and installed verified policy at $TARGET_CONF"
        echo "rollback: warden --config-rollback --config $TARGET_CONF --from $_backup"
    fi
else
    atomic_install_file "$CONFIG_SRC" "$TARGET_CONF" "$CONF_MODE" warden.toml
    if ! check_config_target; then
        rm -f "$TARGET_CONF"
        echo "error: installed policy failed post-install verification; removed $TARGET_CONF" >&2
        exit 1
    fi
    echo "installed verified policy at $TARGET_CONF ($CONF_MODE)"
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
if [ "$TEST_MODE" -eq 0 ] && getent passwd warden >/dev/null 2>&1 && getent passwd warden-priv >/dev/null 2>&1; then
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
elif [ "$TEST_MODE" -eq 1 ]; then
    echo "broker ids: skipped in --test-mode"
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
