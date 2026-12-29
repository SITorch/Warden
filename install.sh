#!/usr/bin/env bash
# WARDEN easy installer / bootstrap (unpublished 0.1.0-rc.14 source candidate).
#
#   curl -fsSL https://raw.githubusercontent.com/SITorch/Warden/v0.1.0-rc.14/install.sh | sudo bash
#   sudo ./install.sh
#   sudo ./install.sh --non-interactive --profile balanced
#
# Safe defaults:
#   * preflight-checks Linux/x86_64, glibc >= 2.34, kernel >= 5.14, BTF,
#     cgroup v2, systemd, tools, disk and existing installs;
#   * downloads only the pinned portable tarball and verifies its SHA-256
#     before extracting or executing anything from it;
#   * prompts read /dev/tty, never stdin, so `curl ... | bash` cannot eat the
#     script stream; prompts have safe observe/off defaults;
#   * never enables or starts the systemd service unless explicitly chosen;
#   * preserves an existing /etc/warden/warden.toml unless --replace-config
#     is given, with an atomic verified backup and rollback path;
#   * never prints bridge API keys or heartbeat secrets.
set -euo pipefail
umask 0022
LC_ALL=C

WARDEN_VERSION="0.1.0-rc.14"
ARCHIVE_DIR="warden-${WARDEN_VERSION}-linux-x86_64"
TARBALL_NAME="${ARCHIVE_DIR}.tar.gz"
# Filled from the reproducible packaging/build-tarball.sh output for this
# candidate. A copy that still carries a placeholder refuses remote installs.
PINNED_TARBALL_SHA256="40c6c06deaec13eae4b2773310da08e22fa98124cf25005e8d4421ad21ed2407"
DEFAULT_BASE_URL="https://github.com/SITorch/Warden/releases/download/v${WARDEN_VERSION}"

PROFILE=""
MODE=""
CONFIG_FILE=""
BRIDGE_URL=""
BRIDGE_API_KEY_FILE=""
BRIDGE_HOST=""
BRIDGE_TLS_CA=""
BRIDGE_TLS_CERT=""
BRIDGE_TLS_KEY=""
BRIDGE_TLS_SNI=""
BRIDGE_ALLOW_PUBLIC_PLAINTEXT=0
BRIDGE_DISABLED=0
HEARTBEAT_URL=""
HEARTBEAT_SECRET_FILE=""
HEARTBEAT_INTERVAL=""
HEARTBEAT_TLS_CA=""
HEARTBEAT_TLS_CERT=""
HEARTBEAT_TLS_KEY=""
HEARTBEAT_TLS_SNI=""
HEARTBEAT_ALLOW_PUBLIC_PLAINTEXT=0
HEARTBEAT_DISABLED=0
START_SERVICE_CHOICE=""
REPLACE_CONFIG=0
UNINSTALL=0
ROLLBACK_CONFIG=""
DRY_RUN=0
NONINTERACTIVE=0
VERSION_ONLY=0
TEST_MODE=0
PREFIX="/usr/local"
TARBALL_PATH=""
TARBALL_SHA256_OVERRIDE=""
BASE_URL="$DEFAULT_BASE_URL"
BASE_URL_SET=0
CONFIG_DIR=""
UNIT_DIR=""
SYSUSERS_DIR=""
STATE_DIR=""
DOC_DIR=""
PATH_OVERRIDES_SET=0
TTY_OPEN=0
WORK_DIR=""
SECRET_DIR=""

fail() { printf 'warden-install: ERROR: %s\n' "$*" >&2; exit 1; }
log()  { printf 'warden-install: %s\n' "$*"; }
say()  { printf '%s\n' "$*"; }

usage() {
    cat <<'USAGE'
WARDEN easy installer (bootstrap) 0.1.0-rc.14

Usage:
  curl -fsSL <install.sh-url> | sudo bash -s -- [options]
  sudo ./install.sh [options]

Modes / safety:
  --dry-run, --check-only   run all prerequisite checks and print the plan;
                            no download, no prompts, no writes, no root needed
  --non-interactive, --yes  never prompt; use flags and safe defaults
                            (balanced profile, observe mode, no bridge,
                            no heartbeat, service not enabled/started)
  --uninstall               remove installed Warden files; policy and state kept
  --rollback-config FILE    atomically restore a validated warden.toml backup
                            (alias: --restore-config)
  --version                 print installer version and candidate tarball id
  --help, -h                show this help

Configuration choices (interactive by default):
  --profile NAME            essential|balanced|advanced|hardened|custom
                            (default: balanced)
  --mode MODE               observe|enforce (default for generated profiles:
                            observe; arm flags and responders stay off)
  --config FILE             validated custom configuration to install
  --bridge-url URL          configure the optional WardenCloud bridge
                            (http:// private/loopback edge, or https:// which
                            requires --bridge-tls-ca/cert/key)
  --bridge-api-key-file F   read the bridge API key from F (never printed)
  --bridge-host HOST        host label for bridge findings (default: hostname)
  --bridge-tls-ca FILE      CA certificate for an https:// bridge (mTLS)
  --bridge-tls-cert FILE    agent client certificate for an https:// bridge
  --bridge-tls-key FILE     agent private key (0600) for an https:// bridge
  --bridge-tls-sni HOST     TLS SNI/hostname to verify (optional)
  --no-bridge               force bridge off (rejects other bridge options)
  --heartbeat-url URL       configure the optional dead-man's-switch
                            (http:// private/loopback collector, or https://
                            which requires --heartbeat-tls-ca/cert/key)
  --heartbeat-secret-file F read the heartbeat secret from F (never printed)
  --heartbeat-interval N    heartbeat interval seconds (default: 30)
  --heartbeat-tls-ca FILE   CA certificate for an https:// heartbeat (mTLS)
  --heartbeat-tls-cert FILE agent client certificate for an https:// heartbeat
  --heartbeat-tls-key FILE  agent private key (0600) for an https:// heartbeat
  --heartbeat-tls-sni HOST  TLS SNI/hostname to verify (optional)
  --bridge-allow-public-plaintext   attest that an http:// bridge path to a
                            public address is protected by a tunnel you manage
  --heartbeat-allow-public-plaintext  same attestation for heartbeat
  --no-heartbeat            force heartbeat off (rejects other heartbeat options)
  --replace-config          replace existing /etc/warden/warden.toml only
                            after storing a verified atomic backup
  --prefix DIR              installation prefix (default: /usr/local; /usr
                            gives the distribution layout)

Payload selection:
  --tarball PATH            install from a local tarball instead of downloading;
                            still verified against the pinned SHA-256
  --tarball-sha256 HEX      explicit expected SHA-256 for a candidate tarball
                            (local --tarball or a --base-url mirror/staging
                            test; default is the built-in candidate pin)
  --base-url URL            HTTPS (or loopback HTTP for local tests) directory
                            containing the release tarball

Service:
  --enable-service          explicitly enable and start warden.service after
                            installation (alias: --start-service)
  --no-start                never enable or start the service (default)

Test-only options (all targets must resolve under /tmp; no accounts/services):
  --test-mode --prefix DIR  unprivileged packaging/CI test mode
  --config-dir DIR --unit-dir DIR --sysusers-dir DIR --state-dir DIR
  --doc-dir DIR

Environment:
  WARDEN_BRIDGE_API_KEY     secret fallback for --bridge-url automation
  WARDEN_HEARTBEAT_SECRET   secret fallback for --heartbeat-url automation
  (prefer the *-file flags; environment variables are inherited by children)

The payload is checked before installation. These checks prove integrity, not
authenticity: compare the tarball's SHA-256 with the value published for the
release, and never install an unpublished candidate on a production host.
USAGE
}

need_value() {
    [ "$#" -ge 2 ] && [ -n "$2" ] || fail "$1 needs a value"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --profile)
            need_value "$@"; PROFILE=$2; shift 2 ;;
        --profile=*)
            PROFILE=${1#*=}; shift ;;
        --mode)
            need_value "$@"; MODE=$2; shift 2 ;;
        --mode=*)
            MODE=${1#*=}; shift ;;
        --config)
            need_value "$@"; CONFIG_FILE=$2; shift 2 ;;
        --config=*)
            CONFIG_FILE=${1#*=}; shift ;;
        --bridge-url)
            need_value "$@"; BRIDGE_URL=$2; shift 2 ;;
        --bridge-url=*)
            BRIDGE_URL=${1#*=}; shift ;;
        --bridge-api-key-file)
            need_value "$@"; BRIDGE_API_KEY_FILE=$2; shift 2 ;;
        --bridge-api-key-file=*)
            BRIDGE_API_KEY_FILE=${1#*=}; shift ;;
        --bridge-host)
            need_value "$@"; BRIDGE_HOST=$2; shift 2 ;;
        --bridge-host=*)
            BRIDGE_HOST=${1#*=}; shift ;;
        --bridge-tls-ca)
            need_value "$@"; BRIDGE_TLS_CA=$2; shift 2 ;;
        --bridge-tls-ca=*)
            BRIDGE_TLS_CA=${1#*=}; shift ;;
        --bridge-tls-cert)
            need_value "$@"; BRIDGE_TLS_CERT=$2; shift 2 ;;
        --bridge-tls-cert=*)
            BRIDGE_TLS_CERT=${1#*=}; shift ;;
        --bridge-tls-key)
            need_value "$@"; BRIDGE_TLS_KEY=$2; shift 2 ;;
        --bridge-tls-key=*)
            BRIDGE_TLS_KEY=${1#*=}; shift ;;
        --bridge-tls-sni)
            need_value "$@"; BRIDGE_TLS_SNI=$2; shift 2 ;;
        --bridge-tls-sni=*)
            BRIDGE_TLS_SNI=${1#*=}; shift ;;
        --bridge-allow-public-plaintext)
            BRIDGE_ALLOW_PUBLIC_PLAINTEXT=1; shift ;;
        --no-bridge)
            BRIDGE_DISABLED=1; shift ;;
        --heartbeat-url)
            need_value "$@"; HEARTBEAT_URL=$2; shift 2 ;;
        --heartbeat-url=*)
            HEARTBEAT_URL=${1#*=}; shift ;;
        --heartbeat-secret-file)
            need_value "$@"; HEARTBEAT_SECRET_FILE=$2; shift 2 ;;
        --heartbeat-secret-file=*)
            HEARTBEAT_SECRET_FILE=${1#*=}; shift ;;
        --heartbeat-interval)
            need_value "$@"; HEARTBEAT_INTERVAL=$2; shift 2 ;;
        --heartbeat-interval=*)
            HEARTBEAT_INTERVAL=${1#*=}; shift ;;
        --heartbeat-tls-ca)
            need_value "$@"; HEARTBEAT_TLS_CA=$2; shift 2 ;;
        --heartbeat-tls-ca=*)
            HEARTBEAT_TLS_CA=${1#*=}; shift ;;
        --heartbeat-tls-cert)
            need_value "$@"; HEARTBEAT_TLS_CERT=$2; shift 2 ;;
        --heartbeat-tls-cert=*)
            HEARTBEAT_TLS_CERT=${1#*=}; shift ;;
        --heartbeat-tls-key)
            need_value "$@"; HEARTBEAT_TLS_KEY=$2; shift 2 ;;
        --heartbeat-tls-key=*)
            HEARTBEAT_TLS_KEY=${1#*=}; shift ;;
        --heartbeat-tls-sni)
            need_value "$@"; HEARTBEAT_TLS_SNI=$2; shift 2 ;;
        --heartbeat-tls-sni=*)
            HEARTBEAT_TLS_SNI=${1#*=}; shift ;;
        --heartbeat-allow-public-plaintext)
            HEARTBEAT_ALLOW_PUBLIC_PLAINTEXT=1; shift ;;
        --no-heartbeat)
            HEARTBEAT_DISABLED=1; shift ;;
        --replace-config)
            REPLACE_CONFIG=1; shift ;;
        --prefix)
            need_value "$@"; PREFIX=$2; shift 2 ;;
        --prefix=*)
            PREFIX=${1#*=}; shift ;;
        --tarball)
            need_value "$@"; TARBALL_PATH=$2; shift 2 ;;
        --tarball=*)
            TARBALL_PATH=${1#*=}; shift ;;
        --tarball-sha256)
            need_value "$@"; TARBALL_SHA256_OVERRIDE=$2; shift 2 ;;
        --tarball-sha256=*)
            TARBALL_SHA256_OVERRIDE=${1#*=}; shift ;;
        --base-url)
            need_value "$@"; BASE_URL=$2; BASE_URL_SET=1; shift 2 ;;
        --base-url=*)
            BASE_URL=${1#*=}; BASE_URL_SET=1; shift ;;
        --enable-service|--start-service)
            if [ "$START_SERVICE_CHOICE" = "no" ]; then
                fail "--enable-service conflicts with --no-start"
            fi
            START_SERVICE_CHOICE=yes; shift ;;
        --no-start)
            if [ "$START_SERVICE_CHOICE" = "yes" ]; then
                fail "--no-start conflicts with --enable-service"
            fi
            START_SERVICE_CHOICE=no; shift ;;
        --uninstall)
            UNINSTALL=1; shift ;;
        --rollback-config|--restore-config)
            need_value "$@"; ROLLBACK_CONFIG=$2; shift 2 ;;
        --rollback-config=*|--restore-config=*)
            ROLLBACK_CONFIG=${1#*=}; shift ;;
        --dry-run|--check-only)
            DRY_RUN=1; shift ;;
        --non-interactive|--yes)
            NONINTERACTIVE=1; shift ;;
        --version)
            VERSION_ONLY=1; shift ;;
        --test-mode)
            TEST_MODE=1; shift ;;
        --config-dir)
            need_value "$@"; CONFIG_DIR=$2; PATH_OVERRIDES_SET=1; shift 2 ;;
        --unit-dir)
            need_value "$@"; UNIT_DIR=$2; PATH_OVERRIDES_SET=1; shift 2 ;;
        --sysusers-dir)
            need_value "$@"; SYSUSERS_DIR=$2; PATH_OVERRIDES_SET=1; shift 2 ;;
        --state-dir)
            need_value "$@"; STATE_DIR=$2; PATH_OVERRIDES_SET=1; shift 2 ;;
        --doc-dir)
            need_value "$@"; DOC_DIR=$2; PATH_OVERRIDES_SET=1; shift 2 ;;
        --help|-h)
            usage; exit 0 ;;
        *)
            fail "unknown argument: $1 (see --help)" ;;
    esac
done

if [ "$VERSION_ONLY" -eq 1 ]; then
    say "warden-installer ${WARDEN_VERSION}"
    say "tarball ${TARBALL_NAME}"
    say "tarball-sha256 ${PINNED_TARBALL_SHA256}"
    exit 0
fi

# Keep fallback secrets in shell variables only; never let payload binaries or
# helper commands inherit them through the environment.
for _secret_var in WARDEN_BRIDGE_API_KEY WARDEN_HEARTBEAT_SECRET; do
    if [ -n "${!_secret_var:-}" ]; then
        export -n "$_secret_var" 2>/dev/null || true
    fi
done
unset _secret_var

abspath() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *)  printf '%s/%s\n' "$PWD" "$1" ;;
    esac
}

if [ "$DRY_RUN" -eq 1 ]; then
    NONINTERACTIVE=1
fi

# ── argument validation ─────────────────────────────────────────────────────
case "$PREFIX" in
    /) fail "refusing '/' as installation prefix" ;;
    *..*|*[[:space:]]*) fail "prefix must not contain '..' or whitespace: $PREFIX" ;;
    /*) : ;;
    *) fail "prefix must be absolute: $PREFIX" ;;
esac

if [ -n "$PROFILE" ]; then
    case "$PROFILE" in
        essential|balanced|advanced|hardened|custom) : ;;
        *) fail "unknown profile '$PROFILE' (essential|balanced|advanced|hardened|custom)" ;;
    esac
fi
if [ -n "$MODE" ]; then
    case "$MODE" in
        observe|enforce) : ;;
        *) fail "--mode must be observe or enforce, got '$MODE'" ;;
    esac
fi
if [ -n "$CONFIG_FILE" ]; then
    CONFIG_FILE=$(abspath "$CONFIG_FILE")
    if [ "$PROFILE" != "" ] && [ "$PROFILE" != "custom" ]; then
        fail "--config cannot be combined with --profile $PROFILE"
    fi
    PROFILE=custom
    [ -f "$CONFIG_FILE" ] || fail "configuration file not found: $CONFIG_FILE"
    [ -r "$CONFIG_FILE" ] || fail "configuration file is not readable: $CONFIG_FILE"
    [ ! -L "$CONFIG_FILE" ] || fail "refusing a symlinked configuration source: $CONFIG_FILE"
fi
if [ "$NONINTERACTIVE" -eq 1 ] && [ "$PROFILE" = "custom" ] && [ -z "$CONFIG_FILE" ]; then
    fail "--profile custom requires --config FILE in non-interactive mode"
fi
if [ -n "$TARBALL_PATH" ]; then
    TARBALL_PATH=$(abspath "$TARBALL_PATH")
    if [ "$BASE_URL_SET" -eq 1 ]; then
        fail "--tarball and --base-url are mutually exclusive"
    fi
fi
if [ -n "$TARBALL_SHA256_OVERRIDE" ]; then
    { [ -n "$TARBALL_PATH" ] || [ "$BASE_URL_SET" -eq 1 ]; } \
        || fail "--tarball-sha256 requires --tarball PATH or --base-url URL"
    TARBALL_SHA256_OVERRIDE=$(printf '%s' "$TARBALL_SHA256_OVERRIDE" | tr 'A-F' 'a-f')
    [[ "$TARBALL_SHA256_OVERRIDE" =~ ^[0-9a-f]{64}$ ]] || fail "--tarball-sha256 must be 64 hex characters"
fi
if [ -n "$ROLLBACK_CONFIG" ]; then
    ROLLBACK_CONFIG=$(abspath "$ROLLBACK_CONFIG")
fi
if [ -n "$CONFIG_DIR" ]; then CONFIG_DIR=$(abspath "$CONFIG_DIR"); fi
if [ -n "$UNIT_DIR" ]; then UNIT_DIR=$(abspath "$UNIT_DIR"); fi
if [ -n "$SYSUSERS_DIR" ]; then SYSUSERS_DIR=$(abspath "$SYSUSERS_DIR"); fi
if [ -n "$STATE_DIR" ]; then STATE_DIR=$(abspath "$STATE_DIR"); fi
if [ -n "$DOC_DIR" ]; then DOC_DIR=$(abspath "$DOC_DIR"); fi

if [ "$TEST_MODE" -eq 0 ] && [ "$PATH_OVERRIDES_SET" -eq 1 ]; then
    fail "--config-dir/--unit-dir/--sysusers-dir/--state-dir/--doc-dir require --test-mode"
fi

if [ "$TEST_MODE" -eq 1 ]; then
    CONFIG_DIR=${CONFIG_DIR:-$PREFIX/etc/warden}
    UNIT_DIR=${UNIT_DIR:-$PREFIX/etc/systemd/system}
    SYSUSERS_DIR=${SYSUSERS_DIR:-$PREFIX/etc/sysusers.d}
    STATE_DIR=${STATE_DIR:-$PREFIX/var/lib/warden}
    DOC_DIR=${DOC_DIR:-$PREFIX/share/doc/warden}
    for _p in "$PREFIX" "$CONFIG_DIR" "$UNIT_DIR" "$SYSUSERS_DIR" "$STATE_DIR" "$DOC_DIR"; do
        case "$_p" in
            *..*|*[[:space:]]*) fail "test-mode path must not contain '..' or whitespace: $_p" ;;
            /*) : ;;
            *) fail "test-mode path must be absolute: $_p" ;;
        esac
        _r=$(realpath -m -- "$_p")
        case "$_r" in
            /tmp/*) : ;;
            *) fail "--test-mode targets must all resolve under /tmp: $_p -> $_r" ;;
        esac
    done
else
    CONFIG_DIR=${CONFIG_DIR:-/etc/warden}
    UNIT_DIR=${UNIT_DIR:-/usr/lib/systemd/system}
    SYSUSERS_DIR=${SYSUSERS_DIR:-/usr/lib/sysusers.d}
    STATE_DIR=${STATE_DIR:-/var/lib/warden}
    DOC_DIR=${DOC_DIR:-$PREFIX/share/doc/warden}
fi

TARGET_CONFIG="$CONFIG_DIR/warden.toml"

validate_url() {
    local label=$1 url=$2
    case "$url" in
        https://*) : ;;
        http://127.0.0.1|http://127.0.0.1:*|http://localhost|http://localhost:*) : ;;
        *) fail "$label must be https:// (or http://127.0.0.1/localhost for a local test): refusing unsafe URL" ;;
    esac
    if [[ "$url" =~ [[:space:][:cntrl:]] ]]; then
        fail "$label must not contain whitespace or control characters"
    fi
    if [[ "$url" =~ ^https?://[^/]*@ ]]; then
        fail "$label must not embed credentials"
    fi
}

validate_endpoint_url() {
    local label=$1 url=$2
    case "$url" in
        https://*) : ;;
        http://*) : ;;
        *) fail "$label must be http:// or https://" ;;
    esac
    if [[ "$url" =~ [[:space:][:cntrl:]] ]]; then
        fail "$label must not contain whitespace or control characters"
    fi
    if [[ "$url" =~ ^https?://[^/]*@ ]]; then
        fail "$label must not embed credentials"
    fi
}

check_tls_file() {
    local label=$1 file=$2 abs
    abs=$(abspath "$file")
    [ -f "$abs" ] || fail "$label file not found: $abs"
    [ -r "$abs" ] || fail "$label file is not readable: $abs"
    [ ! -L "$abs" ] || fail "$label must not be a symlink: $abs"
    printf '%s' "$abs"
}

validate_tls_options() {
    local label=$1 url=$2 ca=$3 cert=$4 key=$5 sni=$6
    case "$url" in
        https://*)
            [ -n "$ca" ] && [ -n "$cert" ] && [ -n "$key" ] || \
                fail "$label uses https:// and requires all three --${7}-tls-ca, --${7}-tls-cert and --${7}-tls-key files (mTLS)"
            ;;
        http://*)
            if [ -n "$ca" ] || [ -n "$cert" ] || [ -n "$key" ]; then
                fail "$label TLS options require an https:// URL"
            fi
            ;;
    esac
    if [ -n "$sni" ]; then
        [ -n "$url" ] || fail "$label TLS SNI requires a URL"
        [[ "$sni" =~ [[:space:][:cntrl:]] ]] && fail "$label TLS SNI must not contain whitespace or control characters"
    fi
}

if [ "$BRIDGE_DISABLED" -eq 1 ]; then
    if [ -n "$BRIDGE_URL" ] || [ -n "$BRIDGE_API_KEY_FILE" ] || [ -n "$BRIDGE_HOST" ] || \
       [ -n "$BRIDGE_TLS_CA" ] || [ -n "$BRIDGE_TLS_CERT" ] || [ -n "$BRIDGE_TLS_KEY" ] || \
       [ -n "$BRIDGE_TLS_SNI" ] || [ "$BRIDGE_ALLOW_PUBLIC_PLAINTEXT" -eq 1 ]; then
        fail "--no-bridge conflicts with bridge options"
    fi
fi
if [ "$HEARTBEAT_DISABLED" -eq 1 ]; then
    if [ -n "$HEARTBEAT_URL" ] || [ -n "$HEARTBEAT_SECRET_FILE" ] || [ -n "$HEARTBEAT_INTERVAL" ] || \
       [ -n "$HEARTBEAT_TLS_CA" ] || [ -n "$HEARTBEAT_TLS_CERT" ] || [ -n "$HEARTBEAT_TLS_KEY" ] || \
       [ -n "$HEARTBEAT_TLS_SNI" ] || [ "$HEARTBEAT_ALLOW_PUBLIC_PLAINTEXT" -eq 1 ]; then
        fail "--no-heartbeat conflicts with heartbeat options"
    fi
fi
if [ "$BRIDGE_ALLOW_PUBLIC_PLAINTEXT" -eq 1 ]; then
    [ -n "$BRIDGE_URL" ] || fail "--bridge-allow-public-plaintext requires --bridge-url"
    [[ "$BRIDGE_URL" == http://* ]] || fail "--bridge-allow-public-plaintext only applies to an http:// bridge URL"
fi
if [ "$HEARTBEAT_ALLOW_PUBLIC_PLAINTEXT" -eq 1 ]; then
    [ -n "$HEARTBEAT_URL" ] || fail "--heartbeat-allow-public-plaintext requires --heartbeat-url"
    [[ "$HEARTBEAT_URL" == http://* ]] || fail "--heartbeat-allow-public-plaintext only applies to an http:// heartbeat URL"
fi
if [ -n "$BRIDGE_URL" ]; then
    validate_endpoint_url "--bridge-url" "$BRIDGE_URL"
fi
if [ -n "$BRIDGE_API_KEY_FILE" ]; then
    [ ! -L "$BRIDGE_API_KEY_FILE" ] || fail "bridge API key file must not be a symlink: $BRIDGE_API_KEY_FILE"
    BRIDGE_API_KEY_FILE=$(abspath "$BRIDGE_API_KEY_FILE")
    [ -n "$BRIDGE_URL" ] || fail "--bridge-api-key-file requires --bridge-url"
    [ ! -L "$BRIDGE_API_KEY_FILE" ] || fail "bridge API key file must not be a symlink: $BRIDGE_API_KEY_FILE"
    [ -f "$BRIDGE_API_KEY_FILE" ] || fail "bridge API key file not found: $BRIDGE_API_KEY_FILE"
    [ -r "$BRIDGE_API_KEY_FILE" ] || fail "bridge API key file is not readable: $BRIDGE_API_KEY_FILE"
fi
if [ -n "$BRIDGE_HOST" ] && [ -z "$BRIDGE_URL" ]; then
    fail "--bridge-host requires --bridge-url"
fi
if [ -n "$BRIDGE_TLS_CA" ] || [ -n "$BRIDGE_TLS_CERT" ] || [ -n "$BRIDGE_TLS_KEY" ] || [ -n "$BRIDGE_TLS_SNI" ]; then
    [ -n "$BRIDGE_URL" ] || fail "bridge TLS options require --bridge-url"
fi
validate_tls_options "--bridge-url" "$BRIDGE_URL" "$BRIDGE_TLS_CA" "$BRIDGE_TLS_CERT" "$BRIDGE_TLS_KEY" "$BRIDGE_TLS_SNI" bridge
if [ -n "$BRIDGE_TLS_CA" ]; then BRIDGE_TLS_CA=$(check_tls_file "--bridge-tls-ca" "$BRIDGE_TLS_CA"); fi
if [ -n "$BRIDGE_TLS_CERT" ]; then BRIDGE_TLS_CERT=$(check_tls_file "--bridge-tls-cert" "$BRIDGE_TLS_CERT"); fi
if [ -n "$BRIDGE_TLS_KEY" ]; then BRIDGE_TLS_KEY=$(check_tls_file "--bridge-tls-key" "$BRIDGE_TLS_KEY"); fi
if [ -n "$HEARTBEAT_URL" ]; then
    validate_endpoint_url "--heartbeat-url" "$HEARTBEAT_URL"
fi
if [ -n "$HEARTBEAT_SECRET_FILE" ]; then
    [ ! -L "$HEARTBEAT_SECRET_FILE" ] || fail "heartbeat secret file must not be a symlink: $HEARTBEAT_SECRET_FILE"
    HEARTBEAT_SECRET_FILE=$(abspath "$HEARTBEAT_SECRET_FILE")
    [ -n "$HEARTBEAT_URL" ] || fail "--heartbeat-secret-file requires --heartbeat-url"
    [ ! -L "$HEARTBEAT_SECRET_FILE" ] || fail "heartbeat secret file must not be a symlink: $HEARTBEAT_SECRET_FILE"
    [ -f "$HEARTBEAT_SECRET_FILE" ] || fail "heartbeat secret file not found: $HEARTBEAT_SECRET_FILE"
    [ -r "$HEARTBEAT_SECRET_FILE" ] || fail "heartbeat secret file is not readable: $HEARTBEAT_SECRET_FILE"
fi
if [ -n "$HEARTBEAT_INTERVAL" ]; then
    [ -n "$HEARTBEAT_URL" ] || fail "--heartbeat-interval requires --heartbeat-url"
    [[ "$HEARTBEAT_INTERVAL" =~ ^[1-9][0-9]*$ ]] || fail "--heartbeat-interval must be a positive integer"
fi
if [ -n "$HEARTBEAT_TLS_CA" ] || [ -n "$HEARTBEAT_TLS_CERT" ] || [ -n "$HEARTBEAT_TLS_KEY" ] || [ -n "$HEARTBEAT_TLS_SNI" ]; then
    [ -n "$HEARTBEAT_URL" ] || fail "heartbeat TLS options require --heartbeat-url"
fi
validate_tls_options "--heartbeat-url" "$HEARTBEAT_URL" "$HEARTBEAT_TLS_CA" "$HEARTBEAT_TLS_CERT" "$HEARTBEAT_TLS_KEY" "$HEARTBEAT_TLS_SNI" heartbeat
if [ -n "$HEARTBEAT_TLS_CA" ]; then HEARTBEAT_TLS_CA=$(check_tls_file "--heartbeat-tls-ca" "$HEARTBEAT_TLS_CA"); fi
if [ -n "$HEARTBEAT_TLS_CERT" ]; then HEARTBEAT_TLS_CERT=$(check_tls_file "--heartbeat-tls-cert" "$HEARTBEAT_TLS_CERT"); fi
if [ -n "$HEARTBEAT_TLS_KEY" ]; then HEARTBEAT_TLS_KEY=$(check_tls_file "--heartbeat-tls-key" "$HEARTBEAT_TLS_KEY"); fi

if [ -n "$ROLLBACK_CONFIG" ]; then
    if [ "$UNINSTALL" -eq 1 ] || [ -n "$PROFILE" ] || [ -n "$MODE" ] || \
       [ -n "$CONFIG_FILE" ] || [ -n "$BRIDGE_URL" ] || [ -n "$HEARTBEAT_URL" ] || \
       [ "$REPLACE_CONFIG" -eq 1 ] || [ -n "$START_SERVICE_CHOICE" ] || \
       [ "$BRIDGE_DISABLED" -eq 1 ] || [ "$HEARTBEAT_DISABLED" -eq 1 ] || \
       [ -n "$BRIDGE_TLS_CA$BRIDGE_TLS_CERT$BRIDGE_TLS_KEY$BRIDGE_TLS_SNI$HEARTBEAT_TLS_CA$HEARTBEAT_TLS_CERT$HEARTBEAT_TLS_KEY$HEARTBEAT_TLS_SNI" ] || \
       [ "$BRIDGE_ALLOW_PUBLIC_PLAINTEXT" -eq 1 ] || [ "$HEARTBEAT_ALLOW_PUBLIC_PLAINTEXT" -eq 1 ]; then
        fail "--rollback-config cannot be combined with install or uninstall options"
    fi
fi
if [ "$UNINSTALL" -eq 1 ]; then
    if [ -n "$PROFILE" ] || [ -n "$MODE" ] || [ -n "$CONFIG_FILE" ] || \
       [ -n "$BRIDGE_URL" ] || [ -n "$HEARTBEAT_URL" ] || [ "$REPLACE_CONFIG" -eq 1 ] || \
       [ -n "$START_SERVICE_CHOICE" ] || [ "$BRIDGE_DISABLED" -eq 1 ] || [ "$HEARTBEAT_DISABLED" -eq 1 ] || \
       [ -n "$BRIDGE_TLS_CA$BRIDGE_TLS_CERT$BRIDGE_TLS_KEY$BRIDGE_TLS_SNI$HEARTBEAT_TLS_CA$HEARTBEAT_TLS_CERT$HEARTBEAT_TLS_KEY$HEARTBEAT_TLS_SNI" ] || \
       [ "$BRIDGE_ALLOW_PUBLIC_PLAINTEXT" -eq 1 ] || [ "$HEARTBEAT_ALLOW_PUBLIC_PLAINTEXT" -eq 1 ]; then
        fail "--uninstall cannot be combined with installation configuration options"
    fi
fi

if [ "$BASE_URL_SET" -eq 1 ]; then
    validate_url "--base-url" "$BASE_URL"
    BASE_URL=${BASE_URL%/}
fi

if [ "$TEST_MODE" -eq 1 ] && [ "$START_SERVICE_CHOICE" = "yes" ]; then
    fail "--test-mode cannot enable or start services"
fi

# Target paths for existing-install detection before any payload work.
SBINDIR="$PREFIX/sbin"

# ── prerequisite checks ─────────────────────────────────────────────────────
PREQ_FAILURES=0
PREQ_WARNINGS=0
pass_check() { printf 'check: PASS  %-16s %s\n' "$1" "$2"; }
warn_check() { PREQ_WARNINGS=$((PREQ_WARNINGS + 1)); printf 'check: WARN  %-16s %s\n' "$1" "$2"; }
fail_check() { PREQ_FAILURES=$((PREQ_FAILURES + 1)); printf 'check: FAIL  %-16s %s\n' "$1" "$2"; }

preflight_checks() {
    local os arch kernel kmaj kmin glibc gver gmaj gmin
    local missing tool avail_tmp avail_target need_kib path entry
    os=$(uname -s 2>/dev/null || echo unknown)
    if [ "$os" = "Linux" ]; then
        local pretty=""
        pretty=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | head -n 1 | tr -d '"')
        pass_check "os" "Linux${pretty:+ ($pretty)}"
    else
        fail_check "os" "Linux required; found '$os'"
    fi

    arch=$(uname -m 2>/dev/null || echo unknown)
    case "$arch" in
        x86_64|amd64) pass_check "arch" "$arch" ;;
        *) fail_check "arch" "x86_64 required; found '$arch'" ;;
    esac

    kernel=$(uname -r 2>/dev/null || echo unknown)
    kmaj=${kernel%%.*}
    local rest=${kernel#*.}
    kmin=${rest%%[!0-9]*}
    if [[ "$kmaj" =~ ^[0-9]+$ ]] && [[ "$kmin" =~ ^[0-9]+$ ]] && \
       { [ "$kmaj" -gt 5 ] || { [ "$kmaj" -eq 5 ] && [ "$kmin" -ge 14 ]; }; }; then
        pass_check "kernel" "$kernel (requires >= 5.14)"
    else
        fail_check "kernel" "$kernel is below the supported Linux 5.14 floor or unparsable"
    fi

    glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
    if [[ "$glibc" =~ ^glibc[[:space:]]+([0-9]+)\.([0-9]+) ]]; then
        gmaj=${BASH_REMATCH[1]}
        gmin=${BASH_REMATCH[2]}
        if [ "$gmaj" -gt 2 ] || { [ "$gmaj" -eq 2 ] && [ "$gmin" -ge 34 ]; }; then
            pass_check "glibc" "$glibc (requires >= 2.34)"
        else
            fail_check "glibc" "$glibc is older than the required 2.34 ABI floor"
        fi
    else
        fail_check "glibc" "could not determine glibc version via getconf (requires >= 2.34)"
    fi

    if [ -r /sys/kernel/btf/vmlinux ]; then
        pass_check "btf" "/sys/kernel/btf/vmlinux readable"
    else
        fail_check "btf" "/sys/kernel/btf/vmlinux is missing or unreadable (CO-RE core sensors require BTF)"
    fi

    if [ -f /sys/fs/cgroup/cgroup.controllers ] && [ -r /sys/fs/cgroup/cgroup.controllers ]; then
        pass_check "cgroup_v2" "unified hierarchy present"
    else
        warn_check "cgroup_v2" "not detected; cgroup volume counters and egress controls will stay unavailable"
    fi

    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        pass_check "systemd" "running (systemctl available)"
    elif [ "$START_SERVICE_CHOICE" = "yes" ]; then
        fail_check "systemd" "not running; cannot enable/start warden.service"
    else
        warn_check "systemd" "not running; installed units will not be active until systemd boots"
    fi

    local tools="sha256sum tar gzip install mktemp awk sed grep chmod chown cp rm mkdir dirname basename id uname getconf df head tr date realpath cut"
    if [ -z "$TARBALL_PATH" ]; then
        tools="$tools curl"
    fi
    if [ "$TEST_MODE" -eq 0 ]; then
        tools="$tools getent groupadd useradd"
    fi
    missing=""
    for tool in $tools; do
        command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
    done
    if [ -n "$missing" ]; then
        fail_check "tools" "missing required command(s):$missing"
    else
        pass_check "tools" "required commands available"
    fi

    need_kib=524288
    avail_tmp=$(df -Pk /tmp 2>/dev/null | awk 'NR==2 {print $4}')
    if [[ "$avail_tmp" =~ ^[0-9]+$ ]] && [ "$avail_tmp" -ge "$need_kib" ]; then
        pass_check "disk_tmp" "$((avail_tmp / 1024)) MiB free under /tmp (need >= 512 MiB)"
    else
        fail_check "disk_tmp" "insufficient free space under /tmp: ${avail_tmp:-unknown} KiB (need 524288 KiB)"
    fi
    path="$PREFIX"
    while [ ! -d "$path" ] && [ "$path" != "/" ]; do
        path=$(dirname -- "$path")
    done
    [ -d "$path" ] || path=/
    avail_target=$(df -Pk "$path" 2>/dev/null | awk 'NR==2 {print $4}')
    if [[ "$avail_target" =~ ^[0-9]+$ ]] && [ "$avail_target" -ge "$need_kib" ]; then
        pass_check "disk_target" "$((avail_target / 1024)) MiB free on $path (need >= 512 MiB)"
    else
        fail_check "disk_target" "insufficient free space on $path: ${avail_target:-unknown} KiB (need 524288 KiB)"
    fi

    if [ -e "$SBINDIR/warden" ] || [ -e "$TARGET_CONFIG" ] || [ -e "$UNIT_DIR/warden.service" ]; then
        warn_check "existing" "existing install detected (binary/config/unit); policy is preserved unless --replace-config"
    else
        pass_check "existing" "no existing binary/config/unit at target paths"
    fi

    if [ -r /sys/fs/selinux/enforce ]; then
        local selinux_state
        selinux_state=$(cat /sys/fs/selinux/enforce 2>/dev/null || echo unknown)
        case "$selinux_state" in
            1) warn_check "selinux" "SELinux is Enforcing; review policy interactions before enabling BPF-LSM guards" ;;
            0) warn_check "selinux" "SELinux is Permissive; BPF-LSM guard behavior is not qualified with SELinux policy" ;;
            *) warn_check "selinux" "SELinux present but state is unreadable; review interactions before arming" ;;
        esac
    elif command -v getenforce >/dev/null 2>&1; then
        local selinux_state
        selinux_state=$(getenforce 2>/dev/null || echo Unknown)
        if [ "$selinux_state" != "Disabled" ]; then
            warn_check "selinux" "SELinux state '$selinux_state'; BPF-LSM guards are not qualified alongside SELinux policy"
        else
            pass_check "selinux" "disabled"
        fi
    else
        pass_check "selinux" "not detected"
    fi

    if [ -r /sys/module/apparmor/parameters/enabled ]; then
        local aa_state
        aa_state=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo unknown)
        if [ "$aa_state" = "Y" ]; then
            warn_check "apparmor" "AppArmor is enabled; review profile interactions before enabling BPF-LSM guards"
        else
            pass_check "apparmor" "not enabled"
        fi
    else
        pass_check "apparmor" "not detected"
    fi
}

preflight_checks
say ""
if [ "$PREQ_FAILURES" -gt 0 ]; then
    fail "preflight failed with $PREQ_FAILURES hard failure(s), $PREQ_WARNINGS warning(s); nothing was changed"
fi
log "preflight PASS (${PREQ_WARNINGS} warning(s))"

# ── dry-run ─────────────────────────────────────────────────────────────────
if [ "$DRY_RUN" -eq 1 ]; then
    if [ -n "$TARBALL_PATH" ]; then
        [ -f "$TARBALL_PATH" ] || fail "local tarball not found: $TARBALL_PATH"
        _expected=${TARBALL_SHA256_OVERRIDE:-$PINNED_TARBALL_SHA256}
        [[ "$_expected" =~ ^[0-9a-f]{64}$ ]] || fail "no pinned tarball SHA-256 is configured"
        _got=$(sha256sum "$TARBALL_PATH" | awk '{print $1}')
        [ "$_got" = "$_expected" ] || fail "local tarball SHA-256 mismatch (expected $_expected, got $_got)"
        log "dry-run: local tarball verified ($_got)"
        log "dry-run: would install profile=${PROFILE:-balanced} mode=${MODE:-observe} bridge=$([ "$BRIDGE_DISABLED" -eq 1 ] && echo off || ([ -n "$BRIDGE_URL" ] && echo configured || echo 'off (interactive choice)')) heartbeat=$([ "$HEARTBEAT_DISABLED" -eq 1 ] && echo off || ([ -n "$HEARTBEAT_URL" ] && echo configured || echo 'off (interactive choice)')) replace_config=$([ "$REPLACE_CONFIG" -eq 1 ] && echo yes || echo no) service=$([ "$START_SERVICE_CHOICE" = "yes" ] && echo 'enable+start (explicit)' || echo 'not enabled or started')"
        log "dry-run: would install under prefix $PREFIX (config target $TARGET_CONFIG); observability/arming defaults stay safe"
    elif [ -n "$ROLLBACK_CONFIG" ]; then
        [ -f "$ROLLBACK_CONFIG" ] || fail "rollback backup not found: $ROLLBACK_CONFIG"
        log "dry-run: would restore $TARGET_CONFIG from $ROLLBACK_CONFIG with atomic validated warden --config-rollback"
    elif [ "$UNINSTALL" -eq 1 ]; then
        log "dry-run: would remove Warden files under prefix $PREFIX; policy at $TARGET_CONFIG and state at $STATE_DIR kept"
    else
        log "dry-run: would download $BASE_URL/$TARBALL_NAME and verify its SHA-256 before extraction"
        log "dry-run: would install profile=${PROFILE:-balanced} mode=${MODE:-observe} bridge=$([ "$BRIDGE_DISABLED" -eq 1 ] && echo off || ([ -n "$BRIDGE_URL" ] && echo configured || echo 'off (interactive choice)')) heartbeat=$([ "$HEARTBEAT_DISABLED" -eq 1 ] && echo off || ([ -n "$HEARTBEAT_URL" ] && echo configured || echo 'off (interactive choice)')) replace_config=$([ "$REPLACE_CONFIG" -eq 1 ] && echo yes || echo no) service=$([ "$START_SERVICE_CHOICE" = "yes" ] && echo 'enable+start (explicit)' || echo 'not enabled or started')"
        log "dry-run: would install under prefix $PREFIX (config target $TARGET_CONFIG); observability/arming defaults stay safe"
    fi
    log "dry-run complete: no changes were made"
    exit 0
fi

# ── root requirement ────────────────────────────────────────────────────────
if [ "$TEST_MODE" -eq 0 ]; then
    [ "$(id -u)" -eq 0 ] || fail "installation/uninstall requires root (re-run with sudo); use --dry-run for a read-only preflight"
fi

# ── interactive helpers ─────────────────────────────────────────────────────
open_tty() {
    [ "$TTY_OPEN" -eq 1 ] && return 0
    if { exec 3</dev/tty; } 2>/dev/null; then
        TTY_OPEN=1
        return 0
    fi
    return 1
}
require_tty_for_interactive() {
    if [ "$NONINTERACTIVE" -eq 0 ]; then
        open_tty || fail "interactive mode needs a terminal (/dev/tty unavailable); pass --non-interactive with explicit flags"
    fi
}
prompt_line() {
    local prompt=$1 default=$2 value
    if [ -n "$default" ]; then
        printf '%s [%s]: ' "$prompt" "$default" >&2
    else
        printf '%s: ' "$prompt" >&2
    fi
    IFS= read -r value <&3 || fail "could not read interactive answer from /dev/tty"
    REPLY=${value:-$default}
}
prompt_yes_no() {
    local prompt=$1 default=$2 value
    while :; do
        printf '%s [%s]: ' "$prompt" "$default" >&2
        IFS= read -r value <&3 || fail "could not read interactive answer from /dev/tty"
        value=${value:-$default}
        case "$value" in
            y|Y|yes|YES) return 0 ;;
            n|N|no|NO) return 1 ;;
            *) printf 'please answer y or n\n' >&2 ;;
        esac
    done
}
prompt_secret() {
    local label=$1 value
    printf '%s (input hidden; blank allowed): ' "$label" >&2
    IFS= read -rs value <&3 || fail "could not read hidden answer from /dev/tty"
    printf '\n' >&2
    REPLY=$value
}

prompt_path() {
    local label=$1 path
    while :; do
        prompt_line "$label" ""
        path=$(abspath "$REPLY")
        if [ -f "$path" ] && [ -r "$path" ] && [ ! -L "$path" ]; then
            printf -v "$2" '%s' "$path"
            REPLY=$path
            return 0
        fi
        printf 'enter a readable, non-symlink absolute file path\n' >&2
    done
}

cleanup() {
    if [ -n "${SECRET_DIR:-}" ] && [ -d "$SECRET_DIR" ]; then
        rm -rf -- "$SECRET_DIR"
    fi
    if [ -n "${WORK_DIR:-}" ] && [ -d "$WORK_DIR" ]; then
        rm -rf -- "$WORK_DIR"
    fi
}
trap cleanup EXIT INT TERM HUP

# ── uninstall confirmation before download ──────────────────────────────────
if [ "$UNINSTALL" -eq 1 ] && [ "$NONINTERACTIVE" -eq 0 ]; then
    require_tty_for_interactive
    prompt_yes_no "Remove Warden under prefix $PREFIX? Policy under $CONFIG_DIR and state are kept" "n" \
        || fail "uninstall cancelled; nothing was removed"
fi
if [ -n "$ROLLBACK_CONFIG" ] && [ "$NONINTERACTIVE" -eq 0 ]; then
    require_tty_for_interactive
    prompt_yes_no "Restore $TARGET_CONFIG from $ROLLBACK_CONFIG?" "n" \
        || fail "config rollback cancelled; nothing was changed"
fi

# ── payload fetch, hash verification and extraction ────────────────────────
# WRD-D-03: Keep executable payload staging in an executable temp dir (never
# /run, which is commonly mounted noexec on Debian/Ubuntu/RHEL). Only the
# non-executed $GEN_CONFIG containing secrets is staged in RAM-backed /run.
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/warden-easy-install.XXXXXX")
chmod 0700 "$WORK_DIR"
PAYLOAD_TARBALL="$WORK_DIR/$TARBALL_NAME"

if [ -n "$TARBALL_PATH" ]; then
    [ -f "$TARBALL_PATH" ] || fail "local tarball not found: $TARBALL_PATH"
    cp -- "$TARBALL_PATH" "$PAYLOAD_TARBALL"
else
    case "$BASE_URL" in
        https://*) _proto="https" ;;
        http://127.0.0.1*|http://localhost*) _proto="http" ;;
        *) fail "refusing non-HTTPS base URL: $BASE_URL" ;;
    esac
    _url="$BASE_URL/$TARBALL_NAME"
    if [ "$_proto" = "https" ]; then
        curl --fail --silent --show-error --location \
            --proto '=https' --proto-redir '=https' --tlsv1.2 \
            --connect-timeout 15 --max-time 600 \
            --output "$PAYLOAD_TARBALL" "$_url" </dev/null \
            || fail "download failed: $_url"
    else
        curl --fail --silent --show-error --location \
            --proto '=http' --proto-redir '=http' \
            --connect-timeout 15 --max-time 600 \
            --output "$PAYLOAD_TARBALL" "$_url" </dev/null \
            || fail "download failed: $_url"
    fi
fi

EXPECTED_TARBALL_SHA=${TARBALL_SHA256_OVERRIDE:-$PINNED_TARBALL_SHA256}
[[ "$EXPECTED_TARBALL_SHA" =~ ^[0-9a-f]{64}$ ]] \
    || fail "no pinned tarball SHA-256 is configured; refusing unverifiable payload"
ACTUAL_TARBALL_SHA=$(sha256sum "$PAYLOAD_TARBALL" | awk '{print $1}')
if [ "$ACTUAL_TARBALL_SHA" != "$EXPECTED_TARBALL_SHA" ]; then
    fail "tarball SHA-256 mismatch: expected $EXPECTED_TARBALL_SHA, got $ACTUAL_TARBALL_SHA; refusing to extract or install"
fi
log "tarball SHA-256 verified: $ACTUAL_TARBALL_SHA"

tar -tzf "$PAYLOAD_TARBALL" >"$WORK_DIR/tar-list.txt" || fail "tarball is not a valid gzip tar archive"
[ -s "$WORK_DIR/tar-list.txt" ] || fail "tarball is empty"
while IFS= read -r entry; do
    case "$entry" in
        "$ARCHIVE_DIR"|"$ARCHIVE_DIR/"*) : ;;
        *) fail "tarball contains an unexpected path: $entry" ;;
    esac
    case "$entry" in
        /*|..|../*|*/..|*/../*|*'/../'*) fail "tarball contains a traversal path: $entry" ;;
    esac
done <"$WORK_DIR/tar-list.txt"
mkdir -p "$WORK_DIR/extract"
tar --no-same-owner --no-same-permissions -xzf "$PAYLOAD_TARBALL" -C "$WORK_DIR/extract" \
    || fail "tarball extraction failed"
if find "$WORK_DIR/extract" -type l -print -quit | grep -q .; then
    fail "tarball contains symlinks; refusing to install"
fi
STAGE="$WORK_DIR/extract/$ARCHIVE_DIR"
[ -d "$STAGE" ] || fail "tarball did not contain expected top-level directory $ARCHIVE_DIR"
[ -x "$STAGE/install.sh" ] || fail "verified tarball is missing executable install.sh"
[ -x "$STAGE/warden" ] || fail "verified tarball is missing executable warden binary"
"$STAGE/install.sh" --verify-only >/dev/null 2>&1 \
    || fail "payload verification failed (SHA256SUMS or pinned binary hash mismatch); refusing to install"
log "payload verified: $("$STAGE/warden" --version)"

inner_common_args() {
    INNER_ARGS=(--prefix "$PREFIX")
    if [ "$TEST_MODE" -eq 1 ]; then
        INNER_ARGS+=(--test-mode --config-dir "$CONFIG_DIR" --unit-dir "$UNIT_DIR" \
            --sysusers-dir "$SYSUSERS_DIR" --state-dir "$STATE_DIR" --doc-dir "$DOC_DIR")
    fi
}

if [ -n "$ROLLBACK_CONFIG" ]; then
    [ -f "$ROLLBACK_CONFIG" ] || fail "rollback backup not found: $ROLLBACK_CONFIG"
    [ -r "$ROLLBACK_CONFIG" ] || fail "rollback backup is not readable: $ROLLBACK_CONFIG"
    [ ! -L "$ROLLBACK_CONFIG" ] || fail "refusing a symlinked rollback backup: $ROLLBACK_CONFIG"
    "$STAGE/warden" --config-rollback --config "$TARGET_CONFIG" --from "$ROLLBACK_CONFIG" \
        || fail "configuration rollback failed; the existing policy was left unchanged by the binary's safety checks"
    log "configuration rollback completed for $TARGET_CONFIG"
    exit 0
fi

if [ "$UNINSTALL" -eq 1 ]; then
    inner_common_args
    INNER_ARGS+=(--uninstall)
    "$STAGE/install.sh" "${INNER_ARGS[@]}"
    exit 0
fi

# ── interactive configuration choices ───────────────────────────────────────
require_tty_for_interactive

if [ "$NONINTERACTIVE" -eq 0 ]; then
    if [ -z "$PROFILE" ]; then
        printf '\nProfiles: essential (minimal observation), balanced (recommended), advanced, hardened, custom (use an existing file)\n' >&2
        while :; do
            prompt_line "Profile" "balanced"
            case "$REPLY" in
                essential|balanced|advanced|hardened) PROFILE=$REPLY; break ;;
                custom) PROFILE=custom; break ;;
                *) printf 'choose essential, balanced, advanced, hardened or custom\n' >&2 ;;
            esac
        done
    fi
    if [ "$PROFILE" = "custom" ] && [ -z "$CONFIG_FILE" ]; then
        while :; do
            prompt_line "Path to existing configuration file" ""
            if [ -n "$REPLY" ] && [ -f "$REPLY" ] && [ ! -L "$REPLY" ] && [ -r "$REPLY" ]; then
                CONFIG_FILE=$(abspath "$REPLY")
                break
            fi
            printf 'enter a readable, non-symlink file path\n' >&2
        done
    fi
    if [ -z "$MODE" ] && [ "$PROFILE" != "custom" ]; then
        while :; do
            prompt_line "Mode (observe|enforce; observe is safest)" "observe"
            case "$REPLY" in
                observe) MODE=observe; break ;;
                enforce)
                    printf 'WARNING: enforce labels the policy as enforce; this installer still leaves arm=false and all responders off.\n' >&2
                    if prompt_yes_no "Keep mode=enforce for this configuration?" "n"; then
                        MODE=enforce
                    else
                        MODE=observe
                    fi
                    break
                    ;;
                *) printf 'choose observe or enforce\n' >&2 ;;
            esac
        done
    fi
    if [ -z "$MODE" ] && [ "$NONINTERACTIVE" -eq 0 ] && [ "$PROFILE" = "custom" ] && [ "$DRY_RUN" -eq 0 ]; then
        : # custom config keeps its own mode unless --mode is supplied
    fi

    if [ "$BRIDGE_DISABLED" -eq 0 ] && [ -z "$BRIDGE_URL" ]; then
        if prompt_yes_no "Configure optional WardenCloud bridge? (safe default: off)" "n"; then
            while :; do
                prompt_line "Bridge ingest URL (http:// private/loopback edge, or https:// with mTLS)" ""
                BRIDGE_URL=$REPLY
                if [[ ( "$BRIDGE_URL" == http://* || "$BRIDGE_URL" == https://* ) ]] \
                   && ! [[ "$BRIDGE_URL" =~ [[:space:][:cntrl:]] ]] \
                   && ! [[ "$BRIDGE_URL" =~ ^https?://[^/]*@ ]]; then
                    break
                fi
                printf 'enter an http:// or https:// URL without credentials, whitespace or control characters\n' >&2
            done
            if [[ "$BRIDGE_URL" == http://* ]]; then
                printf 'WARNING: http:// bridge transport is cleartext; use only a loopback/private-network edge or a tunnel.\n' >&2
            fi
            if [[ "$BRIDGE_URL" == https://* ]] && [ -z "$BRIDGE_TLS_CA" ]; then
                printf 'https:// bridge requires mTLS: provide the CA, client certificate and client key files.\n' >&2
                prompt_path "Bridge mTLS CA certificate path" BRIDGE_TLS_CA
                prompt_path "Bridge mTLS client certificate path" BRIDGE_TLS_CERT
                prompt_path "Bridge mTLS client key path (0600)" BRIDGE_TLS_KEY
                prompt_line "Bridge TLS SNI / server name (blank = URL host)" ""
                BRIDGE_TLS_SNI=$REPLY
            fi
            if [ -z "$BRIDGE_API_KEY_FILE" ] && [ -z "${WARDEN_BRIDGE_API_KEY:-}" ]; then
                prompt_secret "Bridge API key"
                [ -n "$REPLY" ] || fail "bridge API key must not be blank"
                WARDEN_BRIDGE_API_KEY=$REPLY
                unset REPLY
            fi
            if [ -z "$BRIDGE_HOST" ]; then
                prompt_line "Bridge host label" "$(hostname 2>/dev/null || echo warden-host)"
                BRIDGE_HOST=$REPLY
            fi
        fi
    fi
    if [ "$BRIDGE_DISABLED" -eq 0 ] && [ -n "$BRIDGE_URL" ] && [ -z "$BRIDGE_HOST" ]; then
        prompt_line "Bridge host label" "$(hostname 2>/dev/null || echo warden-host)"
        BRIDGE_HOST=$REPLY
    fi
    if [ "$BRIDGE_DISABLED" -eq 0 ] && [ -n "$BRIDGE_URL" ] && \
       [ -z "$BRIDGE_API_KEY_FILE" ] && [ -z "${WARDEN_BRIDGE_API_KEY:-}" ]; then
        prompt_secret "Bridge API key"
        [ -n "$REPLY" ] || fail "bridge API key must not be blank"
        WARDEN_BRIDGE_API_KEY=$REPLY
        unset REPLY
    fi

    if [ "$HEARTBEAT_DISABLED" -eq 0 ] && [ -z "$HEARTBEAT_URL" ]; then
        if prompt_yes_no "Configure optional dead-man's-switch heartbeat? (safe default: off)" "n"; then
            while :; do
                prompt_line "Heartbeat URL (http:// private/loopback collector, or https:// with mTLS)" ""
                HEARTBEAT_URL=$REPLY
                if [[ ( "$HEARTBEAT_URL" == http://* || "$HEARTBEAT_URL" == https://* ) ]] \
                   && ! [[ "$HEARTBEAT_URL" =~ [[:space:][:cntrl:]] ]] \
                   && ! [[ "$HEARTBEAT_URL" =~ ^https?://[^/]*@ ]]; then
                    break
                fi
                printf 'enter an http:// or https:// URL without credentials, whitespace or control characters\n' >&2
            done
            if [[ "$HEARTBEAT_URL" == http://* ]]; then
                printf 'WARNING: http:// heartbeat transport is cleartext; use only a loopback/private-network collector or a tunnel.\n' >&2
            fi
            if [[ "$HEARTBEAT_URL" == https://* ]] && [ -z "$HEARTBEAT_TLS_CA" ]; then
                printf 'https:// heartbeat requires mTLS: provide the CA, client certificate and client key files.\n' >&2
                prompt_path "Heartbeat mTLS CA certificate path" HEARTBEAT_TLS_CA
                prompt_path "Heartbeat mTLS client certificate path" HEARTBEAT_TLS_CERT
                prompt_path "Heartbeat mTLS client key path (0600)" HEARTBEAT_TLS_KEY
                prompt_line "Heartbeat TLS SNI / server name (blank = URL host)" ""
                HEARTBEAT_TLS_SNI=$REPLY
            fi
            if [ -z "$HEARTBEAT_SECRET_FILE" ] && [ -z "${WARDEN_HEARTBEAT_SECRET:-}" ]; then
                prompt_secret "Heartbeat shared secret"
                WARDEN_HEARTBEAT_SECRET=$REPLY
                unset REPLY
            fi
            if [ -z "$HEARTBEAT_INTERVAL" ]; then
                while :; do
                    prompt_line "Heartbeat interval seconds" "30"
                    HEARTBEAT_INTERVAL=$REPLY
                    if [[ "$HEARTBEAT_INTERVAL" =~ ^[1-9][0-9]*$ ]]; then
                        break
                    fi
                    printf 'enter a positive integer number of seconds\n' >&2
                done
            fi
        fi
    fi

    if [ -z "$START_SERVICE_CHOICE" ]; then
        if prompt_yes_no "Enable and start warden.service now? (safe default: no)" "n"; then
            START_SERVICE_CHOICE=yes
        else
            START_SERVICE_CHOICE=no
        fi
    fi
fi

# Non-interactive defaults.
PROFILE=${PROFILE:-balanced}
if [ -z "$MODE" ] && [ "$PROFILE" != "custom" ]; then
    MODE=observe
fi
START_SERVICE_CHOICE=${START_SERVICE_CHOICE:-no}
BRIDGE_HOST=${BRIDGE_HOST:-$(hostname 2>/dev/null || echo warden-host)}
HEARTBEAT_INTERVAL=${HEARTBEAT_INTERVAL:-30}

# Required secret/auth decisions in non-interactive mode.
if [ "$BRIDGE_DISABLED" -eq 0 ] && [ -n "$BRIDGE_URL" ]; then
    if [ -z "$BRIDGE_API_KEY_FILE" ] && [ -z "${WARDEN_BRIDGE_API_KEY:-}" ]; then
        fail "--bridge-url requires --bridge-api-key-file FILE or WARDEN_BRIDGE_API_KEY (never passed as a visible argument)"
    fi
fi
if [ "$HEARTBEAT_DISABLED" -eq 0 ] && [ -n "$HEARTBEAT_URL" ]; then
    if [ -n "$HEARTBEAT_SECRET_FILE" ]; then :; elif [ -z "${WARDEN_HEARTBEAT_SECRET:-}" ]; then
        log "heartbeat: configured without a shared secret (unsigned beats are spoofable; supply --heartbeat-secret-file for HMAC)"
    fi
fi

# ── generate, augment and validate configuration ────────────────────────────
if [ "$(id -u)" -eq 0 ] && [ -d /run ] && [ -w /run ]; then
    SECRET_DIR=$(mktemp -d /run/warden-easy-secret.XXXXXX)
    chmod 0700 "$SECRET_DIR"
    GEN_CONFIG="$SECRET_DIR/warden.toml"
else
    GEN_CONFIG="$WORK_DIR/warden.toml"
fi
umask 077
: >"$GEN_CONFIG"
chmod 0600 "$GEN_CONFIG"
if [ "$PROFILE" = "custom" ]; then
    [ -n "$CONFIG_FILE" ] || fail "--profile custom requires --config FILE"
    cp -- "$CONFIG_FILE" "$GEN_CONFIG"
else
    "$STAGE/warden" --profile "$PROFILE" >"$GEN_CONFIG" 2>"$WORK_DIR/profile.err" \
        || { cat "$WORK_DIR/profile.err" >&2; fail "profile generation failed for '$PROFILE'"; }
fi
chmod 0600 "$GEN_CONFIG"

if [ -n "$MODE" ]; then
    awk -v want="mode = \"$MODE\"" '
        BEGIN { done = 0 }
        !done && /^mode = "(observe|enforce)"$/ { print want; done = 1; next }
        { print }
        END { if (!done) exit 42 }
    ' "$GEN_CONFIG" >"$GEN_CONFIG.tmp" || {
        rm -f "$GEN_CONFIG.tmp"
        fail "configuration has no top-level mode = \"observe|enforce\" line; use --config directly instead of --mode"
    }
    mv -f "$GEN_CONFIG.tmp" "$GEN_CONFIG"
    chmod 0600 "$GEN_CONFIG"
fi
umask 0022

load_secret_file() {
    local path=$1 label=$2 value mode
    [ -f "$path" ] && [ -r "$path" ] || fail "$label file is not readable: $path"
    mode=$(stat -c '%a' "$path" 2>/dev/null || echo 600)
    case "$mode" in
        *00) : ;;
        *) printf 'warden-install: WARNING: %s file %s has mode %s; use 0600 to limit local disclosure\n' "$label" "$path" "$mode" >&2 ;;
    esac
    value=$(cat -- "$path") || fail "could not read $label file"
    if [[ "$value" == *$'\n'* || "$value" == *$'\r'* ]]; then
        fail "$label file must contain a single line"
    fi
    [ -n "$value" ] || fail "$label file is empty"
    printf '%s' "$value"
}

toml_escape() {
    local s=$1
    if [[ "$s" =~ [[:cntrl:]] ]]; then
        return 1
    fi
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    printf '%s' "$s"
}

BRIDGE_API_KEY=""
HEARTBEAT_SECRET=""
if [ "$BRIDGE_DISABLED" -eq 0 ] && [ -n "$BRIDGE_URL" ]; then
    if [ -n "$BRIDGE_API_KEY_FILE" ]; then
        BRIDGE_API_KEY=$(load_secret_file "$BRIDGE_API_KEY_FILE" "bridge API key")
    else
        BRIDGE_API_KEY=${WARDEN_BRIDGE_API_KEY:-}
    fi
    [ -n "$BRIDGE_API_KEY" ] || fail "bridge API key is empty"
    if grep -q '^\[bridge\]' "$GEN_CONFIG"; then
        fail "configuration already contains a [bridge] table; remove it or edit the custom config directly"
    fi
    _esc_url=$(toml_escape "$BRIDGE_URL") || fail "bridge URL contains control characters"
    _esc_key=$(toml_escape "$BRIDGE_API_KEY") || fail "bridge API key contains control characters"
    _esc_host=$(toml_escape "$BRIDGE_HOST") || fail "bridge host contains control characters"
    {
        printf '\n[bridge]\n'
        printf 'url = "%s"\n' "$_esc_url"
        printf 'api_key = "%s"\n' "$_esc_key"
        printf 'host = "%s"\n' "$_esc_host"
        if [ "$BRIDGE_ALLOW_PUBLIC_PLAINTEXT" -eq 1 ]; then
            printf 'allow_public_plaintext = true\n'
        fi
        if [ -n "$BRIDGE_TLS_CA" ]; then
            _esc_ca=$(toml_escape "$BRIDGE_TLS_CA") || fail "bridge TLS CA path contains control characters"
            _esc_cert=$(toml_escape "$BRIDGE_TLS_CERT") || fail "bridge TLS certificate path contains control characters"
            _esc_keyfile=$(toml_escape "$BRIDGE_TLS_KEY") || fail "bridge TLS key path contains control characters"
            printf 'tls_ca_file = "%s"\n' "$_esc_ca"
            printf 'tls_cert_file = "%s"\n' "$_esc_cert"
            printf 'tls_key_file = "%s"\n' "$_esc_keyfile"
            unset _esc_ca _esc_cert _esc_keyfile
        fi
        if [ -n "$BRIDGE_TLS_SNI" ]; then
            _esc_sni=$(toml_escape "$BRIDGE_TLS_SNI") || fail "bridge TLS SNI contains control characters"
            printf 'tls_sni = "%s"\n' "$_esc_sni"
            unset _esc_sni
        fi
    } >>"$GEN_CONFIG"
    unset _esc_key BRIDGE_API_KEY WARDEN_BRIDGE_API_KEY
fi
if [ "$HEARTBEAT_DISABLED" -eq 0 ] && [ -n "$HEARTBEAT_URL" ]; then
    if [ -n "$HEARTBEAT_SECRET_FILE" ]; then
        HEARTBEAT_SECRET=$(load_secret_file "$HEARTBEAT_SECRET_FILE" "heartbeat secret")
    else
        HEARTBEAT_SECRET=${WARDEN_HEARTBEAT_SECRET:-}
    fi
    if grep -q '^\[heartbeat\]' "$GEN_CONFIG"; then
        fail "configuration already contains a [heartbeat] table; remove it or edit the custom config directly"
    fi
    [[ "$HEARTBEAT_INTERVAL" =~ ^[1-9][0-9]*$ ]] || fail "heartbeat interval must be a positive integer"
    _esc_url=$(toml_escape "$HEARTBEAT_URL") || fail "heartbeat URL contains control characters"
    {
        printf '\n[heartbeat]\n'
        printf 'url = "%s"\n' "$_esc_url"
        printf 'interval_secs = %s\n' "$HEARTBEAT_INTERVAL"
        if [ "$HEARTBEAT_ALLOW_PUBLIC_PLAINTEXT" -eq 1 ]; then
            printf 'allow_public_plaintext = true\n'
        fi
        if [ -n "$HEARTBEAT_SECRET" ]; then
            _esc_secret=$(toml_escape "$HEARTBEAT_SECRET") || fail "heartbeat secret contains control characters"
            printf 'secret = "%s"\n' "$_esc_secret"
            unset _esc_secret
        fi
        if [ -n "$HEARTBEAT_TLS_CA" ]; then
            _esc_ca=$(toml_escape "$HEARTBEAT_TLS_CA") || fail "heartbeat TLS CA path contains control characters"
            _esc_cert=$(toml_escape "$HEARTBEAT_TLS_CERT") || fail "heartbeat TLS certificate path contains control characters"
            _esc_keyfile=$(toml_escape "$HEARTBEAT_TLS_KEY") || fail "heartbeat TLS key path contains control characters"
            printf 'tls_ca_file = "%s"\n' "$_esc_ca"
            printf 'tls_cert_file = "%s"\n' "$_esc_cert"
            printf 'tls_key_file = "%s"\n' "$_esc_keyfile"
            unset _esc_ca _esc_cert _esc_keyfile
        fi
        if [ -n "$HEARTBEAT_TLS_SNI" ]; then
            _esc_sni=$(toml_escape "$HEARTBEAT_TLS_SNI") || fail "heartbeat TLS SNI contains control characters"
            printf 'tls_sni = "%s"\n' "$_esc_sni"
            unset _esc_sni
        fi
    } >>"$GEN_CONFIG"
    unset _esc_url HEARTBEAT_SECRET WARDEN_HEARTBEAT_SECRET
fi
chmod 0600 "$GEN_CONFIG"

if ! "$STAGE/warden" --config-validate --strict --config "$GEN_CONFIG" >/dev/null 2>&1; then
    fail "generated configuration failed strict validation; no files were installed (verify values separately; secrets are never printed by this installer)"
fi
log "configuration validated: profile=$PROFILE mode=$(grep -m1 '^mode = ' "$GEN_CONFIG" | sed -E 's/^mode = "([^"]+)"$/\1/' || true) bridge=$([ -n "$BRIDGE_URL" ] && [ "$BRIDGE_DISABLED" -eq 0 ] && echo configured || echo off) heartbeat=$([ -n "$HEARTBEAT_URL" ] && [ "$HEARTBEAT_DISABLED" -eq 0 ] && echo configured || echo off)"

# ── summary and confirmation ────────────────────────────────────────────────
say ""
log "summary: version=$WARDEN_VERSION prefix=$PREFIX profile=$PROFILE mode=${MODE:-from-config}"
if [ -f "$TARGET_CONFIG" ]; then
    log "summary: existing policy at $TARGET_CONFIG will be preserved; the generated policy is written to $TARGET_CONFIG.sample"
    if [ "$REPLACE_CONFIG" -eq 1 ]; then
        log "summary: --replace-config requested: existing policy will be backed up atomically before replacement"
    fi
else
    log "summary: policy will be installed at $TARGET_CONFIG"
fi
log "summary: service enable/start=$([ "$START_SERVICE_CHOICE" = "yes" ] && echo requested || echo no)"
if [ "$NONINTERACTIVE" -eq 0 ]; then
    if ! prompt_yes_no "Proceed with installation? (safe default: no)" "n"; then
        fail "installation cancelled; nothing was changed"
    fi
fi

# ── install through the verified tarball installer ──────────────────────────
inner_common_args
INNER_ARGS+=(--config "$GEN_CONFIG")
if [ "$REPLACE_CONFIG" -eq 1 ]; then
    INNER_ARGS+=(--replace-config)
fi
"$STAGE/install.sh" "${INNER_ARGS[@]}"
# Remove staged config (which may contain plaintext secrets) immediately rather
# than waiting for the EXIT trap (WRD-P-09 / WRD-D-03).
rm -f -- "$GEN_CONFIG"
if [ -n "${SECRET_DIR:-}" ] && [ -d "$SECRET_DIR" ]; then
    rm -rf -- "$SECRET_DIR"
    SECRET_DIR=""
fi

if [ "$START_SERVICE_CHOICE" = "yes" ]; then
    [ "$TEST_MODE" -eq 0 ] || fail "internal error: test-mode cannot start service"
    command -v systemctl >/dev/null 2>&1 || fail "systemctl not available; cannot enable/start warden.service"
    systemctl daemon-reload
    systemctl enable --now warden.service
    log "service: enabled and started (explicitly requested)"
else
    log "service: not enabled or started; review $TARGET_CONFIG, then run: systemctl daemon-reload && systemctl enable --now warden"
fi
log "done: verify with '$SBINDIR/warden --check --strict --config $TARGET_CONFIG'"
