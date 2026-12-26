#!/usr/bin/env bash
# WARDEN MISSION 16 — guided, idempotent installation and maintenance CLI.
#
# This extends (does not replace) the existing `make install` path: it uses the
# same binary, sample config and systemd units, writes no new policy format, and
# never enables or starts a service unless explicitly asked to do so.
#
# Safe defaults:
#   * without --yes/--unattended it is a PREVIEW and writes nothing;
#   * an existing config is preserved; a new sample is installed beside it;
#   * system directories are only touched when the operator explicitly confirms;
#   * uninstall removes only WARDEN's known files and keeps operator policy;
#   * no secret value is printed.
set -euo pipefail

PROFILE=""
PREFIX="/usr/local"
CONFIG_DIR="/etc/warden"
UNIT_DIR="/etc/systemd/system"
DOC_DIR=""
BINARY=""
CONFIG_SOURCE=""
UNIT_SOURCE=""
YES=0
UNATTENDED=0
REPLACE_CONFIG=0
ENABLE_SERVICE=0
UNINSTALL=0
SELF_TEST=0
TEST_MODE=0

log() { printf 'warden-install: %s\n' "$*"; }
fail() { printf 'warden-install: ERROR: %s\n' "$*" >&2; exit 1; }
usage() {
  sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
  cat <<'EOF'

Usage:
  install_wizard.sh --profile essential|balanced|advanced|hardened|custom
                    [--binary PATH] [--config-source PATH]
                    [--prefix DIR] [--config-dir DIR] [--unit-dir DIR] [--doc-dir DIR]
                    [--yes] [--unattended] [--replace-config] [--enable-service]
                    [--self-test] [--test-mode]
  install_wizard.sh --uninstall [--prefix DIR] [--config-dir DIR] [--unit-dir DIR]
                    [--doc-dir DIR] [--yes] [--unattended]

Default is a read-only preview. --unattended implies --yes and requires --profile.
--replace-config overwrites an existing config only after a verified backup.
--enable-service is the only option that calls systemctl; it is never implied.
--test-mode permits unprivileged installation into /tmp-only targets for CI; it cannot enable services.
EOF
}

while (($#)); do
  case "$1" in
    --profile) PROFILE="${2:-}" ; shift 2 ;;
    --prefix) PREFIX="${2:-}" ; shift 2 ;;
    --config-dir) CONFIG_DIR="${2:-}" ; shift 2 ;;
    --unit-dir) UNIT_DIR="${2:-}" ; shift 2 ;;
    --doc-dir) DOC_DIR="${2:-}" ; shift 2 ;;
    --binary) BINARY="${2:-}" ; shift 2 ;;
    --config-source) CONFIG_SOURCE="${2:-}" ; shift 2 ;;
    --unit-source) UNIT_SOURCE="${2:-}" ; shift 2 ;;
    --yes) YES=1 ; shift ;;
    --unattended) UNATTENDED=1; YES=1; shift ;;
    --replace-config) REPLACE_CONFIG=1 ; shift ;;
    --enable-service) ENABLE_SERVICE=1 ; shift ;;
    --self-test) SELF_TEST=1 ; shift ;;
    --test-mode) TEST_MODE=1 ; shift ;;
    --uninstall) UNINSTALL=1 ; shift ;;
    --help|-h) usage; exit 0 ;;
    *) fail "unknown argument: $1" ;;
  esac
done

if ((UNATTENDED)) && [[ -z "$PROFILE" ]] && ((UNINSTALL == 0)); then
  fail "--unattended requires an explicit --profile"
fi
UID_NOW_EARLY="$(id -u)"
if [[ -z "$DOC_DIR" ]]; then DOC_DIR="$PREFIX/share/doc/warden"; fi
if [[ "$PREFIX" == "/" || "$CONFIG_DIR" == "/" || "$UNIT_DIR" == "/" ]]; then
  fail "refusing '/' as an installation root"
fi
SBINDIR_CHECK="$PREFIX/sbin"
LIBEXEC_DIR="$PREFIX/libexec/warden"
# R33-T3-05: Reject symlinked ancestors unconditionally (not only in --test-mode),
# while tolerating standard root-owned FHS compatibility symlinks (/lib, /lib64, /bin, /sbin, /var/run).
check_no_symlink_ancestors() {
  local cur="$1"
  while [[ -n "$cur" && "$cur" != "/" && "$cur" != "." ]]; do
    if [[ -L "$cur" ]]; then
      case "$cur" in
        /lib|/lib64|/bin|/sbin|/var/run) ;;
        *) fail "refusing symlinked path component: $cur (in $1)" ;;
      esac
    fi
    local parent
    parent="$(dirname -- "$cur")"
    [[ "$parent" == "$cur" ]] && break
    cur="$parent"
  done
}

for p in "$PREFIX" "$SBINDIR_CHECK" "$LIBEXEC_DIR" "$CONFIG_DIR" "$UNIT_DIR" "$DOC_DIR"; do
  [[ "$p" == *".."* ]] && fail "refusing a path containing '..': $p"
  # WRD-30 / WARDEN-V6-31 / R33-T3-05: Refuse symlinked installation targets and ancestors unconditionally.
  [[ -L "$p" ]] && fail "refusing symlink target directory: $p"
  check_no_symlink_ancestors "$p"
done
if ((ENABLE_SERVICE && UNINSTALL)); then fail "--enable-service is invalid with --uninstall"; fi

# H-21: Enforce --test-mode canonical /tmp containment BEFORE --uninstall so
# symlinked or non-/tmp targets cannot escape during test-mode uninstall.
if ((TEST_MODE)); then
  for p in "$PREFIX" "$SBINDIR_CHECK" "$LIBEXEC_DIR" "$CONFIG_DIR" "$UNIT_DIR" "$DOC_DIR"; do
    resolved="$(realpath -m -- "$p")"
    [[ "$resolved" == /tmp/* ]] || fail "--test-mode targets must all resolve under /tmp: $p -> $resolved"
  done
  if ((ENABLE_SERVICE)); then fail "--test-mode cannot enable or start services"; fi
fi

# Uninstall is handled before binary/config generation: it needs no profile,
# never validates a new policy, and must work even if the binary is gone.
if ((UNINSTALL)); then
  SBINDIR_EARLY="$PREFIX/sbin"
  TARGET_BIN_EARLY="$SBINDIR_EARLY/warden"
  TARGET_UNIT_EARLY="$UNIT_DIR/warden.service"
  TARGET_DEADMAN_EARLY="$UNIT_DIR/warden-deadman@.service"
  TARGET_GRANT_EARLY="$UNIT_DIR/warden-tracefs.service"
  TARGET_GRANT_HELPER_EARLY="$LIBEXEC_DIR/warden-tracefs-grant"
  TARGET_BROKER_UNIT_EARLY="$UNIT_DIR/warden-bpf.service"
  TARGET_BROKER_SOCKET_EARLY="$UNIT_DIR/warden-bpf.socket"
  TARGET_PRIV_UNIT_EARLY="$UNIT_DIR/warden-priv.service"
  TARGET_PRIV_SOCKET_EARLY="$UNIT_DIR/warden-priv.socket"
  TARGET_BROKER_IDS_EARLY="$CONFIG_DIR/broker-ids.env"
  TARGET_DOC_EARLY="$DOC_DIR/README.md"
  if ((UID_NOW_EARLY != 0)) && ((YES == 0)) && ((TEST_MODE == 0)); then
    log "preview only: uninstall requires root or --yes; nothing removed"
    exit 0
  fi
  for target_early in "$TARGET_BIN_EARLY" "$TARGET_UNIT_EARLY" "$TARGET_DEADMAN_EARLY" "$TARGET_GRANT_EARLY" "$TARGET_GRANT_HELPER_EARLY" "$TARGET_BROKER_UNIT_EARLY" "$TARGET_BROKER_SOCKET_EARLY" "$TARGET_PRIV_UNIT_EARLY" "$TARGET_PRIV_SOCKET_EARLY" "$TARGET_BROKER_IDS_EARLY" "$TARGET_DOC_EARLY"; do
    [[ -L "$target_early" ]] && fail "refusing to remove symlink target file: $target_early"
    if ((TEST_MODE)); then
      resolved="$(realpath -m -- "$target_early")"
      [[ "$resolved" == /tmp/* ]] || fail "--test-mode uninstall target escapes /tmp: $target_early -> $resolved"
    fi
  done
  if ((YES == 0)); then
    read -r -p "Type UNINSTALL to remove only $TARGET_BIN_EARLY, $TARGET_UNIT_EARLY, $TARGET_DEADMAN_EARLY, $TARGET_GRANT_EARLY, $TARGET_GRANT_HELPER_EARLY, $TARGET_BROKER_UNIT_EARLY, $TARGET_BROKER_SOCKET_EARLY, $TARGET_PRIV_UNIT_EARLY, $TARGET_PRIV_SOCKET_EARLY, $TARGET_BROKER_IDS_EARLY and $TARGET_DOC_EARLY: " ANSWER
    [[ "$ANSWER" == "UNINSTALL" ]] || fail "authorization not given; nothing removed"
  fi
  # Stop the guardian (which stops the grant through PartOf=) and restore the
  # recorded tracefs owner/mode before the units and helper disappear. A direct
  # restore covers a host where the unit was already unloaded but the grant is
  # still mounted; both steps are idempotent.
  if ((TEST_MODE == 0)) && ((UID_NOW_EARLY == 0)); then
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
      systemctl stop warden.service 2>/dev/null || true
      systemctl stop warden-bpf.service 2>/dev/null || true
      systemctl stop warden-priv.service 2>/dev/null || true
      systemctl stop warden-priv.socket 2>/dev/null || true
      systemctl stop warden-bpf.socket 2>/dev/null || true
      systemctl stop warden-tracefs.service 2>/dev/null || true
      systemctl disable warden.service 2>/dev/null || true
      systemctl disable warden-bpf.service 2>/dev/null || true
      systemctl disable warden-bpf.socket 2>/dev/null || true
      systemctl disable warden-priv.service 2>/dev/null || true
      systemctl disable warden-priv.socket 2>/dev/null || true
    fi
    if [[ -x "$TARGET_GRANT_HELPER_EARLY" ]]; then
      "$TARGET_GRANT_HELPER_EARLY" restore 2>/dev/null \
        || log "uninstall: tracefs grant restore reported an error; inspect the mount manually"
    fi
  elif ((TEST_MODE == 0)); then
    log "uninstall: not root; skipped stopping units and restoring the tracefs grant"
  fi
  rm -f "$TARGET_BIN_EARLY" "$TARGET_UNIT_EARLY" "$TARGET_DEADMAN_EARLY" \
    "$TARGET_GRANT_EARLY" "$TARGET_GRANT_HELPER_EARLY" \
    "$TARGET_BROKER_UNIT_EARLY" "$TARGET_BROKER_SOCKET_EARLY" \
    "$TARGET_PRIV_UNIT_EARLY" "$TARGET_PRIV_SOCKET_EARLY" \
    "$TARGET_BROKER_IDS_EARLY" "$TARGET_DOC_EARLY"
  rmdir "$LIBEXEC_DIR" 2>/dev/null || true
  rmdir "$DOC_DIR" 2>/dev/null || true
  log "uninstall: removed WARDEN binary, helper, units and docs; policy under $CONFIG_DIR was kept"
  log "uninstall: run 'systemctl daemon-reload' if the removed units were registered"
  exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
if [[ -z "$BINARY" ]]; then
  if [[ -x "$REPO_DIR/target/release/warden" ]]; then
    BINARY="$REPO_DIR/target/release/warden"
  elif [[ -x "$REPO_DIR/target/debug/warden" ]]; then
    BINARY="$REPO_DIR/target/debug/warden"
  else
    fail "no warden binary found; build first with 'make' and rerun"
  fi
fi
if [[ -z "$CONFIG_SOURCE" ]]; then CONFIG_SOURCE="$REPO_DIR/config/warden.toml"; fi
if [[ -z "$UNIT_SOURCE" ]]; then UNIT_SOURCE="$REPO_DIR/systemd/warden.service"; fi
[[ -x "$BINARY" ]] || fail "binary is not executable: $BINARY"
[[ -r "$CONFIG_SOURCE" ]] || fail "config source is not readable: $CONFIG_SOURCE"
[[ -r "$UNIT_SOURCE" ]] || fail "unit source is not readable: $UNIT_SOURCE"

SBINDIR="$PREFIX/sbin"
TARGET_BIN="$SBINDIR/warden"
TARGET_CONF="$CONFIG_DIR/warden.toml"
TARGET_SAMPLE="$CONFIG_DIR/warden.toml.sample"
TARGET_UNIT="$UNIT_DIR/warden.service"
TARGET_BROKER_UNIT="$UNIT_DIR/warden-bpf.service"
TARGET_BROKER_SOCKET="$UNIT_DIR/warden-bpf.socket"
TARGET_PRIV_UNIT="$UNIT_DIR/warden-priv.service"
TARGET_PRIV_SOCKET="$UNIT_DIR/warden-priv.socket"
TARGET_BROKER_IDS="$CONFIG_DIR/broker-ids.env"
TARGET_DOC="$DOC_DIR/README.md"

# ── 1-10: environment assessment (read-only) ───────────────────────────────
# /etc/os-release is a host file, not a script input (SC1091 is not applicable).
# shellcheck disable=SC1091
OS_NAME="$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}" || echo unknown)"
ARCH="$(uname -m)"
KERNEL="$(uname -r)"
CGROUP="UNAVAILABLE"
[[ -r /sys/fs/cgroup/cgroup.controllers ]] && CGROUP="VERIFIED"
BTF="UNAVAILABLE"
[[ -r /sys/kernel/btf/vmlinux ]] && BTF="VERIFIED"
LSM="$(tr ',' ' ' 2>/dev/null < /sys/kernel/security/lsm || true)"
BPF_LSM="UNKNOWN"
[[ " $LSM " == *" bpf "* ]] && BPF_LSM="VERIFIED"
UID_NOW="$(id -u)"
MEM_KB="$(awk '/MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
CPU_COUNT="$(nproc 2>/dev/null || echo unknown)"
PERF_PARANOID="$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || echo unknown)"

log "assessment: os=$OS_NAME arch=$ARCH kernel=$KERNEL"
log "assessment: BTF=$BTF cgroup_v2=$CGROUP bpf_lsm=$BPF_LSM perf_event_paranoid=$PERF_PARANOID"
log "assessment: cpus=$CPU_COUNT mem_available_kib=$MEM_KB euid=$UID_NOW"
if [[ -n "$PROFILE" && "$PROFILE" != custom ]]; then
  RECOMMENDED="$PROFILE"
else
  RECOMMENDED="balanced"
  [[ "$BTF" != "VERIFIED" ]] && RECOMMENDED="essential"
fi
log "profile: selected=${PROFILE:-$RECOMMENDED} (recommended=$RECOMMENDED)"
if [[ "$BPF_LSM" != "VERIFIED" ]]; then
  log "capability note: bpf LSM not verified; guarded-file denial will not be armed by any profile"
fi
if [[ "$CGROUP" != "VERIFIED" ]]; then
  log "capability note: cgroup v2 not verified; volume counters and egress enforcement stay off"
fi
if ((UID_NOW != 0)) && ((YES)) && ((TEST_MODE == 0)); then
  fail "installation requires root (euid=$UID_NOW); preview is available without root, or use --test-mode with /tmp-only targets"
fi

WORK_DIR="$(mktemp -d /tmp/warden-install.XXXXXXXX)"
cleanup() { rm -rf "$WORK_DIR"; }
trap cleanup EXIT
GENERATED="$WORK_DIR/warden.generated.toml"
if [[ -n "$PROFILE" && "$PROFILE" != custom ]]; then
  "$BINARY" --profile "$PROFILE" >"$GENERATED" \
    || fail "profile generation failed for $PROFILE"
else
  cp "$CONFIG_SOURCE" "$GENERATED"
  chmod 0600 "$GENERATED"
fi
"$BINARY" --config-validate --strict --config "$GENERATED" >"$WORK_DIR/validate.txt" 2>&1 \
  || { cat "$WORK_DIR/validate.txt" >&2; fail "intended configuration did not validate"; }
log "validation: intended configuration PASS (see generated profile notes above)"
log "preview: binary $BINARY -> $TARGET_BIN (0755)"
log "preview: config $GENERATED -> $TARGET_CONF (0600; existing config is preserved)"
log "preview: sample -> $TARGET_SAMPLE (0600)"
log "preview: unit $UNIT_SOURCE -> $TARGET_UNIT (0644)"
log "preview: unit $REPO_DIR/systemd/warden-tracefs.service -> $UNIT_DIR/warden-tracefs.service (0644)"
log "preview: opt-in broker unit $REPO_DIR/systemd/warden-bpf.service -> $TARGET_BROKER_UNIT (0644; not enabled)"
log "preview: opt-in broker socket $REPO_DIR/systemd/warden-bpf.socket -> $TARGET_BROKER_SOCKET (0644; not enabled)"
log "preview: opt-in responder broker unit $REPO_DIR/systemd/warden-priv.service -> $TARGET_PRIV_UNIT (0644; not enabled)"
log "preview: opt-in responder broker socket $REPO_DIR/systemd/warden-priv.socket -> $TARGET_PRIV_SOCKET (0644; not enabled)"
log "preview: broker account ids -> $TARGET_BROKER_IDS (0640 root:warden; required only when opting into a broker split)"
log "preview: helper $REPO_DIR/scripts/warden-tracefs-grant.sh -> $LIBEXEC_DIR/warden-tracefs-grant (0755)"
log "preview: docs -> $TARGET_DOC (0644)"
log "preview: service enable/start = $([[ $ENABLE_SERVICE -eq 1 ]] && echo requested || echo no)"
log "preview: uninstall removes only $TARGET_BIN, the tracefs grant helper, the installed units and installed docs; keeps $TARGET_CONF"

if ((YES == 0)); then
  read -r -p "Type INSTALL to apply this preview: " ANSWER
  [[ "$ANSWER" == "INSTALL" ]] || fail "authorization not given; nothing changed"
fi

TARGET_DEADMAN="$UNIT_DIR/warden-deadman@.service"
TARGET_GRANT="$UNIT_DIR/warden-tracefs.service"
TARGET_GRANT_HELPER="$LIBEXEC_DIR/warden-tracefs-grant"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
TARGET_BACKUP="$TARGET_CONF.before-wizard.$STAMP"
for target_file in "$SBINDIR" "$LIBEXEC_DIR" "$TARGET_BIN" "$TARGET_CONF" "$TARGET_SAMPLE" "$TARGET_UNIT" "$TARGET_DEADMAN" "$TARGET_GRANT" "$TARGET_GRANT_HELPER" "$TARGET_BROKER_UNIT" "$TARGET_BROKER_SOCKET" "$TARGET_PRIV_UNIT" "$TARGET_PRIV_SOCKET" "$TARGET_BROKER_IDS" "$TARGET_DOC" "$TARGET_BACKUP"; do
  [[ -L "$target_file" ]] && fail "refusing to overwrite symlink target: $target_file"
  if ((TEST_MODE)); then
    resolved="$(realpath -m -- "$target_file")"
    [[ "$resolved" == /tmp/* ]] || fail "--test-mode target escapes /tmp: $target_file -> $resolved"
  fi
done
# W8-L29: Idempotently provision dedicated `warden:warden` system account
# and enforce 0750 root:warden on $CONFIG_DIR + 0640 root:warden on warden.toml
# when installing as root outside --test-mode.
CONF_MODE="0600"
CONF_OWNER_ARGS=()
if ((UID_NOW == 0)) && ((TEST_MODE == 0)); then
  if ! getent group warden >/dev/null 2>&1; then
    groupadd --system warden
  fi
  if ! id -u warden >/dev/null 2>&1; then
    useradd --system --gid warden --home-dir /var/lib/warden --no-create-home --shell /usr/sbin/nologin warden
  fi
  # H-01: the optional responder broker runs under its own account so the core
  # cannot authenticate as it or signal it through the broker's fixed verbs.
  if ! getent group warden-priv >/dev/null 2>&1; then
    groupadd --system warden-priv
  fi
  if ! id -u warden-priv >/dev/null 2>&1; then
    useradd --system --gid warden-priv --home-dir /var/lib/warden-priv --no-create-home --shell /usr/sbin/nologin warden-priv
  fi
  CONF_MODE="0640"
  CONF_OWNER_ARGS=(-o root -g warden)
  if [[ -d /usr/lib/sysusers.d && -r "$REPO_DIR/systemd/warden.sysusers" ]]; then
    [[ -L /usr/lib/sysusers.d || -L /usr/lib/sysusers.d/warden.conf ]] && fail "refusing to overwrite symlink target: /usr/lib/sysusers.d/warden.conf"
    install -m 0644 "$REPO_DIR/systemd/warden.sysusers" /usr/lib/sysusers.d/warden.conf
  fi
fi

install -d -m 0755 "$SBINDIR" "$LIBEXEC_DIR" "$UNIT_DIR" "$DOC_DIR"
install -d -m 0750 "${CONF_OWNER_ARGS[@]}" "$CONFIG_DIR"
install -m 0755 "$BINARY" "$TARGET_BIN"
install -m 0755 "$REPO_DIR/scripts/warden-tracefs-grant.sh" "$TARGET_GRANT_HELPER"
install -m 0644 "$UNIT_SOURCE" "$TARGET_UNIT"
if [[ -r "$REPO_DIR/systemd/warden-tracefs.service" ]]; then
  install -m 0644 "$REPO_DIR/systemd/warden-tracefs.service" "$TARGET_GRANT"
fi
if [[ -r "$REPO_DIR/systemd/warden-bpf.service" ]]; then
  install -m 0644 "$REPO_DIR/systemd/warden-bpf.service" "$TARGET_BROKER_UNIT"
fi
if [[ -r "$REPO_DIR/systemd/warden-bpf.socket" ]]; then
  install -m 0644 "$REPO_DIR/systemd/warden-bpf.socket" "$TARGET_BROKER_SOCKET"
fi
if [[ -r "$REPO_DIR/systemd/warden-priv.service" ]]; then
  install -m 0644 "$REPO_DIR/systemd/warden-priv.service" "$TARGET_PRIV_UNIT"
fi
if [[ -r "$REPO_DIR/systemd/warden-priv.socket" ]]; then
  install -m 0644 "$REPO_DIR/systemd/warden-priv.socket" "$TARGET_PRIV_SOCKET"
fi
# rc.9 broker split: the broker CLI authenticates the exact numeric core
# UID/GID. Resolve the dedicated `warden` and `warden-priv` accounts once at
# install time so the opt-in broker units never have to parse account names.
# Not activated here.
if ((UID_NOW == 0)) && ((TEST_MODE == 0)) && id -u warden >/dev/null 2>&1 && id -u warden-priv >/dev/null 2>&1; then
  CORE_UID="$(id -u warden)"
  CORE_GID="$(getent group warden | cut -d: -f3)"
  PRIV_UID="$(id -u warden-priv)"
  PRIV_GID="$(getent group warden-priv | cut -d: -f3)"
  BROKER_IDS_TMP="$WORK_DIR/broker-ids.env"
  printf 'WARDEN_BROKER_CORE_UID=%s\nWARDEN_BROKER_CORE_GID=%s\nWARDEN_PRIV_UID=%s\nWARDEN_PRIV_GID=%s\n' \
    "$CORE_UID" "$CORE_GID" "$PRIV_UID" "$PRIV_GID" >"$BROKER_IDS_TMP"
  install -m 0640 -o root -g warden "$BROKER_IDS_TMP" "$TARGET_BROKER_IDS"
else
  log "broker ids: skipped (root install with the warden and warden-priv accounts required); opt-in broker units will fail loudly until $TARGET_BROKER_IDS is created"
fi
if [[ -r "$REPO_DIR/systemd/warden-deadman@.service" ]]; then
  install -m 0644 "$REPO_DIR/systemd/warden-deadman@.service" "$TARGET_DEADMAN"
fi
install -m 0644 "$REPO_DIR/README.md" "$TARGET_DOC"

if [[ -f "$TARGET_CONF" ]] && ((REPLACE_CONFIG == 0)); then
  install -m "$CONF_MODE" "${CONF_OWNER_ARGS[@]}" "$GENERATED" "$TARGET_SAMPLE"
  log "config: kept existing $TARGET_CONF and refreshed $TARGET_SAMPLE ($CONF_MODE)"
elif [[ -f "$TARGET_CONF" ]] && ((REPLACE_CONFIG == 1)); then
  install -m "$CONF_MODE" "${CONF_OWNER_ARGS[@]}" "$TARGET_CONF" "$TARGET_BACKUP"
  install -m "$CONF_MODE" "${CONF_OWNER_ARGS[@]}" "$GENERATED" "$TARGET_CONF"
  log "config: backed up previous file to $TARGET_BACKUP ($CONF_MODE) and installed generated policy ($CONF_MODE)"
else
  install -m "$CONF_MODE" "${CONF_OWNER_ARGS[@]}" "$GENERATED" "$TARGET_CONF"
  log "config: installed generated policy at $TARGET_CONF ($CONF_MODE)"
fi

if ((ENABLE_SERVICE)); then
  command -v systemctl >/dev/null 2>&1 || fail "--enable-service requested but systemctl is unavailable"
  systemctl daemon-reload
  systemctl enable --now warden.service
  log "service: systemctl enable --now warden.service completed"
else
  log "service: not touched; next steps: systemctl daemon-reload && systemctl enable --now warden"
fi

if ((SELF_TEST)); then
  # W8-M84: Capture the real exit code instead of swallowing failures with `|| true`,
  # and require both the expected header and at least one PASS line.
  rc=0
  "$TARGET_BIN" --self-test --config "$TARGET_CONF" >"$WORK_DIR/selftest.txt" 2>&1 || rc=$?
  log "self-test results:"
  sed 's/^/  /' "$WORK_DIR/selftest.txt"
  if ((rc != 0)); then
    fail "installation self-test exited with status $rc; review the output above"
  fi
  if grep -q '^warden: FAIL:' "$WORK_DIR/selftest.txt"; then
    fail "installation self-test reported FAIL; review the output above"
  fi
  if ! grep -q '^warden: installation self-test' "$WORK_DIR/selftest.txt"; then
    fail "installation self-test did not emit expected header; output may be truncated or invalid"
  fi
  if ! grep -q '^warden: PASS:' "$WORK_DIR/selftest.txt"; then
    fail "installation self-test reported zero PASS checks; review the output above"
  fi
  log "self-test: passed (exit 0, no FAIL status; NOT_RUN items remain external validation requirements)"
fi

log "final report: os=$OS_NAME kernel=$KERNEL profile=${PROFILE:-$RECOMMENDED} mode=$(grep -m1 '^mode' "$TARGET_CONF" | tr -d '\r')"
log "final report: installed binary=$TARGET_BIN config=$TARGET_CONF unit=$TARGET_UNIT opt-in-brokers=$TARGET_BROKER_UNIT,$TARGET_BROKER_SOCKET,$TARGET_PRIV_UNIT,$TARGET_PRIV_SOCKET"
log "final report: validate with '$TARGET_BIN --check --strict --config $TARGET_CONF'; observe with '$TARGET_BIN --health'"
