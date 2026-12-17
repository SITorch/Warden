#!/usr/bin/env bash
# Export a clean, sanitized public release archive from a Warden checkout.
#
# Excludes internal working-tree clutter (scratch/, evidence/, .git/, target/,
# __pycache__/, stray duplicate directories, and empty directories), verifies
# bpf/.built-from SHA-256 freshness, validates shell syntax, and scans for
# leaked local paths or private key material before emitting a .tar.gz + SHA256SUMS.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${1:-$REPO_DIR/dist}"
VERSION="${2:-$(awk -F'"' '/^version =/{print $2; exit}' "$REPO_DIR/Cargo.toml")}"

log()  { printf 'export-release: %s\n' "$*"; }
fail() { printf 'export-release: ERROR: %s\n' "$*" >&2; exit 1; }

# W8-L30: Validate $VERSION strictly against ^[A-Za-z0-9._-]+$ (rejecting '/' and '..')
# before constructing staging or output archive paths.
if [[ ! "$VERSION" =~ ^[A-Za-z0-9._-]+$ ]] || [[ "$VERSION" == *".."* ]]; then
  fail "invalid VERSION '$VERSION': must match ^[A-Za-z0-9._-]+$ and contain no '..'"
fi

# 1. Verify BPF stamp freshness
log "verifying bpf/.built-from SHA-256 stamp..."
SRC_HASH=$( { sha256sum "$REPO_DIR/bpf/warden.bpf.c" "$REPO_DIR/bpf/warden.h"; \
              [ -f "$REPO_DIR/bpf/vmlinux.h" ] && sha256sum "$REPO_DIR/bpf/vmlinux.h"; } \
            | sed "s|$REPO_DIR/||g" | sha256sum | cut -d' ' -f1 )
OBJ_HASH=$(sha256sum "$REPO_DIR/bpf/warden.bpf.o" | cut -d' ' -f1)
STAMP=$(cat "$REPO_DIR/bpf/.built-from")
if [[ "$STAMP" != "$SRC_HASH $OBJ_HASH" ]]; then
  fail "bpf/warden.bpf.o is stale relative to bpf/.built-from; rebuild with 'make bpf' first"
fi

# 2. Validate shell scripts
log "checking shell script syntax..."
for s in "$REPO_DIR"/scripts/*.sh "$REPO_DIR"/scripts/tests/*.sh; do
  [[ -f "$s" ]] && bash -n "$s"
done

# 3. Stage clean allow-listed copy
STAGE_ROOT="$(mktemp -d /tmp/warden-export.XXXXXXXX)"
trap 'rm -rf "$STAGE_ROOT"' EXIT
STAGE="$STAGE_ROOT/warden-$VERSION"
mkdir -p "$STAGE"

log "staging clean public tree..."
# Private-only material: host-specific stability qualification/evidence records
# and internal mission reports that are not part of the public tree. They stay in
# the private repository; excluding them here keeps every export reproducible.
PRIVATE_ONLY_EXCLUDES=(
  --exclude='docs/release/EVIDENCE_MANIFEST.md'
  --exclude='docs/release/WARDEN_STABILITY_*'
  --exclude='docs/security/PRQ_FINAL_TEST_WRITE.md'
  --exclude='docs/security/WARDEN_DEEP_NETWORK_INTELLIGENCE_FINAL_REPORT.md'
  --exclude='docs/security/WARDEN_DETECTION_COVERAGE_RECONCILIATION.md'
  --exclude='docs/security/WARDEN_FOUNDATION_TRUST_AND_ADVANCED_SECURITY_MATURITY_FINAL_REPORT.md'
  --exclude='docs/security/WARDEN_MISSION_15_FINAL_REPORT.md'
  --exclude='docs/security/WARDEN_MISSION_16_FINAL_REPORT.md'
  --exclude='docs/security/WARDEN_MISSION_16_OPERATOR_GUIDE.md'
  --exclude='docs/security/WARDEN_NEXT_GEN_FINAL_REPORT.md'
  --exclude='docs/security/WARDEN_PERSISTENCE_FINAL_REPORT.md'
  --exclude='docs/security/WARDEN_PRIVILEGE_CREDENTIAL_DETECTION_FINAL_REPORT.md'
  --exclude='docs/security/WARDEN_RUNTIME_HARDENING_ASSESSMENT.md'
  --exclude='docs/security/WARDEN_SENSOR_CAPABILITY_MATRIX.md'
  --exclude='docs/security/WARDEN_TELEMETRY_PIPELINE_ACCOUNTING.md'
  --exclude='docs/security/WARDEN_TRUST_AND_VISIBILITY_ARCHITECTURE.md'
)
tar -C "$REPO_DIR" \
  --exclude='.git' \
  --exclude='target' \
  --exclude='dist' \
  --exclude='scratch' \
  --exclude='evidence' \
  --exclude='Warden' \
  --exclude='__pycache__' \
  --exclude='*.pyc' \
  --exclude='.write_probe' \
  --exclude='test_write.txt' \
  "${PRIVATE_ONLY_EXCLUDES[@]}" \
  -cf - . | tar -C "$STAGE" -xf -

# Remove any empty directories left behind
find "$STAGE" -type d -empty -delete

# 4. Leak scan on staged files
log "scanning staged tree for leaked paths or private keys..."
if grep -rnE "(/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})" \
     "$STAGE/src" "$STAGE/bpf/warden.bpf.c" "$STAGE/bpf/warden.h" \
     "$STAGE/config" "$STAGE/systemd" "$STAGE/scripts" "$STAGE/tests" \
     "$STAGE/docs" "$STAGE/README.md" "$STAGE/Makefile" \
     2>/dev/null | grep -vE '(/home/user"|/home/user/|/home/u/|/home/dev/warden|export_clean_release\.sh|src/safe_log\.rs:[0-9]+:.*KEY_CANARY|src/persistence\.rs:[0-9]+:.*classify_artifact\("/home/alice/\.zshrc"\))'; then
  fail "potential path or secret leak detected in staged tree (see above)"
fi

# 5. Package archive + SHA256SUMS
mkdir -p "$OUT_DIR"
ARCHIVE="$OUT_DIR/warden-${VERSION}-clean.tar.gz"
tar -C "$STAGE_ROOT" -czf "$ARCHIVE" "warden-$VERSION"
(cd "$OUT_DIR" && sha256sum "$(basename "$ARCHIVE")" > "warden-${VERSION}-clean.tar.gz.sha256")

log "created: $ARCHIVE"
log "sha256:  $(cat "$OUT_DIR/warden-${VERSION}-clean.tar.gz.sha256")"
