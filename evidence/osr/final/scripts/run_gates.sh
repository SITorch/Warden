#!/usr/bin/env bash
set -uo pipefail
RUN=/tmp/opencode/osr/osr-final03.m9l70G
SRC="$RUN/candidate/WARDEN"
EV="$RUN/evidence"
export CARGO_TARGET_DIR="/home/anonymous/.cache/prq-export-target"
mkdir -p "$CARGO_TARGET_DIR" "$EV"
cd "$SRC"
LOG="$EV/OSR_FINAL_CLEAN_EXPORT_GATES.txt"
: > "$LOG"
run() {
  local name="$1"; shift
  echo "=== $name ===" | tee -a "$LOG"
  local rc
  "$@" >>"$LOG" 2>&1
  rc=$?
  echo "exit=$rc" | tee -a "$LOG"
  printf '%s\t%s\n' "$name" "$rc" >> "$EV/OSR_FINAL_GATE_EXITS.tsv"
  return 0
}
run bpf_rebuild make bpf
run bpf_sha sha256sum bpf/warden.bpf.o
run lock_sha sha256sum Cargo.lock
run fmt cargo fmt --all -- --check
run check cargo check --all-targets --offline --locked
run test cargo test --offline --locked
run clippy cargo clippy --all-targets --all-features --offline --locked -- -D warnings
run release cargo build --release --offline --locked
run embedded_object cargo test --offline --locked --test embedded_object_is_the_shipped_object --test capability_matrix
run debug_build cargo build --offline --locked
run config_example "$CARGO_TARGET_DIR/debug/warden" --config-validate --strict --config config/warden.example.toml
run config_fixture "$CARGO_TARGET_DIR/debug/warden" --config-validate --strict --config config/warden.toml
run cli_config bash scripts/tests/test_config_engine_cli.sh "$CARGO_TARGET_DIR/debug/warden"
run cli_installer bash scripts/tests/test_install_wizard.sh "$CARGO_TARGET_DIR/debug/warden"
echo "=== privileged_runner ===" | tee -a "$LOG"
bash scripts/test-privileged.sh >>"$LOG" 2>&1
prc=$?
echo "exit=$prc" | tee -a "$LOG"
printf 'privileged_runner\t%s\n' "$prc" >> "$EV/OSR_FINAL_GATE_EXITS.tsv"

echo "=== sbom_validation ===" | tee -a "$LOG"
python3 - <<'PY' >>"$LOG" 2>&1
import hashlib, json, pathlib
p=pathlib.Path('docs/release/warden_alpha1.spdx.json')
raw=p.read_bytes()
digest=hashlib.sha256(raw).hexdigest()
expected='09dd1a06bc11ac6ac7acd995c87b9e1f251c52953f15dc9e9f3820122bdaf218'
d=json.loads(raw)
print('sbom_sha256='+digest)
print('spdx_version='+str(d.get('spdxVersion')))
print('data_license='+str(d.get('dataLicense')))
print('packages='+str(len(d.get('packages',[]))))
print('relationships='+str(len(d.get('relationships',[]))))
if digest != expected or d.get('spdxVersion') != 'SPDX-2.3' or len(d.get('packages',[])) != 79 or len(d.get('relationships',[])) != 78:
    raise SystemExit(1)
print('SBOM_VALIDATION=PASS')
PY
sbrc=$?
echo "exit=$sbrc" | tee -a "$LOG"
printf 'sbom_validation\t%s\n' "$sbrc" >> "$EV/OSR_FINAL_GATE_EXITS.tsv"

echo "=== fallback_secret_patterns ===" | tee -a "$LOG"
python3 - <<'PY' >>"$LOG" 2>&1
import re, pathlib, collections
pats={
 'private_ip': re.compile(r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b'),
 'credential_assignment': re.compile(r'(?i)\b(?:api[_-]?key|secret|token|password|passwd|bearer)\b\s*[:=]\s*["\']?[^\s"\',#]+'),
 'home_path': re.compile(r'/home/[A-Za-z0-9_.-]+'),
 'private_key_block': re.compile(r'BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY'),
 'signed_url': re.compile(r'[?&]mac='),
 'parent_area': re.compile(r'\b(?:Backend|Frontend|ml_lab)/'),
}
counts=collections.Counter(); files=collections.defaultdict(set)
for p in pathlib.Path('.').rglob('*'):
    if not p.is_file() or p.suffix == '.o' or p.is_symlink():
        continue
    try: text=p.read_text(errors='ignore')
    except Exception: continue
    for name,rx in pats.items():
        n=len(rx.findall(text))
        if n:
            counts[name]+=n
            files[name].add(str(p))
print('fallback_pattern_counts='+str(dict(counts)))
for name in sorted(files):
    print(name+'_files='+str(len(files[name])))
    for f in sorted(files[name])[:25]: print('  '+f)
PY
fbrc=$?
echo "exit=$fbrc" | tee -a "$LOG"
printf 'fallback_secret_patterns\t%s\n' "$fbrc" >> "$EV/OSR_FINAL_GATE_EXITS.tsv"

echo "GATES_DONE $(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a "$LOG"
