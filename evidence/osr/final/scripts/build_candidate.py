from pathlib import Path
import hashlib, os, shutil, json, re, sys

ROOT = Path('/home/anonymous/Desktop/Project/Warden')
RUN = Path('/tmp/opencode/osr/osr-final03.m9l70G')
CAND = RUN / 'candidate' / 'WARDEN'
MANIFEST = ROOT / 'evidence/prq/final/PRQ_FINAL_CANDIDATE_MANIFEST.sha256'

# Exact historical allow-list, plus OSR-FINAL-03 public additions.
paths = []
for line in MANIFEST.read_text().splitlines():
    if line and not line.startswith('#'):
        paths.append(line.split('  ', 1)[1])
paths += [
    'SUPPORT.md',
    'THIRD_PARTY_NOTICES.md',
    'deny.toml',
    '.github/dependabot.yml',
    '.github/VULNERABILITY_REPORT.yml',
    '.github/ISSUE_TEMPLATE/feature_request.md',
    '.github/ISSUE_TEMPLATE/installation_compatibility.md',
]

# Explicit exclusions even if a future allow-list accidentally grows.
BANNED_PREFIX = (
    '.git/', 'target/', 'evidence/', 'scratch/', 'warden.zip', 'warden2.zip',
    'WARDEN_OPEN_SOURCE_', 'WARDEN_OSR_', 'OSR_FINAL_',
)
BANNED_EXACT = {'scripts/LIVE_VALIDATION.md'}

def banned(rel):
    if rel in BANNED_EXACT:
        return True
    if any(rel == p.rstrip('/') or rel.startswith(p) for p in BANNED_PREFIX):
        return True
    return False

paths = [p for p in paths if not banned(p)]
if len(set(paths)) != len(paths):
    raise SystemExit('duplicate allow-list paths')

if CAND.exists():
    raise SystemExit(f'refusing to overwrite existing candidate: {CAND}')
CAND.mkdir(parents=True)

xattr_removed = 0
for rel in paths:
    src = ROOT / rel
    if not src.is_file() or src.is_symlink():
        raise SystemExit(f'not a regular file: {rel}')
    dst = CAND / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    mode = src.stat().st_mode & 0o777
    dst.chmod(mode)
    try:
        attrs = os.listxattr(dst, follow_symlinks=False)
    except (AttributeError, OSError):
        attrs = []
    for attr in attrs:
        os.removexattr(dst, attr, follow_symlinks=False)
        xattr_removed += 1

# Export-only redactions documented in PRQ_10 and PRQ_01. Canonical files stay untouched.
redactions = {'home_path': 0, 'parent_area': 0}
for rel in paths:
    if not rel.endswith(('.md', '.txt', '.toml', '.yml', '.yaml', '.json', '.rs', '.c', '.h', '.sh', '.py')):
        continue
    p = CAND / rel
    text = p.read_text(errors='surrogateescape')
    new = text.replace('/home/anonymous', '<home>')
    redactions['home_path'] += text.count('/home/anonymous')
    # Parent-monorepo area names are metadata, not WARDEN source. Replace in all
    # scanned text files, including source comments and test documentation.
    for token in ('Backend/', 'Frontend/', 'ml_lab/'):
        redactions['parent_area'] += new.count(token)
        new = new.replace(token, '<parent-project>/')
    if new != text:
        p.write_text(new, errors='surrogateescape')

# Special files and forbidden content checks.
symlinks = [str(p.relative_to(CAND)) for p in CAND.rglob('*') if p.is_symlink()]
forbidden = []
for p in CAND.rglob('*'):
    if p.is_file() and (p.suffix in {'.zip', '.pem', '.key', '.crt'} or p.name.startswith('.env')):
        forbidden.append(str(p.relative_to(CAND)))

files = [p for p in CAND.rglob('*') if p.is_file()]
total = sum(p.stat().st_size for p in files)
summary = {
    'candidate_root': str(CAND),
    'file_count': len(files),
    'candidate_bytes': total,
    'allow_list_entries': len(paths),
    'xattrs_removed': xattr_removed,
    'redactions': redactions,
    'symlinks': symlinks,
    'forbidden_files': forbidden,
}
(RUN / 'evidence' / 'OSR_FINAL_EXPORT_BUILD.json').write_text(json.dumps(summary, indent=2) + '\n')
print(json.dumps(summary, indent=2))
