from pathlib import Path
import re, collections
root = Path('/tmp/opencode/osr/osr-final03.m9l70G/candidate/WARDEN')
pats = {
 'private_ip': re.compile(r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b'),
 'credential_assignment': re.compile(r'(?i)\b(?:api[_-]?key|secret|token|password|passwd|bearer)\b\s*[:=]\s*["\']?[^\s"\',#]+'),
 'home_path': re.compile(r'/home/[A-Za-z0-9_.-]+'),
 'private_key_block': re.compile(r'BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY'),
 'signed_url': re.compile(r'[?&]mac='),
 'parent_area': re.compile(r'\b(?:Backend|Frontend|ml_lab)/'),
}
counts = collections.Counter()
for p in sorted(root.rglob('*')):
    if not p.is_file() or p.is_symlink() or p.suffix == '.o':
        continue
    try:
        lines = p.read_text(errors='ignore').splitlines()
    except Exception:
        continue
    for n, line in enumerate(lines, 1):
        for name, rx in pats.items():
            for m in rx.finditer(line):
                counts[name] += 1
                snippet = m.group(0).replace('\t', ' ')
                if len(snippet) > 80: snippet = snippet[:77] + '...'
                print(f'{name}\t{p.relative_to(root)}\t{n}\t{snippet}')
print('COUNTS\t' + repr(dict(counts)))
