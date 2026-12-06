from pathlib import Path
import re, urllib.parse, collections, sys

root = Path('/tmp/opencode/osr/osr-final03.m9l70G/candidate/WARDEN')
md_files = sorted(root.rglob('*.md'))
inline = re.compile(r'\[[^\]]*\]\(([^)]+)\)')
refdef = re.compile(r'^\s*\[[^\]]+\]:\s*<?([^\s>]+)>?', re.M)
heading = re.compile(r'^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$', re.M)

def slug(text):
    text = re.sub(r'`([^`]*)`', r'\1', text)
    text = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', text)
    text = re.sub(r'<[^>]+>', '', text)
    text = text.strip().lower()
    text = re.sub(r'[^\w\- ]', '', text, flags=re.UNICODE)
    return re.sub(r'\s+', '-', text)

anchors = {}
for md in md_files:
    anchors[md] = {slug(m.group(1)) for m in heading.finditer(md.read_text(errors='ignore'))}

errors, local_ok, external, anchors_checked = [], 0, 0, 0
for md in md_files:
    text = md.read_text(errors='ignore')
    targets = []
    for m in inline.finditer(text):
        raw = m.group(1).strip()
        if raw.startswith('<'): raw = raw[1:]
        if raw.endswith('>'): raw = raw[:-1]
        targets.append(raw.split(' ', 1)[0])
    targets += [m.group(1) for m in refdef.finditer(text)]
    for raw in targets:
        if not raw or raw.startswith(('http://','https://','mailto:','data:','irc:')):
            external += 1
            continue
        pathpart, sep, frag = raw.partition('#')
        if pathpart:
            decoded = urllib.parse.unquote(pathpart)
            target = (md.parent / decoded).resolve()
            if not target.exists():
                errors.append((str(md.relative_to(root)), raw, 'missing file'))
                continue
        else:
            target = md
        if sep and frag:
            anchors_checked += 1
            if frag not in anchors.get(target, set()):
                errors.append((str(md.relative_to(root)), raw, 'missing anchor'))
                continue
        local_ok += 1

print(f'markdown_files={len(md_files)}')
print(f'local_links_ok={local_ok}')
print(f'anchors_checked={anchors_checked}')
print(f'external_links_not_checked_offline={external}')
print(f'broken_links={len(errors)}')
for e in errors:
    print('BROKEN', e[0], '|', e[1], '|', e[2])
sys.exit(1 if errors else 0)
