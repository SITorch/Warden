"""Parse the raw M15 VM map dumps into per-phase deltas.

The dumps are concatenated `bpftool map dump` JSON arrays emitted between named
markers. Values are PER-CPU, so a slot's total is the sum over CPUs. The
per-cgroup volume map is keyed by cgroup id; the isolated traffic cgroup id is
printed on the first line of the capture.
"""
import json
import re
import sys
from pathlib import Path

raw = Path(sys.argv[1]).read_text()
lines = raw.splitlines()
cgid = int(lines[0].split()[1])

sections = {}
current = None
buf = []
for line in lines[1:]:
    if re.fullmatch(r'(BEFORE_STATS|BEFORE_VOL|PHASE \w+|STATS_\w+|VOL_\w+)', line):
        if current is not None:
            sections[current] = '\n'.join(buf)
        current = line
        buf = []
    elif current is not None:
        buf.append(line)
if current is not None:
    sections[current] = '\n'.join(buf)


def parse_arrays(text):
    """bpftool emits one or more adjacent JSON arrays; decode all of them."""
    dec = json.JSONDecoder()
    out = []
    pos = 0
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        value, pos = dec.raw_decode(text, pos)
        out.extend(value)
    return out


def stat_totals(section):
    totals = {}
    for row in parse_arrays(sections[section]):
        totals[row['key']] = sum(v['value'] for v in row['values'])
    return totals


def vol_total(section):
    """Return the isolated cgroup row, or zero if it had not been seen yet.

    A cgroup's first packet creates its map row, so a missing baseline is a
    real zero rather than an unanswerable delta.
    """
    for row in parse_arrays(sections[section]):
        if row['key'] == cgid:
            return row['value']
    return {'bytes_out': 0, 'ops_out': 0, 'bytes_in': 0, 'ops_in': 0}

phases = ['v4', 'v6', 'mapped', 'trunc', 'peek', 'zero', 'tcp', 'concurrent']
prev_s = stat_totals('BEFORE_STATS')
prev_v = vol_total('BEFORE_VOL')
print(f'isolated cgroup id: {cgid}')
print('phase | delta invocations (tcp_out,tcp_in,udp_out,udp_in,udp6_out,udp6_in) | '
      'delta bumps | delta cgroup bytes_out,bytes_in / ops_out,ops_in')
for phase in phases:
    s = stat_totals(f'STATS_{phase}')
    v = vol_total(f'VOL_{phase}')
    inv = tuple(s[k] - prev_s[k] for k in range(2, 8))
    bumps = s[1] - prev_s[1]
    if v and prev_v:
        bytes_delta = (v['bytes_out'] - prev_v['bytes_out'],
                       v['bytes_in'] - prev_v['bytes_in'])
        ops_delta = (v['ops_out'] - prev_v['ops_out'],
                     v['ops_in'] - prev_v['ops_in'])
    else:
        bytes_delta = ops_delta = ('MISSING', 'MISSING')
    print(f'{phase:10s} | {inv} | {bumps} | {bytes_delta} / {ops_delta}')
    prev_s, prev_v = s, v
