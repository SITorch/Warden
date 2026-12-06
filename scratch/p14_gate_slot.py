#!/usr/bin/env python3
"""Print slot 12 (CFG_NET_VOLUME_EMIT) of a runtime_cfg dump read on stdin.

The kernel's own number, from `bpftool map dump`, is what this witness asserts
against — Warden's log lines are the claim, the map is the evidence, and reading
the evidence with Warden's own decoder would let a userspace bug hide itself.

Two bpftool output shapes are handled because the two on this box differ:
pretty JSON objects with integer key/value, and the `12: 01 00 00 00` text form.
"""
import json
import re
import sys

SLOT = 12
raw = sys.stdin.read()

try:
    rows = json.loads(raw)
except (ValueError, TypeError):
    rows = None

if isinstance(rows, list):
    for row in rows:
        if not isinstance(row, dict):
            continue
        key = row.get("key")
        if isinstance(key, list):  # -j form: ["0x0c", ...] little-endian bytes
            key = int.from_bytes(bytes(int(x, 16) for x in key), "little")
        if key == SLOT:
            value = row.get("value")
            if isinstance(value, list):
                value = int.from_bytes(bytes(int(x, 16) for x in value), "little")
            elif isinstance(value, dict):  # formatted form
                value = value.get("value", value)
            print(value)
            sys.exit(0)
else:
    for line in raw.splitlines():
        m = re.match(rf"^\s*{SLOT}:\s+([0-9a-fA-F]{{2}})", line.strip())
        if m:
            print(int(m.group(1), 16))
            sys.exit(0)

print("unset")
