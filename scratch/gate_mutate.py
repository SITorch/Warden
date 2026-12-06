#!/usr/bin/env python3
"""Apply one line-anchored mutation to a source file, exactly once.

usage: gate_mutate.py FILE LINE FROM TO
Exits 2 without writing if FROM does not appear on LINE exactly once, so a
silent miss can never be reported as a green gate.
"""
import sys

path, line_no, old, new = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
with open(path, encoding="utf-8") as fh:
    lines = fh.readlines()

target = lines[line_no - 1]
hits = target.count(old)
if hits != 1:
    print(f"MUTATE-ABORT line {line_no} has {hits} occurrences of {old!r}")
    print(f"  actual: {target.rstrip()}")
    sys.exit(2)

lines[line_no - 1] = target.replace(old, new)
with open(path, "w", encoding="utf-8") as fh:
    fh.writelines(lines)
print(f"MUTATED line {line_no}: {old!r} -> {new!r}")
