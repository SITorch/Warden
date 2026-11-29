#!/usr/bin/env python3
"""Generate and verify a SHA-256 manifest for the campaign evidence set.

Usage:
  python3 generate_evidence_manifest.py write  MANIFEST PATH...
  python3 generate_evidence_manifest.py verify MANIFEST

The manifest excludes itself by design. Paths are stored relative to the
campaign evidence directory.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

EVIDENCE_ROOT = Path(__file__).resolve().parents[1]


def rel(path: Path) -> str:
    return path.resolve().relative_to(EVIDENCE_ROOT.resolve()).as_posix()


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write(manifest: Path, paths: list[str]) -> int:
    if manifest.resolve() == EVIDENCE_ROOT.resolve():
        print("manifest must be a file", file=sys.stderr)
        return 2
    manifest.parent.mkdir(parents=True, exist_ok=True)
    selected = []
    for item in paths:
        p = Path(item)
        if p.is_dir():
            selected.extend(sorted(q for q in p.rglob("*") if q.is_file()))
        elif p.is_file():
            selected.append(p)
        else:
            print(f"missing evidence path: {p}", file=sys.stderr)
            return 2
    manifest_abs = manifest.resolve()
    rows = []
    seen: set[str] = set()
    for p in sorted({q.resolve() for q in selected}):
        if p == manifest_abs:
            continue
        try:
            r = rel(p)
        except ValueError:
            print(f"evidence path outside evidence root: {p}", file=sys.stderr)
            return 2
        if r in seen:
            continue
        seen.add(r)
        rows.append(f"{digest(p)}  {r}")
    manifest.write_text("\n".join(rows) + ("\n" if rows else ""), encoding="utf-8")
    print(f"wrote {len(rows)} hashes to {manifest}")
    return 0


def verify(manifest: Path) -> int:
    raw = manifest.read_text(encoding="utf-8").splitlines()
    ok = 0
    bad = 0
    for line in raw:
        if not line.strip():
            continue
        expected, name = line.split("  ", 1)
        p = EVIDENCE_ROOT / name
        if not p.is_file():
            print(f"MISSING  {name}")
            bad += 1
            continue
        actual = digest(p)
        if actual == expected:
            ok += 1
        else:
            print(f"MISMATCH {name}: expected {expected}, got {actual}")
            bad += 1
    print(f"verified {ok} OK, {bad} failed")
    return 0 if bad == 0 else 1


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    mode, manifest_s = sys.argv[1:3]
    manifest = Path(manifest_s)
    if mode == "write":
        return write(manifest, sys.argv[3:])
    if mode == "verify":
        return verify(manifest)
    print(f"unknown mode: {mode}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
