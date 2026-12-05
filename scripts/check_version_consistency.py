#!/usr/bin/env python3
"""Verify that the WARDEN package version is consistent across Cargo.toml,
Cargo.lock, CHANGELOG.md, and docs/release/warden_alpha1.spdx.json."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read_cargo_toml_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    in_package = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_package = stripped == "[package]"
            continue
        if in_package:
            m = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
            if m:
                return m.group(1)
    raise RuntimeError("Could not find [package].version in Cargo.toml")


def read_cargo_lock_version() -> str:
    text = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    blocks = text.split("[[package]]")
    for block in blocks:
        if re.search(r'^name\s*=\s*"warden"$', block, re.MULTILINE):
            m = re.search(r'^version\s*=\s*"([^"]+)"$', block, re.MULTILINE)
            if m:
                return m.group(1)
    raise RuntimeError("Could not find warden package version in Cargo.lock")


def read_sbom_version() -> str:
    doc = json.loads((ROOT / "docs/release/warden_alpha1.spdx.json").read_text(encoding="utf-8"))
    for pkg in doc.get("packages", []):
        if pkg.get("SPDXID") == "SPDXRef-warden":
            ver = pkg.get("versionInfo")
            if ver:
                return str(ver)
    raise RuntimeError("Could not find SPDXRef-warden versionInfo in SBOM")


def changelog_has_version(version: str) -> bool:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    pattern = re.compile(rf"^##\s+\[{re.escape(version)}\]", re.MULTILINE)
    return bool(pattern.search(text))


def doc_contains(rel_path: str, needle: str) -> bool:
    text = (ROOT / rel_path).read_text(encoding="utf-8")
    return needle in text


def main() -> int:
    cargo_ver = read_cargo_toml_version()
    lock_ver = read_cargo_lock_version()
    sbom_ver = read_sbom_version()

    errors: list[str] = []
    if lock_ver != cargo_ver:
        errors.append(f"Cargo.lock version ({lock_ver}) != Cargo.toml ({cargo_ver})")
    if sbom_ver != cargo_ver:
        errors.append(f"SBOM SPDXRef-warden versionInfo ({sbom_ver}) != Cargo.toml ({cargo_ver})")
    if not changelog_has_version(cargo_ver):
        errors.append(f"CHANGELOG.md is missing a '## [{cargo_ver}]' section")
    if not doc_contains("SECURITY.md", f"v{cargo_ver}"):
        errors.append(f"SECURITY.md is missing 'v{cargo_ver}'")
    if not doc_contains("SUPPORT.md", f"v{cargo_ver}"):
        errors.append(f"SUPPORT.md is missing 'v{cargo_ver}'")
    if not doc_contains("docs/CLOUD_INGEST_CONTRACT.md", f"warden/{cargo_ver}"):
        errors.append(f"docs/CLOUD_INGEST_CONTRACT.md is missing 'warden/{cargo_ver}'")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"Version consistency verified: {cargo_ver}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
