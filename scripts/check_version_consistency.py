#!/usr/bin/env python3
"""Verify release-version identity across WARDEN package and public metadata.

This is a consistency gate, not a release/tag creator or SBOM generator.
Historical Alpha reports are intentionally not treated as current metadata.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read_text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def cargo_version() -> str:
    text = read_text("Cargo.toml")
    in_package = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_package = stripped == "[package]"
            continue
        if in_package:
            match = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
            if match:
                return match.group(1)
    raise RuntimeError("Could not find [package].version in Cargo.toml")


def lock_version() -> str:
    for block in read_text("Cargo.lock").split("[[package]]"):
        if re.search(r'^name\s*=\s*"warden"$', block, re.MULTILINE):
            match = re.search(r'^version\s*=\s*"([^"]+)"$', block, re.MULTILINE)
            if match:
                return match.group(1)
    raise RuntimeError("Could not find warden package version in Cargo.lock")


def main() -> int:
    version = cargo_version()
    errors: list[str] = []
    match = re.fullmatch(r"0\.1\.0-beta\.(\d+)", version)
    if not match:
        errors.append(f"Expected current 0.1.0-beta.N version, got {version}")
        beta_number = "unknown"
    else:
        beta_number = match.group(1)

    locked = lock_version()
    if locked != version:
        errors.append(f"Cargo.lock ({locked}) != Cargo.toml ({version})")

    sbom_path = "docs/release/warden_beta2.spdx.json"
    try:
        sbom = json.loads(read_text(sbom_path))
        if sbom.get("name") != f"WARDEN-v{version}-source-candidate":
            errors.append(f"{sbom_path}: document name does not match v{version}")
        if f"/beta{beta_number}-candidate-" not in sbom.get("documentNamespace", ""):
            errors.append(f"{sbom_path}: namespace does not identify Beta {beta_number}")
        package_versions = [
            p.get("versionInfo") for p in sbom.get("packages", [])
            if p.get("SPDXID") == "SPDXRef-warden"
        ]
        if package_versions != [version]:
            errors.append(f"{sbom_path}: SPDXRef-warden versionInfo must equal {version}")
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"Cannot validate {sbom_path}: {exc}")

    changelog = read_text("CHANGELOG.md")
    if not re.search(rf"^## \[{re.escape(version)}\]", changelog, re.MULTILINE):
        errors.append(f"CHANGELOG.md missing release heading for {version}")
    unreleased = re.search(r"^## \[Unreleased\].*?(?=^## \[|\Z)", changelog, re.MULTILINE | re.DOTALL)
    if not unreleased:
        errors.append("CHANGELOG.md must have a plain [Unreleased] section")
    elif re.search(r"alpha|prepared.*candidate", unreleased.group(0), re.IGNORECASE):
        errors.append("CHANGELOG.md Unreleased section contains stale pre-Beta release metadata")

    for path in ("SECURITY.md", "SUPPORT.md"):
        content = read_text(path)
        if f"v{version}" not in content:
            errors.append(f"{path} missing current version v{version}")
    if re.search(r"^WARDEN is .*Alpha software", read_text("SECURITY.md"), re.MULTILINE):
        errors.append("SECURITY.md still labels the current product Alpha")
    if re.search(r"Alpha limitations", read_text("SECURITY.md"), re.IGNORECASE):
        errors.append("SECURITY.md still labels current limitations as Alpha-only")

    contract = read_text("docs/CLOUD_INGEST_CONTRACT.md")
    if f"warden/{version}" not in contract or f"warden v{version}" not in contract:
        errors.append(f"docs/CLOUD_INGEST_CONTRACT.md missing current version {version}")
    notices = read_text("THIRD_PARTY_NOTICES.md")
    if sbom_path not in notices:
        errors.append(f"THIRD_PARTY_NOTICES.md must reference {sbom_path}")

    # Public entry points must describe the same active release as Cargo.
    readme = read_text("README.md")
    if f"v{version}" not in readme:
        errors.append(f"README.md missing current version v{version}")
    if re.search(r"EXPERIMENTAL ALPHA|Release stage:\*\* Experimental Alpha|\[Alpha release notes\]", readme, re.IGNORECASE):
        errors.append("README.md contains stale Alpha-era release wording")
    if "42 programs" not in readme:
        errors.append("README.md must identify the 42-program embedded eBPF inventory")

    technical = read_text("README_TECHNICAL_REFERENCE.md")
    if re.search(r"PUBLIC ALPHA|EXPERIMENTAL_ALPHA|Thirty-six programs|36 programs|Alpha release notes", technical, re.IGNORECASE):
        errors.append("README_TECHNICAL_REFERENCE.md contains stale Alpha/36-program wording")
    if "Forty-two programs" not in technical or "twenty-six observational" not in technical:
        errors.append("README_TECHNICAL_REFERENCE.md must document 42 programs / 26 observational sensors")

    capability_test = read_text("tests/capability_matrix.rs")
    if "forty-two" not in capability_test or "twenty-six observational" not in capability_test:
        errors.append("tests/capability_matrix.rs inventory comments must match the 42-program object")
    embedded_test = read_text("tests/embedded_object_is_the_shipped_object.rs")
    if "obj.programs.len()" not in embedded_test or "        42," not in embedded_test:
        errors.append("embedded-object test must assert the shipped 42-program count")

    release_notes = read_text("docs/release/WARDEN_ALPHA_RELEASE_NOTES.md")
    if f"v{version}" not in release_notes or "Public Beta 2 Release Notes" not in release_notes:
        errors.append("legacy release-notes path must clearly describe the current Beta 2 candidate")

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"Version integrity verified: v{version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
