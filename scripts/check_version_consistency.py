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


def read_text(path: str, errors: list[str] | None = None) -> str:
    """Read a repository file, recording a structured error instead of raising
    when the file is missing (L6-05: a missing docs/ file must not abort the
    gate with an unhandled FileNotFoundError traceback)."""
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        if errors is None:
            raise
        errors.append(f"Cannot read {path}: {exc}")
        return ""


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
    errors: list[str] = []
    try:
        version = cargo_version()
    except (OSError, RuntimeError) as exc:
        errors.append(f"Cannot read Cargo.toml version: {exc}")
        version = "unknown"
    match = re.fullmatch(r"0\.1\.0-(beta|rc)\.(\d+)", version)
    if not match:
        errors.append(f"Expected current 0.1.0-beta.N or 0.1.0-rc.N version, got {version}")
        channel, number = "unknown", "0"
    else:
        channel, number = match.groups()
    candidate = f"{channel}{number}"
    label = f"Beta {number}" if channel == "beta" else f"Release Candidate {number}"

    try:
        locked = lock_version()
    except (OSError, RuntimeError) as exc:
        errors.append(f"Cannot read Cargo.lock version: {exc}")
        locked = "unknown"
    if locked != version:
        errors.append(f"Cargo.lock ({locked}) != Cargo.toml ({version})")

    sbom_path = "docs/release/warden_beta2.spdx.json"
    try:
        sbom_text = read_text(sbom_path, errors)
        if not sbom_text:
            raise ValueError(f"{sbom_path} is missing or unreadable")
        sbom = json.loads(sbom_text)
        if sbom.get("name") != f"WARDEN-v{version}-source-candidate":
            errors.append(f"{sbom_path}: document name does not match v{version}")
        if f"/{candidate}-candidate-" not in sbom.get("documentNamespace", ""):
            errors.append(f"{sbom_path}: namespace does not identify {label}")
        package_versions = [
            p.get("versionInfo") for p in sbom.get("packages", [])
            if p.get("SPDXID") == "SPDXRef-warden"
        ]
        if package_versions != [version]:
            errors.append(f"{sbom_path}: SPDXRef-warden versionInfo must equal {version}")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        errors.append(f"Cannot validate {sbom_path}: {exc}")

    changelog = read_text("CHANGELOG.md", errors)
    if not re.search(rf"^## \[{re.escape(version)}\]", changelog, re.MULTILINE):
        errors.append(f"CHANGELOG.md missing release heading for {version}")
    unreleased = re.search(r"^## \[Unreleased\].*?(?=^## \[|\Z)", changelog, re.MULTILINE | re.DOTALL)
    if not unreleased:
        errors.append("CHANGELOG.md must have a plain [Unreleased] section")
    elif re.search(r"alpha|prepared.*candidate", unreleased.group(0), re.IGNORECASE):
        errors.append("CHANGELOG.md Unreleased section contains stale pre-Beta release metadata")

    for path in ("SECURITY.md", "SUPPORT.md"):
        content = read_text(path, errors)
        if f"v{version}" not in content:
            errors.append(f"{path} missing current version v{version}")
    if re.search(r"^WARDEN is .*Alpha software", read_text("SECURITY.md", errors), re.MULTILINE):
        errors.append("SECURITY.md still labels the current product Alpha")
    if re.search(r"Alpha limitations", read_text("SECURITY.md", errors), re.IGNORECASE):
        errors.append("SECURITY.md still labels current limitations as Alpha-only")

    contract = read_text("docs/CLOUD_INGEST_CONTRACT.md", errors)
    if f"warden/{version}" not in contract or f"warden v{version}" not in contract:
        errors.append(f"docs/CLOUD_INGEST_CONTRACT.md missing current version {version}")
    notices = read_text("THIRD_PARTY_NOTICES.md", errors)
    if sbom_path not in notices:
        errors.append(f"THIRD_PARTY_NOTICES.md must reference {sbom_path}")

    # Public entry points must describe the same active release as Cargo.
    readme = read_text("README.md", errors)
    if f"v{version}" not in readme:
        errors.append(f"README.md missing current version v{version}")
    if re.search(r"EXPERIMENTAL ALPHA|Release stage:\*\* Experimental Alpha|\[Alpha release notes\]", readme, re.IGNORECASE):
        errors.append("README.md contains stale Alpha-era release wording")
    if (
        "90 program entries" not in readme
        or "75 logical programs" not in readme
        or "9 fentry" not in readme
    ):
        errors.append(
            "README.md must identify the 90-entry / 75-logical-program embedded eBPF "
            "inventory, including the 9 fentry fast-path trampolines"
        )

    technical = read_text("README_TECHNICAL_REFERENCE.md", errors)
    if re.search(r"PUBLIC ALPHA|EXPERIMENTAL_ALPHA|Thirty-six programs|36 programs|Alpha release notes", technical, re.IGNORECASE):
        errors.append("README_TECHNICAL_REFERENCE.md contains stale Alpha/36-program wording")
    if (
        "90 program entries" not in technical
        or "75 logical programs" not in technical
        or "thirty-two observational" not in technical
    ):
        errors.append(
            "README_TECHNICAL_REFERENCE.md must document 90 entries / 75 logical programs, "
            "of which 9 are fentry fast-path trampolines (32 observational, 6 fexit, 30 LSM)"
        )
    if "## Warden Cloud control plane" not in technical or "docs/CLOUD_INGEST_CONTRACT.md" not in technical:
        errors.append("technical reference must document the optional WARDEN Cloud Agent client and contract")

    capability_test = read_text("tests/capability_matrix.rs", errors)
    if "thirty-two observational" not in capability_test or "thirty BPF-LSM" not in capability_test:
        errors.append(
            "tests/capability_matrix.rs inventory comments must match the 90-symbol object "
            "(75 logical: 32 observational, 6 fexit, 30 LSM, 4 cgroup, 2 cgroup_skb, 1 XDP; "
            "plus 6 ABI variants and 9 fentry trampolines)"
        )
    embedded_test = read_text("tests/embedded_object_is_the_shipped_object.rs", errors)
    if "obj.programs.len()" not in embedded_test or "        90," not in embedded_test:
        errors.append("embedded-object test must assert the shipped 90-symbol count")

    release_notes = read_text("docs/release/WARDEN_ALPHA_RELEASE_NOTES.md", errors)
    notes_heading = f"Public {label} Release Notes"
    if f"v{version}" not in release_notes or notes_heading not in release_notes:
        errors.append(f"legacy release-notes path must clearly describe the current {label} candidate")
    if (
        "32 observational sensors" not in release_notes
        or "75 logical CO-RE eBPF programs" not in release_notes
        or "84 program sections" not in release_notes
        or "thirty BPF-LSM" not in release_notes
    ):
        errors.append(
            f"{label} release notes must match the tested 84-section / 75-logical-program inventory"
        )

    # Bind the public evidence boundary to the exact object shipped by this tree.
    stamp_fields = read_text("bpf/.built-from", errors).split()
    if len(stamp_fields) != 2:
        errors.append("bpf/.built-from must contain source and object SHA-256 values")
        object_sha = ""
    else:
        object_sha = stamp_fields[1]
    if object_sha and object_sha not in technical:
        errors.append("README_TECHNICAL_REFERENCE.md does not identify the current BPF object SHA-256")
    limitations = read_text("docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md", errors)
    if object_sha and object_sha not in limitations:
        errors.append(f"authoritative {label} limitations must identify the current BPF object")
    if not re.search(rf"`NOT_RUN` on current {re.escape(label)} object", limitations):
        errors.append(f"authoritative {label} limitations must keep current-object privileged qualification explicit")
    if f"must not be carried forward as qualification of the current {label} object" not in read_text("docs/release/WARDEN_FINAL_PRODUCTION_QUALIFICATION.md", errors):
        errors.append(f"FINAL-02 qualification record must distinguish historical VM evidence from {label}")
    runbook = read_text("docs/release/WARDEN_PUBLIC_LIVE_RUNBOOK.md", errors)
    if f"Public {label}" not in runbook or not re.search(r"current\s+object", runbook):
        errors.append(f"public live runbook must state the {label}/current-object qualification boundary")
    security = read_text("SECURITY.md", errors)
    if "docs/release/WARDEN_FINAL_KNOWN_LIMITATIONS.md" not in security:
        errors.append("SECURITY.md must point to the current authoritative limitations")
    if "docs/release/WARDEN_KNOWN_LIMITATIONS.md" in security:
        errors.append("SECURITY.md still points to the historical PRQ-01 limitations snapshot")
    if not re.search(r"WARDEN Cloud is a separate proprietary product", readme, re.IGNORECASE):
        errors.append("README.md must distinguish the public Agent from proprietary WARDEN Cloud")

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"Version integrity verified: v{version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
