#!/usr/bin/env python3
"""Verify docs/release/RELEASE_LEDGER.md against Cargo.toml and PRQ_05.

The ledger is the canonical mapping between a public version and the exact
artifact bytes. This gate catches the two mistakes that matter:

* a version published with two different binaries;
* the current PRQ_05 artifact missing from (or mismatched with) the ledger.

Exit codes: 0 = PASS, 1 = FAIL.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEDGER = ROOT / "docs" / "release" / "RELEASE_LEDGER.md"
PRQ05 = ROOT / "docs" / "release" / "PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md"
CARGO = ROOT / "Cargo.toml"

HEX64 = re.compile(r"^[0-9a-f]{64}$")
PLACEHOLDERS = {"source-only", "pending", "not-built", "—", "-"}


def cargo_version() -> str:
    text = CARGO.read_text(encoding="utf-8")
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


def section_body(text: str, heading: str) -> str:
    match = re.search(rf"^## {re.escape(heading)}\s*$", text, re.MULTILINE)
    if not match:
        return ""
    rest = text[match.end() :]
    following = re.search(r"^## ", rest, re.MULTILINE)
    return rest[: following.start()] if following else rest


def table_rows(text: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for line in text.splitlines():
        if not line.startswith("| `"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        rows.append(
            [
                cell[1:-1] if cell.startswith("`") and cell.endswith("`") else cell
                for cell in cells
            ]
        )
    return rows


def check_hash(value: str, label: str, version: str, errors: list[str]) -> None:
    if value in PLACEHOLDERS:
        return
    if not HEX64.match(value):
        errors.append(f"{version}: {label} is neither a SHA-256 nor a placeholder: {value!r}")


def main() -> int:
    errors: list[str] = []
    if not CARGO.is_file():
        print(f"ERROR: {CARGO.relative_to(ROOT)} is missing", file=sys.stderr)
        return 1
    if not LEDGER.is_file():
        print(f"ERROR: {LEDGER.relative_to(ROOT)} is missing", file=sys.stderr)
        return 1

    ledger = LEDGER.read_text(encoding="utf-8")
    releases = table_rows(section_body(ledger, "Published releases"))
    builds = table_rows(section_body(ledger, "Qualification builds"))
    version = cargo_version()

    if not releases:
        errors.append("Published releases table is empty or malformed")
    if not builds:
        errors.append("Qualification builds table is empty or malformed")

    release_by_version: dict[str, list[tuple[str, str]]] = {}
    for cells in releases:
        if len(cells) != 7:
            errors.append(f"Published release row has {len(cells)} cells, expected 7: {cells}")
            continue
        rel_version, _tag, _date, artifact, obj, _kernels, status = cells
        check_hash(artifact, "artifact", rel_version, errors)
        check_hash(obj, "object", rel_version, errors)
        release_by_version.setdefault(rel_version, []).append((artifact, status))
        if "published" in status.lower() and artifact not in PLACEHOLDERS and not HEX64.match(artifact):
            errors.append(
                f"{rel_version}: a published binary needs a real SHA-256, got {artifact!r}"
            )

    for rel_version, entries in release_by_version.items():
        published = [(artifact, status) for artifact, status in entries if "published" in status.lower()]
        binaries = {artifact for artifact, _status in published if artifact not in PLACEHOLDERS}
        source_only = any(artifact == "source-only" for artifact, _status in published)
        if len(binaries) > 1:
            errors.append(
                f"{rel_version}: published with {len(binaries)} different artifacts; "
                "bump the version instead"
            )
        if source_only and binaries:
            errors.append(
                f"{rel_version}: published both source-only and as a binary; "
                "bump the version instead"
            )

    build_entries: list[tuple[str, str, str, str, str]] = []
    for cells in builds:
        if len(cells) != 6:
            errors.append(f"Qualification build row has {len(cells)} cells, expected 6: {cells}")
            continue
        build_version, date, artifact, obj, kernels, status = cells
        check_hash(artifact, "artifact", build_version, errors)
        check_hash(obj, "object", build_version, errors)
        build_entries.append((build_version, date, artifact, obj, status))

    build_versions = {entry[0] for entry in build_entries}
    if version not in release_by_version and version not in build_versions:
        errors.append(
            f"Cargo.toml version {version} has no ledger row "
            "(Published releases or Qualification builds)"
        )

    if not PRQ05.is_file():
        errors.append(f"{PRQ05.relative_to(ROOT)} is missing")
    else:
        prq = PRQ05.read_text(encoding="utf-8")
        prq_artifact = re.search(r"^\s*artifact\s+([0-9a-f]{64})\s*$", prq, re.MULTILINE)
        prq_version = re.search(r"^\s*version\s+warden\s+(\S+)\s*$", prq, re.MULTILINE)
        prq_object = re.search(
            r"object SHA-256\s+`?([0-9a-f]{64})`?", prq, re.MULTILINE
        )
        prq_status = re.search(r"status=`([A-Z_]+)", prq)

        # R42-T3-01: Fail closed when required PRQ_05 fields are missing or malformed.
        if prq_version is None:
            errors.append("PRQ_05 is missing a parseable `version warden <ver>` line")
        if prq_artifact is None:
            errors.append("PRQ_05 is missing a parseable `artifact <64-hex>` line")
        if prq_object is None:
            errors.append("PRQ_05 is missing a parseable `object SHA-256 <64-hex>` line")

        if prq_version and prq_version.group(1) != version:
            errors.append(
                f"PRQ_05 version {prq_version.group(1)} != Cargo.toml {version}"
            )

        if prq_artifact:
            artifact = prq_artifact.group(1)
            matches = [
                entry
                for entry in build_entries
                if entry[2] == artifact
            ]
            releases_with_artifact = [
                (rel_version, status)
                for rel_version, entries in release_by_version.items()
                for art, status in entries
                if art == artifact
            ]
            if not matches and not releases_with_artifact:
                errors.append(
                    "PRQ_05 artifact is not recorded in RELEASE_LEDGER.md: "
                    f"{artifact}"
                )
            for build_version, _date, _artifact, obj, status in matches:
                if prq_version and build_version != prq_version.group(1):
                    errors.append(
                        f"PRQ_05 artifact belongs to {build_version} in the ledger, "
                        f"not {prq_version.group(1)}"
                    )
                if prq_object and obj != prq_object.group(1):
                    errors.append(
                        f"ledger object {obj} != PRQ_05 object {prq_object.group(1)}"
                    )
                if prq_status and prq_status.group(1) == "QUALIFIED" and "planned" in status.lower():
                    errors.append(
                        f"{build_version}: a QUALIFIED PRQ_05 artifact cannot be a planned ledger row"
                    )
            if prq_version:
                published_source_only = any(
                    "source-only" in status.lower() and "published" in status.lower()
                    for rel_version, entries in release_by_version.items()
                    if rel_version == prq_version.group(1)
                    for _artifact, status in entries
                )
                if published_source_only:
                    for build_version, _date, _artifact, _obj, status in matches:
                        if build_version == prq_version.group(1) and "not for publication" not in status.lower():
                            errors.append(
                                f"{build_version}: version was published source-only; "
                                "this qualification build must say NOT FOR PUBLICATION"
                            )

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(
            f"Release ledger verification failed ({len(errors)} issue(s)).",
            file=sys.stderr,
        )
        return 1

    print(
        "Release ledger verified: "
        f"{len(release_by_version)} published version(s), "
        f"{len(build_entries)} qualification build(s), "
        f"current {version}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
