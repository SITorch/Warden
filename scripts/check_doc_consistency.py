#!/usr/bin/env python3
"""Documentation / artifact consistency gate for WARDEN.

The released documents describe one concrete eBPF object and one release binary.
Those facts must never drift silently after a rebuild. This gate treats the
following files as the only canonical sources of truth:

    bpf/.built-from        source digest + object SHA-256
    bpf/warden.bpf.o       object bytes (size, SHA-256, FNV-1a)
    target/release/warden  release binary (size, version, embedded object id)
    Cargo.toml             package version

Everything else is derived. `--check` (the default) fails when a current-authority
document contradicts a canonical fact, when the evidence manifest is stale, or
when a stale "current object" claim survives. `--fix` re-synchronizes the derived
values and then re-runs the same checks.

Workflow
--------
    make docs-check    # verify (also runs in CI)
    make docs-sync     # after `make bpf` / a release rebuild, then commit

Historical records (Mission 15/16, stability snapshots, PRQ-00/01, the old
FINAL-02 kernel matrix and the PRQ-01 limitations snapshot) are deliberately
exempt: rewriting them would falsify the record. They are expected to say that
they are historical, and their object digests stay as written.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from sync_provenance import compute_makefile_source_digest, sha256_file  # noqa: E402

BPF_OBJ = ROOT / "bpf" / "warden.bpf.o"
BUILT_FROM = ROOT / "bpf" / ".built-from"
BIN = ROOT / "target" / "release" / "warden"
MANIFEST = ROOT / "docs" / "release" / "EVIDENCE_MANIFEST.md"
PRQ05 = ROOT / "docs" / "release" / "PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md"
SBOM = ROOT / "docs" / "release" / "warden_beta2.spdx.json"

# Documents that must always carry the current object identity.
CANONICAL_DOCS = [
    ROOT / "README_TECHNICAL_REFERENCE.md",
    ROOT / "docs" / "release" / "WARDEN_FINAL_KNOWN_LIMITATIONS.md",
]

# Historical snapshots: exempt from every prose check. Rewriting them would
# falsify the record.
HISTORICAL_PREFIXES = (
    "docs/security/WARDEN_MISSION_15",
    "docs/security/WARDEN_MISSION_16",
    "docs/release/WARDEN_STABILITY_",
    "docs/release/PRQ_00_",
    "docs/release/PRQ_01_",
    "docs/release/PRQ_FINAL_ENFORCEMENT_PROOF",
    "docs/release/PRQ_FINAL_KERNEL_COMPATIBILITY",
    "docs/release/WARDEN_KNOWN_LIMITATIONS.md",
)

# Dated decision records: the stale-phrase ban still applies, but their
# "current at that time" object values are frozen. A new artifact gets a new
# dated addendum; old addenda are never rewritten in place.
FROZEN_VALUE_PREFIXES = HISTORICAL_PREFIXES + (
    "docs/release/PRQ_02_DOCUMENTATION_CONTRADICTIONS",
    "docs/release/WARDEN_FINAL_RELEASE_DECISION",
    "docs/release/WARDEN_FINAL_PRODUCTION_QUALIFICATION",
    "docs/release/WARDEN_PUBLIC_RELEASE_READINESS",
)

# Phrases that were true before the 2026-12-07 requalification and must not
# reappear in a current-authority document.
BANNED_PHRASES = (
    "has not been re-qualified",
    "has not received a fresh privileged qualification",
    "current-object privileged requalification is `NOT_RUN`",
    "current-object privileged requalification remains `NOT_RUN`",
    "Current-object privileged requalification is `NOT_RUN`",
    "Current-object privileged requalification remains `NOT_RUN`",
)

CURRENT_OBJECT = re.compile(r"current\s+(?:built\s+)?object", re.IGNORECASE)
HISTORICAL_MARKER = re.compile(
    r"\bthen-current\b|\bat that time\b|\bprior object\b|\bold object\b"
    r"|\bsuperseded\b|\bhistorical object\b|\bearlier object\b"
    r"|\baddendum\b[^\n]*\b20\d{2}-\d{2}-\d{2}\b"
    r"|\b20\d{2}-\d{2}-\d{2}\b[^\n]*\baddendum\b"
    r"|\brequalification\b[^\n]*\b20\d{2}-\d{2}-\d{2}\b"
    r"|\b20\d{2}-\d{2}-\d{2}\b[^\n]*\brequalification\b"
    r"|\bharness on\b[^\n]*\b20\d{2}-\d{2}-\d{2}\b"
    r"|\b20\d{2}-\d{2}-\d{2}\b[^\n]*\bharness\b",
    re.IGNORECASE,
)
HEADING = re.compile(r"^#{1,6}\s")
DATED_HEADING = re.compile(r"^#{1,6}\s+.*\b20\d{2}-\d{2}-\d{2}\b")
HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
FNV_TOKEN = re.compile(r"(?i)(fnv-1a\s*`?)(0x)?([0-9a-f]{8,16})(`?)")
SIZE_BYTES = re.compile(r"(\d[\d,]*) bytes")


@dataclass(frozen=True)
class Facts:
    version: str
    obj_sha: str
    obj_size: int
    obj_fnv: str
    src_digest: str
    bin_sha: str | None
    bin_size: int | None
    bin_version: str | None
    # The qualified release artifact recorded in PRQ_05. A CI rebuild is not
    # required to be byte-identical, so the binary identity in committed
    # documents is checked against this record, not against the local build.
    artifact_sha: str | None
    artifact_version: str | None
    qualified: bool


def fnv1a64(data: bytes) -> str:
    value = 0xCBF29CE484222325
    for byte in data:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016x}"


def cargo_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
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


def read_version_stamp() -> tuple[str, int, str] | None:
    """Return (version, object size, fnv hex) from the release binary, if runnable."""
    if not BIN.is_file():
        return None
    try:
        proc = subprocess.run(
            [str(BIN), "--version"], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    match = re.search(
        r"^warden (\S+) — eBPF object (\d+) bytes \(fnv-1a ([0-9a-f]+)\)$",
        proc.stdout.strip(),
    )
    if not match:
        return None
    return match.group(1), int(match.group(2)), match.group(3)


def collect_facts() -> Facts:
    obj_bytes = BPF_OBJ.read_bytes()
    obj_sha = sha256_file(BPF_OBJ)
    obj_size = len(obj_bytes)
    obj_fnv = fnv1a64(obj_bytes)
    src_digest = compute_makefile_source_digest()
    version = cargo_version()

    bin_sha = bin_size = bin_version = None
    if BIN.is_file():
        bin_sha = sha256_file(BIN)
        bin_size = BIN.stat().st_size
        stamp = read_version_stamp()
        if stamp:
            bin_version = stamp[0]

    artifact_sha = artifact_version = None
    qualified = False
    if PRQ05.is_file():
        text = PRQ05.read_text(encoding="utf-8")
        match = re.search(r"^\s*artifact\s+([0-9a-f]{64})\s*$", text, re.MULTILINE)
        if match:
            artifact_sha = match.group(1)
        match = re.search(r"^\s*version\s+warden\s+(\S+)\s*$", text, re.MULTILINE)
        if match:
            artifact_version = match.group(1)
        match = re.search(r"status=`([A-Z_]+)", text)
        qualified = bool(match and match.group(1) == "QUALIFIED")

    return Facts(
        version=version,
        obj_sha=obj_sha,
        obj_size=obj_size,
        obj_fnv=obj_fnv,
        src_digest=src_digest,
        bin_sha=bin_sha,
        bin_size=bin_size,
        bin_version=bin_version,
        artifact_sha=artifact_sha,
        artifact_version=artifact_version,
        qualified=qualified,
    )


def is_historical(rel: str) -> bool:
    return any(rel.startswith(prefix) for prefix in HISTORICAL_PREFIXES)


def is_value_frozen(rel: str) -> bool:
    return any(rel.startswith(prefix) for prefix in FROZEN_VALUE_PREFIXES)


def iter_markdown() -> list[Path]:
    paths: list[Path] = []
    for path in ROOT.rglob("*.md"):
        parts = set(path.parts)
        # `.claude/worktrees` holds independent checkouts with their own
        # current-object prose; scanning them would compare another tree's
        # documentation against this tree's object.
        if ".git" in parts or ".claude" in parts or "target" in parts or "node_modules" in parts:
            continue
        paths.append(path)
    return sorted(paths)


def check_built_from(facts: Facts, errors: list[str]) -> None:
    if not BUILT_FROM.is_file():
        errors.append("bpf/.built-from is missing")
        return
    parts = BUILT_FROM.read_text(encoding="utf-8").strip().split()
    if len(parts) != 2:
        errors.append("bpf/.built-from must contain exactly two fields: source digest and object SHA-256")
        return
    src, obj = parts
    if src != facts.src_digest:
        errors.append(
            "bpf/.built-from source digest is stale: record the output of `make bpf` "
            f"({facts.src_digest}) instead of {src}"
        )
    if obj != facts.obj_sha:
        errors.append(
            "bpf/.built-from object SHA-256 does not match bpf/warden.bpf.o: "
            f"expected {facts.obj_sha}, found {obj}"
        )


def check_binary(facts: Facts, errors: list[str]) -> None:
    if not BIN.is_file():
        return  # Unbuilt tree: object/doc checks still run.
    if facts.bin_version is None:
        errors.append(f"{BIN} is present but `--version` could not be parsed")
        return
    if facts.bin_version != facts.version:
        errors.append(
            f"release binary reports {facts.bin_version}, Cargo.toml says {facts.version}"
        )
    stamp = read_version_stamp()
    assert stamp is not None
    _, size, fnv = stamp
    if size != facts.obj_size:
        errors.append(
            f"release binary embeds a {size}-byte eBPF object, bpf/warden.bpf.o is {facts.obj_size} bytes"
        )
    if fnv != facts.obj_fnv:
        errors.append(
            f"release binary embeds fnv-1a {fnv}, bpf/warden.bpf.o is {facts.obj_fnv}"
        )


def check_sbom(facts: Facts, errors: list[str]) -> None:
    # W8-M86: Fail closed if the SBOM file is missing or omits required root entries.
    if not SBOM.is_file():
        errors.append(f"{SBOM.relative_to(ROOT)} is missing")
        return
    try:
        doc = json.loads(SBOM.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"{SBOM.relative_to(ROOT)} is not valid JSON: {exc}")
        return
    wanted = {"SPDXRef-bpf-object": facts.obj_sha}
    expected_bin = facts.artifact_sha or facts.bin_sha
    if expected_bin:
        wanted["SPDXRef-warden"] = expected_bin
    found: set[str] = set()
    for pkg in doc.get("packages", []):
        spdx_id = pkg.get("SPDXID")
        if spdx_id not in wanted:
            continue
        found.add(spdx_id)
        checksums = {
            c.get("algorithm"): c.get("checksumValue")
            for c in pkg.get("checksums", [])
        }
        if checksums.get("SHA256") != wanted[spdx_id]:
            errors.append(
                f"{SBOM.relative_to(ROOT)} {spdx_id} SHA256 is {checksums.get('SHA256')}, "
                f"expected {wanted[spdx_id]}"
            )
    for missing_id in sorted(set(wanted) - found):
        errors.append(
            f"{SBOM.relative_to(ROOT)} is missing required package entry {missing_id}"
        )


def check_manifest(facts: Facts, errors: list[str]) -> None:
    if not MANIFEST.is_file():
        errors.append(f"{MANIFEST.relative_to(ROOT)} is missing")
        return
    text = MANIFEST.read_text(encoding="utf-8")
    rows = {
        m.group(1): (int(m.group(2)), m.group(3))
        for m in re.finditer(
            r"^\| `([^`]+)` \| (\d+) \| `([0-9a-f]{64})` \|$", text, re.MULTILINE
        )
    }
    obj = rows.get("bpf/warden.bpf.o")
    if obj is None:
        errors.append("EVIDENCE_MANIFEST.md has no bpf/warden.bpf.o row")
    elif obj != (facts.obj_size, facts.obj_sha):
        errors.append(
            "EVIDENCE_MANIFEST.md bpf/warden.bpf.o row is stale: "
            f"{obj[0]} bytes / {obj[1]}, expected {facts.obj_size} / {facts.obj_sha}"
        )
    expected_bin = facts.artifact_sha or facts.bin_sha
    if expected_bin:
        row = rows.get("target/release/warden")
        if row is None:
            errors.append("EVIDENCE_MANIFEST.md has no target/release/warden row")
        elif row[1] != expected_bin:
            errors.append(
                "EVIDENCE_MANIFEST.md target/release/warden SHA-256 is stale: "
                f"{row[1]}, expected {expected_bin}"
            )
        elif facts.bin_sha == expected_bin and facts.bin_size and row[0] != facts.bin_size:
            errors.append(
                "EVIDENCE_MANIFEST.md target/release/warden size is stale: "
                f"{row[0]} bytes, expected {facts.bin_size}"
            )
    if "PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md" not in text:
        errors.append(
            "EVIDENCE_MANIFEST.md qualification notice must point at "
            "docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md"
        )


def check_prq05(facts: Facts, errors: list[str]) -> None:
    if not PRQ05.is_file():
        errors.append(f"{PRQ05.relative_to(ROOT)} is missing")
        return
    text = PRQ05.read_text(encoding="utf-8")
    status = re.search(r"status=`([A-Z_]+)", text)
    if not status:
        errors.append("PRQ_05 must start with an explicit status=`...` token")
        return
    current_section = text.split("## 1.", 1)[1].split("## 2.", 1)[0] if "## 2." in text else text
    if facts.obj_sha not in current_section:
        errors.append(
            "PRQ_05 current matrix does not name the current eBPF object SHA-256 "
            f"({facts.obj_sha})"
        )
    if facts.artifact_version and facts.artifact_version != facts.version:
        errors.append(
            f"PRQ_05 artifact version {facts.artifact_version} != Cargo.toml {facts.version}"
        )
    if not facts.qualified:
        return  # Honest unqualified state; canonical docs are checked separately.

    qualified = re.search(r"status=`QUALIFIED(?: — (\d+) kernels?, one artifact)?`", text)
    if not qualified:
        errors.append("PRQ_05 status token is QUALIFIED but the header is malformed")
        return
    rows = [
        line
        for line in current_section.splitlines()
        if re.match(r"^\| .*?`\d+\.\d+[^`]*`", line)
    ]
    declared = int(qualified.group(1)) if qualified.group(1) else None
    if declared is None:
        errors.append("PRQ_05 qualified status must declare the kernel count")
    elif len(rows) != declared:
        errors.append(
            f"PRQ_05 declares {declared} kernels but the current matrix has {len(rows)} rows"
        )
    if len(rows) < 5:
        errors.append(
            f"PRQ_05 current matrix has {len(rows)} kernel rows; the 2026-12-07 release "
            "candidate covers five"
        )
    if not facts.artifact_sha:
        errors.append("PRQ_05 must record the qualified release artifact SHA-256")


def check_canonical_docs(facts: Facts, errors: list[str]) -> None:
    for path in CANONICAL_DOCS:
        if not path.is_file():
            errors.append(f"{path.relative_to(ROOT)} is missing")
            continue
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        if facts.obj_sha not in text:
            errors.append(
                f"{rel} does not carry the current object SHA-256 ({facts.obj_sha})"
            )
            continue
        identity = re.search(
            r"The current built object is ([\d,]+) bytes, SHA-256 `([0-9a-f]{64})`, "
            r"FNV-1a `([0-9a-f]{8,16})`",
            text,
        )
        if identity:
            size, sha, fnv = identity.groups()
            if int(size.replace(",", "")) != facts.obj_size:
                errors.append(f"{rel}: current-object size {size} bytes != {facts.obj_size:,}")
            if sha != facts.obj_sha:
                errors.append(f"{rel}: current-object SHA-256 {sha} != {facts.obj_sha}")
            if fnv != facts.obj_fnv:
                errors.append(f"{rel}: current-object fnv-1a {fnv} != {facts.obj_fnv}")
        identity = re.search(
            r"Current (?:Beta 2|Release Candidate \d+) BPF object identity: `([0-9a-f]{64})`"
            r"(?: \(([\d,]+) bytes, FNV-1a `([0-9a-f]{8,16})`)?",
            text,
        )
        if identity:
            sha, size, fnv = identity.groups()
            if sha != facts.obj_sha:
                errors.append(f"{rel}: current object identity {sha} != {facts.obj_sha}")
            if size and int(size.replace(",", "")) != facts.obj_size:
                errors.append(f"{rel}: current-object size {size} bytes != {facts.obj_size:,}")
            if fnv and fnv != facts.obj_fnv:
                errors.append(f"{rel}: current-object fnv-1a {fnv} != {facts.obj_fnv}")
        if not facts.qualified:
            honest = re.search(
                r"not (?:been )?re-?qualified"
                r"|requalification[^.\n]*`?(?:NOT_RUN|not run|pending)"
                r"|qualification[^.\n]*`?(?:NOT_RUN|not run|pending)",
                text,
                re.IGNORECASE,
            )
            if not honest:
                errors.append(
                    f"{rel} must state that the current object is not requalified "
                    "while PRQ_05 status is not QUALIFIED"
                )


def check_current_object_lines(facts: Facts, errors: list[str]) -> None:
    formatted_size = f"{facts.obj_size:,}"
    for path in iter_markdown():
        rel = path.relative_to(ROOT).as_posix()
        historical = is_historical(rel)
        frozen_values = is_value_frozen(rel)
        section_dated = False
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if HEADING.match(line):
                section_dated = bool(DATED_HEADING.match(line))
            if not historical and facts.qualified:
                lowered = line.lower()
                for phrase in BANNED_PHRASES:
                    if phrase.lower() in lowered:
                        errors.append(
                            f"{rel}:{lineno}: stale phrase from before requalification: {phrase!r}"
                        )
            if frozen_values or section_dated:
                continue
            if not CURRENT_OBJECT.search(line) or HISTORICAL_MARKER.search(line):
                continue
            for sha in HEX64.findall(line):
                if sha != facts.obj_sha:
                    errors.append(
                        f"{rel}:{lineno}: current-object SHA-256 {sha} != {facts.obj_sha}"
                    )
            for _prefix, _hexmark, fnv, _tick in FNV_TOKEN.findall(line):
                if fnv != facts.obj_fnv:
                    errors.append(
                        f"{rel}:{lineno}: current-object fnv-1a {fnv} != {facts.obj_fnv}"
                    )
            for raw in SIZE_BYTES.findall(line):
                if int(raw.replace(",", "")) != facts.obj_size:
                    errors.append(
                        f"{rel}:{lineno}: current-object size {raw} bytes != {formatted_size}"
                    )


def run_checks(facts: Facts) -> list[str]:
    errors: list[str] = []
    check_built_from(facts, errors)
    check_binary(facts, errors)
    check_sbom(facts, errors)
    check_manifest(facts, errors)
    check_prq05(facts, errors)
    check_canonical_docs(facts, errors)
    check_current_object_lines(facts, errors)
    return errors


# --------------------------------------------------------------------------- fix


def provenance_sync_needed(facts: Facts) -> bool:
    if BUILT_FROM.is_file():
        parts = BUILT_FROM.read_text(encoding="utf-8").strip().split()
        if len(parts) == 2 and parts[0] == facts.src_digest and parts[1] == facts.obj_sha:
            return False
    return True


def sbom_sync_needed(facts: Facts) -> bool:
    if not SBOM.is_file():
        return False
    try:
        doc = json.loads(SBOM.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return True
    wanted = {"SPDXRef-bpf-object": facts.obj_sha}
    expected_bin = facts.artifact_sha or facts.bin_sha
    if expected_bin:
        wanted["SPDXRef-warden"] = expected_bin
    for pkg in doc.get("packages", []):
        spdx_id = pkg.get("SPDXID")
        if spdx_id in wanted:
            checksums = {c.get("algorithm"): c.get("checksumValue") for c in pkg.get("checksums", [])}
            if checksums.get("SHA256") != wanted[spdx_id]:
                return True
    return False


def fix_canonical_docs(facts: Facts) -> list[str]:
    """Repair the two authoritative identity sentences even when a long line
    contains a word that makes the generic scanner treat it as historical."""
    changed: list[str] = []
    formatted_size = f"{facts.obj_size:,}"
    for path in CANONICAL_DOCS:
        if not path.is_file():
            continue
        original = path.read_text(encoding="utf-8")

        def replace_current(match: re.Match[str]) -> str:
            return (
                f"{match.group(1)}{formatted_size}{match.group(2)}"
                f"{facts.obj_sha}{match.group(3)}{facts.obj_fnv}{match.group(4)}"
            )

        text = re.sub(
            r"(The current built object is )[\d,]+"
            r"( bytes, SHA-256 `)[0-9a-f]{64}"
            r"(`, FNV-1a `)[0-9a-f]{8,16}(`)",
            replace_current,
            original,
        )
        text = re.sub(
            r"(Current (?:Beta 2|Release Candidate \d+) BPF object identity: `)[0-9a-f]{64}(`)",
            lambda m: f"{m.group(1)}{facts.obj_sha}{m.group(2)}",
            text,
        )
        if text != original:
            path.write_text(text, encoding="utf-8")
            changed.append(path.relative_to(ROOT).as_posix())
    return changed


def fix_current_object_lines(facts: Facts) -> list[str]:
    changed: list[str] = []
    formatted_size = f"{facts.obj_size:,}"
    for path in iter_markdown():
        rel = path.relative_to(ROOT).as_posix()
        if is_value_frozen(rel):
            continue
        original = path.read_text(encoding="utf-8")
        lines = original.splitlines(keepends=True)
        touched = False
        section_dated = False
        for index, line in enumerate(lines):
            if HEADING.match(line):
                section_dated = bool(DATED_HEADING.match(line))
            if section_dated:
                continue
            if not CURRENT_OBJECT.search(line) or HISTORICAL_MARKER.search(line):
                continue
            new_line = HEX64.sub(facts.obj_sha, line)
            new_line = FNV_TOKEN.sub(
                lambda m: f"{m.group(1)}{m.group(2) or ''}{facts.obj_fnv}{m.group(4)}",
                new_line,
            )
            new_line = SIZE_BYTES.sub(f"{formatted_size} bytes", new_line)
            if new_line != line:
                lines[index] = new_line
                touched = True
        if touched:
            path.write_text("".join(lines), encoding="utf-8")
            changed.append(rel)
    return changed


def manifest_needs_regen(facts: Facts) -> bool:
    if not MANIFEST.is_file():
        return True
    text = MANIFEST.read_text(encoding="utf-8")
    rows = {
        m.group(1): (int(m.group(2)), m.group(3))
        for m in re.finditer(
            r"^\| `([^`]+)` \| (\d+) \| `([0-9a-f]{64})` \|$", text, re.MULTILINE
        )
    }
    if rows.get("bpf/warden.bpf.o") != (facts.obj_size, facts.obj_sha):
        return True
    expected_bin = facts.artifact_sha or facts.bin_sha
    if expected_bin:
        row = rows.get("target/release/warden")
        if row is None or row[1] != expected_bin:
            return True
        if facts.bin_sha == expected_bin and facts.bin_size and row[0] != facts.bin_size:
            return True
    if "PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md" not in text:
        return True
    return False


def fix(facts: Facts) -> int:
    need_data_sync = (
        provenance_sync_needed(facts)
        or sbom_sync_needed(facts)
        or manifest_needs_regen(facts)
    )
    local_is_artifact = (
        facts.bin_sha is None
        or facts.artifact_sha is None
        or facts.bin_sha == facts.artifact_sha
    )
    if need_data_sync and not local_is_artifact:
        print(
            "ERROR: target/release/warden is not the qualified release artifact.\n"
            f"  local binary : {facts.bin_sha}\n"
            f"  PRQ_05 record: {facts.artifact_sha}\n"
            "A fresh build is not automatically a qualified artifact. Re-run the\n"
            "kernel matrix with the new binary, update\n"
            "docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md, then run `make docs-sync`.",
            file=sys.stderr,
        )
        return 1

    synced = False
    if provenance_sync_needed(facts) or sbom_sync_needed(facts):
        cmd = [sys.executable, str(ROOT / "scripts" / "sync_provenance.py")]
        if BIN.is_file():
            cmd += ["--binary", str(BIN)]
        print("running:", " ".join(cmd[1:]))
        result = subprocess.run(cmd, cwd=str(ROOT))
        if result.returncode != 0:
            return result.returncode
        synced = True

    changed = fix_canonical_docs(facts)
    changed += fix_current_object_lines(facts)
    if changed:
        print("updated current-object identity in:")
        for rel in changed:
            print(f"  {rel}")

    if not synced and manifest_needs_regen(facts):
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "generate_evidence_manifest.py")],
            cwd=str(ROOT),
        )
        if result.returncode != 0:
            return result.returncode

    # Re-read canonical facts from disk: the fixers may have rewritten the object
    # stamp, a document or the manifest.
    return run(fix=False)


def run(fix: bool = False) -> int:
    if not BPF_OBJ.is_file():
        print(
            f"ERROR: {BPF_OBJ.relative_to(ROOT)} is missing; run `make bpf` first.",
            file=sys.stderr,
        )
        return 1
    facts = collect_facts()
    if fix:
        return fix_and_check()

    errors = run_checks(facts)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(
            f"\n{len(errors)} documentation/artifact inconsistency(ies). "
            "Run `make docs-sync` (or `python3 scripts/check_doc_consistency.py --fix`) "
            "and review the diff.",
            file=sys.stderr,
        )
        return 1
    print(
        "Documentation consistency verified: "
        f"warden {facts.version}, object {facts.obj_size} bytes, "
        f"sha256 {facts.obj_sha[:8]}…, fnv-1a {facts.obj_fnv}"
    )
    return 0


def fix_and_check() -> int:
    facts = collect_facts()
    return fix(facts)


def main() -> int:
    parser = argparse.ArgumentParser(description="Check or fix WARDEN documentation/artifact consistency")
    parser.add_argument(
        "--fix",
        action="store_true",
        help="synchronize derived values from bpf/.built-from and the built artifact, then re-check",
    )
    args = parser.parse_args()
    return run(fix=args.fix)


if __name__ == "__main__":
    raise SystemExit(main())
