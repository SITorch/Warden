#!/usr/bin/env python3
"""Pre-release security gate for WARDEN.

Checks:
1. Zero `.unwrap()` calls in production Rust code under `src/*.rs` (before `#[cfg(test)]`).
2. `unsafe` usage in production code is restricted to the audited FFI/syscall/BPF allowlist.
3. Required systemd hardening directives are present in `systemd/warden.service`.
4. Optional `--binary <path>` ELF hardening checks via `readelf` (PIE, NX stack, RELRO, no unsafe RPATH).
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

UNSAFE_ALLOWLIST = frozenset(
    {
        "src/binary_provenance.rs",
        "src/bridge.rs",
        "src/cloud_sync.rs",
        "src/config.rs",
        "src/config_engine.rs",
        "src/detect.rs",
        "src/doctor.rs",
        "src/dpi_meta.rs",
        "src/egress.rs",
        "src/events.rs",
        "src/guard.rs",
        "src/health.rs",
        "src/heartbeat.rs",
        "src/hmac.rs",
        "src/loader.rs",
        "src/net_vol.rs",
        "src/respond.rs",
        "src/telemetry.rs",
        "src/tls.rs",
        "src/xdp.rs",
    }
)

REQUIRED_SYSTEMD_DIRECTIVES = (
    "NoNewPrivileges=true",
    "CapabilityBoundingSet=",
    "ProtectSystem=",
    "PrivateTmp=",
    "OnFailure=warden-deadman@%n.service",
)


def production_lines(path: pathlib.Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    for idx, line in enumerate(lines):
        if re.match(r"^\s*#\[cfg\(test\)\]", line):
            return lines[:idx]
    return lines


def check_rust_safety() -> list[str]:
    errors: list[str] = []
    for path in sorted((ROOT / "src").glob("*.rs")):
        rel = path.relative_to(ROOT).as_posix()
        prod = production_lines(path)
        unwrap_lines = [
            idx + 1
            for idx, line in enumerate(prod)
            if ".unwrap(" in line and not line.lstrip().startswith("//")
        ]
        if unwrap_lines:
            errors.append(f"{rel}: production .unwrap() found at lines {unwrap_lines}")

        unsafe_lines = [
            idx + 1
            for idx, line in enumerate(prod)
            if re.search(r"\bunsafe\b", line) and not line.lstrip().startswith("//")
        ]
        if unsafe_lines and rel not in UNSAFE_ALLOWLIST:
            errors.append(
                f"{rel}: unapproved `unsafe` at lines {unsafe_lines} "
                "(not in UNSAFE_ALLOWLIST)"
            )
    return errors


def check_systemd_hardening() -> list[str]:
    errors: list[str] = []
    unit_path = ROOT / "systemd" / "warden.service"
    text = unit_path.read_text(encoding="utf-8")
    for directive in REQUIRED_SYSTEMD_DIRECTIVES:
        if directive not in text:
            errors.append(f"systemd/warden.service: missing hardening directive '{directive}'")
    return errors


def check_elf_hardening(binary: pathlib.Path) -> list[str]:
    errors: list[str] = []
    if not binary.is_file():
        return [f"binary not found: {binary}"]

    hdr = subprocess.check_output(["readelf", "-h", str(binary)], text=True)
    if not re.search(r"Type:\s+DYN\b", hdr):
        errors.append(f"{binary}: expected PIE (ELF Type: DYN)")

    phdrs = subprocess.check_output(["readelf", "-lW", str(binary)], text=True)
    if "GNU_RELRO" not in phdrs:
        errors.append(f"{binary}: missing GNU_RELRO segment")

    stack_match = re.search(r"GNU_STACK\s+.*\s+(RWE|RW|R)\s+", phdrs)
    if not stack_match:
        errors.append(f"{binary}: missing GNU_STACK segment")
    elif "E" in stack_match.group(1):
        errors.append(f"{binary}: executable stack detected (GNU_STACK flags={stack_match.group(1)})")

    dyn = subprocess.check_output(["readelf", "-d", str(binary)], text=True)
    if "BIND_NOW" not in dyn and "NOW" not in dyn:
        errors.append(f"{binary}: missing BIND_NOW (Full RELRO required)")
    for line in dyn.splitlines():
        if ("RPATH" in line or "RUNPATH" in line) and any(
            bad in line for bad in ("/home/", "/tmp/", ".:", ":.")
        ):
            errors.append(f"{binary}: unsafe RPATH/RUNPATH entry: {line.strip()}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="WARDEN pre-release security gate")
    parser.add_argument(
        "--binary",
        type=pathlib.Path,
        default=ROOT / "target" / "release" / "warden",
        help="Release ELF binary to inspect (REQUIRED unless --source-only is passed)",
    )
    parser.add_argument(
        "--source-only",
        action="store_true",
        help="Skip ELF binary hardening check (for source-only CI stages only; NOT valid for Release Gate)",
    )
    args = parser.parse_args()

    errors: list[str] = []
    errors.extend(check_rust_safety())
    errors.extend(check_systemd_hardening())
    if not args.source_only:
        if args.binary is None or not args.binary.is_file():
            errors.append(
                f"release gate requires a real compiled ELF binary at {args.binary} (P2 #19); pass --binary <path> after `cargo build --release`"
            )
        else:
            errors.extend(check_elf_hardening(args.binary))

    if errors:
        for err in errors:
            print(f"SECURITY GATE ERROR: {err}", file=sys.stderr)
        return 1

    print("Release security gate: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
