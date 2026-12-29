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
        "src/blind_spots.rs",
        "src/bridge.rs",
        "src/broker.rs",
        "src/broker/session.rs",
        "src/config.rs",
        "src/config_engine.rs",
        "src/detect.rs",
        "src/daemon.rs",
        "src/doctor.rs",
        "src/dpi_meta.rs",
        "src/egress.rs",
        "src/events.rs",
        "src/guard.rs",
        "src/privilege.rs",
        "src/priv_broker.rs",
        "src/plugins/supervisor.rs",
        "src/remote_control.rs",
        "src/secure_fs.rs",
        "src/health.rs",
        "src/heartbeat.rs",
        "src/loader.rs",
        "src/loader/broker_fds.rs",
        "src/loader/cgroup.rs",
        "src/loader/inspection.rs",
        "src/main.rs",
        "src/net_vol.rs",
        "src/respond.rs",
        "src/telemetry.rs",
        "src/tls.rs",
        "src/xdp.rs",
    }
)

REQUIRED_SYSTEMD_VALUES: dict[str, set[str]] = {
    "NoNewPrivileges": {"true", "yes", "1"},
    "ProtectSystem": {"strict", "full"},
    "ProtectKernelTunables": {"true", "yes", "1"},
    "ProtectKernelModules": {"true", "yes", "1"},
    "PrivateDevices": {"true", "yes", "1"},
    "PrivateTmp": {"true", "yes", "1"},
    "OnFailure": {"warden-deadman@%n.service"},
}

FORBIDDEN_SYSTEMD_CAPS = frozenset({"CAP_DAC_OVERRIDE", "CAP_SYS_MODULE"})

SAFE_RPATH_PREFIXES = ("/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib")


def _strip_rust_literals_and_comments(
    line: str, block_comment_depth: int, raw_str_hashes: int | None, in_string: bool
) -> tuple[str, int, int | None, bool]:
    """W8-M85: Lexer-aware stripping of comments, multi-line string literals,
    raw strings, and char literals so `{` / `}` inside them cannot desync
    `#[cfg(test)]` brace tracking."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if block_comment_depth > 0:
            if line[i : i + 2] == "/*":
                block_comment_depth += 1
                i += 2
            elif line[i : i + 2] == "*/":
                block_comment_depth -= 1
                i += 2
            else:
                i += 1
            continue
        if raw_str_hashes is not None:
            if line[i] == '"' and line[i + 1 : i + 1 + raw_str_hashes] == "#" * raw_str_hashes:
                i += 1 + raw_str_hashes
                raw_str_hashes = None
            else:
                i += 1
            continue
        if in_string:
            if line[i] == "\\":
                i += 2
            elif line[i] == '"':
                in_string = False
                i += 1
            else:
                i += 1
            continue
        # Line comment
        if line[i : i + 2] == "//":
            break
        # Block comment start
        if line[i : i + 2] == "/*":
            block_comment_depth += 1
            i += 2
            continue
        # Raw string literal: r#"..."# or br#"..."#
        if line[i] in ("r", "b") and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
            j = i + 1
            if line[i] == "b" and j < n and line[j] == "r":
                j += 1
            elif line[i] == "b":
                j = -1
            if j > 0:
                hashes = 0
                while j < n and line[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and line[j] == '"':
                    raw_str_hashes = hashes
                    i = j + 1
                    continue
        # Normal (possibly multi-line) string literal
        if line[i] == '"':
            in_string = True
            i += 1
            continue
        # Char literal (distinguish from lifetime like `'a`)
        if line[i] == "'":
            if i + 2 < n and line[i + 1] == "\\":
                end = line.find("'", i + 3)
                if end != -1 and end - i <= 10:
                    i = end + 1
                    continue
            elif i + 2 < n and line[i + 2] == "'":
                i += 3
                continue
        out.append(line[i])
        i += 1
    return "".join(out), block_comment_depth, raw_str_hashes, in_string


def production_lines(path: pathlib.Path) -> list[tuple[int, str, str]]:
    """W8-M85 / V9-M05: Skip `#[cfg(test)]` items using lexer-aware brace tracking
    and return `(lineno, stripped_code, raw_line)` so comments/string literals
    cannot trigger false-positive `unsafe`/`.unwrap()` matches."""
    lines = path.read_text(encoding="utf-8").splitlines()
    if lines and lines[0].strip() == "#![cfg(test)]":
        # Test-only module file split out of a large source file. The parent
        # declares it under `#[cfg(test)] mod tests;`, so none of it is compiled
        # into the production binary.
        return []
    out: list[tuple[int, str, str]] = []
    skip_cfg_test = False
    brace_depth = 0
    seen_open_brace = False
    block_comment_depth = 0
    raw_str_hashes: int | None = None
    in_string = False
    for idx, line in enumerate(lines, start=1):
        code, block_comment_depth, raw_str_hashes, in_string = _strip_rust_literals_and_comments(
            line, block_comment_depth, raw_str_hashes, in_string
        )
        if not skip_cfg_test:
            m = re.match(r"^\s*#\[cfg\(test\)\](.*)$", code)
            if m:
                skip_cfg_test = True
                brace_depth = 0
                seen_open_brace = False
                tail = m.group(1)
                opens = tail.count("{")
                closes = tail.count("}")
                if opens > 0:
                    seen_open_brace = True
                brace_depth += opens - closes
                if (seen_open_brace and brace_depth <= 0) or (
                    not seen_open_brace and tail.rstrip().endswith(";")
                ):
                    skip_cfg_test = False
                continue
            out.append((idx, code, line))
        else:
            opens = code.count("{")
            closes = code.count("}")
            if opens > 0:
                seen_open_brace = True
            brace_depth += opens - closes
            if seen_open_brace and brace_depth <= 0:
                skip_cfg_test = False
            elif not seen_open_brace and code.rstrip().endswith(";"):
                skip_cfg_test = False
    return out


def check_rust_safety() -> list[str]:
    errors: list[str] = []
    # W8-M85: Recursive glob so nested modules under `src/` are scanned too.
    for path in sorted((ROOT / "src").rglob("*.rs")):
        rel = path.relative_to(ROOT).as_posix()
        prod = production_lines(path)
        unwrap_lines = [
            lineno
            for lineno, code, _raw in prod
            if ".unwrap(" in code
        ]
        if unwrap_lines:
            errors.append(f"{rel}: production .unwrap() found at lines {unwrap_lines}")

        expect_lines = [
            lineno
            for lineno, code, raw in prod
            if ".expect(" in code and not re.search(r"//\s*ALLOW-EXPECT:\s*\S", raw)
        ]
        if expect_lines:
            errors.append(f"{rel}: production .expect() found at lines {expect_lines}")

        unsafe_lines = [
            lineno
            for lineno, code, _raw in prod
            if re.search(r"\bunsafe\b", code)
        ]
        if unsafe_lines and rel not in UNSAFE_ALLOWLIST:
            errors.append(
                f"{rel}: unapproved `unsafe` at lines {unsafe_lines} "
                "(not in UNSAFE_ALLOWLIST)"
            )
    return errors


SECTION_REQUIRED = {
    "OnFailure": "Unit",
    "Requires": "Unit",
    "After": "Unit",
    "NoNewPrivileges": "Service",
    "ProtectSystem": "Service",
    "ProtectHome": "Service",
    "ProtectKernelTunables": "Service",
    "ProtectKernelModules": "Service",
    "ProtectControlGroups": "Service",
    "ProtectKernelLogs": "Service",
    "ProtectClock": "Service",
    "PrivateDevices": "Service",
    "PrivateTmp": "Service",
    "RestrictAddressFamilies": "Service",
    "RestrictRealtime": "Service",
    "RestrictSUIDSGID": "Service",
    "RestrictNamespaces": "Service",
    "LockPersonality": "Service",
    "MemoryDenyWriteExecute": "Service",
    "UMask": "Service",
    "SystemCallFilter": "Service",
    "SystemCallErrorNumber": "Service",
    "CapabilityBoundingSet": "Service",
    "AmbientCapabilities": "Service",
    "User": "Service",
    "Group": "Service",
    "EnvironmentFile": "Service",
    "ExecStart": "Service",
    "ReadWritePaths": "Service",
    "Sockets": "Service",
}

TRUE_VALUES = {"true", "yes", "1"}


def parse_systemd_directives(
    unit_path: pathlib.Path,
) -> tuple[dict[str, list[str]], list[tuple[str, str, str]]]:
    """Parse active systemd directives keyed by ``section.key``.

    L6-03: Section qualification is mandatory. A hardening directive placed in
    the wrong INI section is silently ignored by systemd; keying by
    ``f"{section}.{key}"`` makes the required-section check see the omission.
    CapabilityBoundingSet is accumulated across repeated active lines and
    cleared by an empty assignment, matching systemd semantics. Raw active
    entries are returned too so misplaced known directives can be reported.
    """
    directives: dict[str, list[str]] = {}
    entries: list[tuple[str, str, str]] = []
    section = ""
    for raw in unit_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        k = key.strip()
        v = value.strip()
        entries.append((section, k, v))
        full = f"{section}.{k}"
        if k == "CapabilityBoundingSet" and section == "Service":
            if v == "":
                directives[full] = [""]
            else:
                prev = [part for part in directives.get(full, []) if part]
                prev.append(v)
                directives[full] = [" ".join(prev)]
        else:
            directives.setdefault(full, []).append(v)
    return directives, entries


def check_systemd_hardening() -> list[str]:
    """W8-M85 / R24-T3-02: Validate exact systemd key=value hardening directives
    across all 5 shipped systemd units, with section-qualified keys (L6-03)."""
    errors: list[str] = []
    units = [
        ROOT / "systemd" / "warden.service",
        ROOT / "systemd" / "warden-bpf.service",
        ROOT / "systemd" / "warden-priv.service",
        ROOT / "systemd" / "warden-tracefs.service",
        ROOT / "systemd" / "warden-deadman@.service",
    ]
    for unit_path in units:
        rel = unit_path.relative_to(ROOT)
        if not unit_path.is_file():
            errors.append(f"{rel}: missing systemd unit")
            continue
        directives, entries = parse_systemd_directives(unit_path)
        # R38-T3-05 / L6-03: Enforce [Unit] vs [Service] section ownership for
        # every known section-sensitive directive, even when a duplicate in the
        # correct section would otherwise mask the misplaced copy.
        for section, key, _value in entries:
            required_section = SECTION_REQUIRED.get(key)
            if required_section is not None and section != required_section:
                errors.append(
                    f"{rel}: '{key}=' appears under [{section}] but is only "
                    f"effective under [{required_section}]"
                )

        def required_section_for(key: str) -> str:
            if key == "OnFailure":
                return "Unit"
            return "Service"

        if rel.name in ("warden.service", "warden-bpf.service"):
            required_keys = {
                f"{required_section_for(key)}.{key}": allowed
                for key, allowed in REQUIRED_SYSTEMD_VALUES.items()
            }
        elif rel.name == "warden-priv.service":
            required_keys = {
                f"{required_section_for(key)}.{key}": allowed
                for key, allowed in REQUIRED_SYSTEMD_VALUES.items()
                if key
                in (
                    "NoNewPrivileges",
                    "ProtectSystem",
                    "PrivateDevices",
                    "PrivateTmp",
                    "OnFailure",
                )
            }
        elif rel.name == "warden-tracefs.service":
            # L5-03 / L6-03: the root tracefs grant helper must carry the full
            # sandbox hardening set alongside its single CAP_SYS_ADMIN.
            required_keys = {
                "Service.NoNewPrivileges": TRUE_VALUES,
                "Service.ProtectSystem": REQUIRED_SYSTEMD_VALUES["ProtectSystem"],
                "Service.ProtectHome": TRUE_VALUES,
                "Service.ProtectControlGroups": TRUE_VALUES,
                "Service.ProtectKernelTunables": TRUE_VALUES,
                "Service.ProtectKernelModules": TRUE_VALUES,
                "Service.ProtectKernelLogs": TRUE_VALUES,
                "Service.ProtectClock": TRUE_VALUES,
                "Service.PrivateDevices": TRUE_VALUES,
                "Service.PrivateTmp": TRUE_VALUES,
                "Service.ReadWritePaths": {"/run"},
                "Service.RestrictRealtime": TRUE_VALUES,
                "Service.RestrictSUIDSGID": TRUE_VALUES,
                "Service.RestrictNamespaces": TRUE_VALUES,
                "Service.LockPersonality": TRUE_VALUES,
                "Service.MemoryDenyWriteExecute": TRUE_VALUES,
                "Service.UMask": {"0077"},
                "Service.SystemCallFilter": {"@system-service @mount"},
                "Service.SystemCallErrorNumber": {"EPERM"},
            }
        else:  # warden-deadman@.service
            required_keys = {
                f"{required_section_for(key)}.{key}": allowed
                for key, allowed in REQUIRED_SYSTEMD_VALUES.items()
                if key in ("NoNewPrivileges", "ProtectSystem", "PrivateDevices", "PrivateTmp")
            }

        for key, allowed in required_keys.items():
            vals = directives.get(key)
            if not vals:
                errors.append(f"{rel}: missing active hardening directive '{key}'")
                continue
            effective = vals[-1]
            if effective not in allowed:
                errors.append(
                    f"{rel}: '{key}={effective}' is not in allowed hardened values {sorted(allowed)}"
                )

        cap_vals = directives.get("Service.CapabilityBoundingSet")
        if rel.name == "warden-deadman@.service":
            if not cap_vals or cap_vals[-1] != "":
                errors.append(f"{rel}: deadman unit must drop all capabilities ('CapabilityBoundingSet=')")
            if directives.get("Service.RestrictAddressFamilies", [""])[-1] != "AF_UNIX":
                errors.append(f"{rel}: deadman unit must restrict address families to AF_UNIX")
        elif not cap_vals or not cap_vals[-1]:
            errors.append(f"{rel}: missing non-empty 'Service.CapabilityBoundingSet='")
        else:
            caps = set(cap_vals[-1].split())
            bad_caps = sorted(caps & FORBIDDEN_SYSTEMD_CAPS)
            if bad_caps:
                errors.append(
                    f"{rel}: CapabilityBoundingSet contains forbidden capabilities {bad_caps}"
                )
            if rel.name == "warden-bpf.service":
                allowed_broker_caps = {
                    "CAP_BPF",
                    "CAP_PERFMON",
                    "CAP_SYS_ADMIN",
                    "CAP_NET_ADMIN",
                }
                extra = sorted(caps - allowed_broker_caps)
                if extra:
                    errors.append(
                        f"{rel}: broker CapabilityBoundingSet has non-attach capabilities {extra}"
                    )
                if directives.get("Service.RestrictAddressFamilies", [""])[-1] != "AF_UNIX":
                    errors.append(f"{rel}: broker must restrict address families to AF_UNIX")
                if "Service.User" in directives:
                    errors.append(
                        f"{rel}: broker must run as root with bounded caps to match default peer 0:0"
                    )
            elif rel.name == "warden-priv.service":
                allowed_priv_caps = {"CAP_KILL", "CAP_SYS_PTRACE"}
                extra = sorted(caps - allowed_priv_caps)
                if extra:
                    errors.append(
                        f"{rel}: priv broker CapabilityBoundingSet has unexpected capabilities {extra}"
                    )
                if directives.get("Service.RestrictAddressFamilies", [""])[-1] != "AF_UNIX":
                    errors.append(f"{rel}: priv broker must restrict address families to AF_UNIX")
                if directives.get("Service.User", [""])[-1] != "warden-priv":
                    errors.append(f"{rel}: priv broker must run as User=warden-priv")
                if directives.get("Service.Group", [""])[-1] != "warden-priv":
                    errors.append(f"{rel}: priv broker must run as Group=warden-priv")
            elif rel.name == "warden-tracefs.service":
                allowed_tracefs_caps = {"CAP_SYS_ADMIN"}
                extra = sorted(caps - allowed_tracefs_caps)
                if extra:
                    errors.append(
                        f"{rel}: tracefs helper CapabilityBoundingSet has unexpected capabilities {extra}"
                    )
                if directives.get("Service.RestrictAddressFamilies", [""])[-1] != "none":
                    errors.append(f"{rel}: tracefs helper must set RestrictAddressFamilies=none")

    # H-01: both opt-in brokers lack CAP_CHOWN and must receive their listener
    # from a dedicated socket unit rather than chowning a manually bound path.
    socket_expectations = {
        "warden-bpf.socket": {
            "service": "warden-bpf.service",
            "listen": "/run/warden-bpf/bpf.sock",
            "forbidden_cli": "--broker-socket-gid",
        },
        "warden-priv.socket": {
            "service": "warden-priv.service",
            "listen": "/run/warden-priv/priv.sock",
            "forbidden_cli": "--priv-socket-gid",
        },
    }
    for socket_name, spec in socket_expectations.items():
        socket_path = ROOT / "systemd" / socket_name
        rel = socket_path.relative_to(ROOT)
        if not socket_path.is_file():
            errors.append(f"{rel}: missing systemd socket unit (H-01)")
            continue
        socket_directives, _entries = parse_systemd_directives(socket_path)
        expected = {
            "Unit.PartOf": "warden.service",
            "Socket.ListenSequentialPacket": spec["listen"],
            "Socket.SocketUser": "root",
            "Socket.SocketGroup": "warden",
            "Socket.SocketMode": "0660",
            "Socket.DirectoryMode": "0755",
            "Socket.RemoveOnStop": "true",
            "Install.WantedBy": "sockets.target",
        }
        for key, want in expected.items():
            vals = socket_directives.get(key)
            if not vals:
                errors.append(f"{rel}: missing active '{key.split('.', 1)[1]}' (H-01)")
            elif vals[-1] != want:
                errors.append(
                    f"{rel}: '{key.split('.', 1)[1]}={vals[-1]}' must be '{want}' (H-01)"
                )

        service_path = ROOT / "systemd" / spec["service"]
        if not service_path.is_file():
            errors.append(f"{service_path.relative_to(ROOT)}: missing systemd unit")
            continue
        service_text = service_path.read_text(encoding="utf-8")
        service_directives, _service_entries = parse_systemd_directives(service_path)
        for key, want in (
            ("Unit.Requires", socket_name),
            ("Unit.After", f"local-fs.target {socket_name}"),
            ("Service.Sockets", socket_name),
        ):
            vals = service_directives.get(key)
            if not vals:
                section, short = key.split(".", 1)
                errors.append(
                    f"{service_path.relative_to(ROOT)}: missing '{short}={want}' "
                    f"under [{section}] (H-01 socket activation)"
                )
            elif vals[-1] != want:
                section, short = key.split(".", 1)
                errors.append(
                    f"{service_path.relative_to(ROOT)}: '[{section}] {short}={vals[-1]}' "
                    f"must be '{want}' (H-01 socket activation)"
                )
        if spec["forbidden_cli"] in service_text:
            errors.append(
                f"{service_path.relative_to(ROOT)}: '{spec['forbidden_cli']}' requires CAP_CHOWN "
                "and is forbidden with socket activation (H-01)"
            )
        if "RuntimeDirectory=warden-" in service_text:
            errors.append(
                f"{service_path.relative_to(ROOT)}: RuntimeDirectory should come from the socket unit (H-01)"
            )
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
    # W8-M85: Require exact dynamic section BIND_NOW / FLAGS* NOW tag rather than
    # bare substring matching on "NOW".
    has_bind_now = bool(
        re.search(
            r"\(BIND_NOW\)|\((?:FLAGS|FLAGS_1)\)\s+[^\n]*\b(?:BIND_NOW|NOW)\b",
            dyn,
        )
    )
    if not has_bind_now:
        errors.append(f"{binary}: missing exact BIND_NOW/FLAGS_1 NOW tag (Full RELRO required)")
    for line in dyn.splitlines():
        if re.search(r"\((?:RPATH|RUNPATH)\)", line):
            m = re.search(r"\[(.*)\]", line)
            raw_paths = m.group(1) if m else ""
            entries = raw_paths.split(":") if raw_paths else [""]
            for entry in entries:
                parts = entry.split("/")
                is_safe = (
                    entry.startswith("/")
                    and ".." not in parts
                    and "." not in parts
                    and any(
                        entry == prefix or entry.startswith(prefix + "/")
                        for prefix in SAFE_RPATH_PREFIXES
                    )
                )
                if not is_safe:
                    errors.append(
                        f"{binary}: unsafe RPATH/RUNPATH entry '{entry}' in {line.strip()}"
                    )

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
