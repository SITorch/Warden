#!/usr/bin/env python3
"""Generate a fresh SHA-256 Evidence Manifest for Warden release artifacts (P2 #17)."""
import argparse
import datetime
import hashlib
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "release" / "EVIDENCE_MANIFEST.md"


def sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_head() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(ROOT), stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        return "archive-snapshot (no .git)"


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Warden SHA-256 Evidence Manifest")
    parser.add_argument(
        "--binary",
        type=pathlib.Path,
        default=ROOT / "target" / "release" / "warden",
        help="Path to built warden release binary",
    )
    parser.add_argument(
        "--expected-sha256",
        default="",
        help="Optional expected SHA-256 of the binary/BPF artifact; fail if mismatched",
    )
    args = parser.parse_args()

    OUT.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # W8-L32: Include dead-man unit, sysusers, config, and installer in core manifest.
    core_files = [
        "Cargo.toml",
        "Cargo.lock",
        "Makefile",
        "config/warden.toml",
        "scripts/install_wizard.sh",
        "scripts/warden-tracefs-grant.sh",
        "scripts/hardening/warden-os-hardening-profile.toml",
        "scripts/hardening/verify_os_hardening.sh",
        "systemd/warden.service",
        "systemd/warden-tracefs.service",
        "systemd/warden-deadman@.service",
        "systemd/warden-bpf.service",
        "systemd/warden-bpf.socket",
        "systemd/warden-priv.service",
        "systemd/warden-priv.socket",
        "systemd/warden.sysusers",
        "systemd/warden-broker.conf.example",
        "systemd/warden-priv.conf.example",
        "systemd/warden-xdp.conf.example",
        "systemd/warden-xdp-enforce.conf.example",
        "systemd/warden-observe-minimal.conf.example",
        "bpf/warden.h",
        "bpf/warden.bpf.c",
        "bpf/warden.bpf.o",
        "bpf/.built-from",
        "docs/release/warden_beta2.spdx.json",
    ]
    release_bin = args.binary
    bpf_obj = ROOT / "bpf" / "warden.bpf.o"
    # W8-L32: Derive artifact digest dynamically from the current binary (or BPF object if unbuilt).
    release_bin_size = None
    if release_bin.is_file():
        # R42-T3-03: Stat and hash release_bin once and reuse both in the table row.
        release_bin_size = release_bin.stat().st_size
        artifact_digest = sha256_file(release_bin)
        artifact_label = f"`{artifact_digest[:12]}…` (`{release_bin.name}`)"
    elif bpf_obj.is_file():
        artifact_digest = sha256_file(bpf_obj)
        artifact_label = f"`{artifact_digest[:12]}…` (`bpf/warden.bpf.o`)"
    else:
        print("ERROR: neither release binary nor bpf/warden.bpf.o exists", file=sys.stderr)
        sys.exit(1)

    if args.expected_sha256 and artifact_digest != args.expected_sha256.lower():
        print(
            f"ERROR: artifact SHA-256 mismatch: computed={artifact_digest} expected={args.expected_sha256}",
            file=sys.stderr,
        )
        sys.exit(1)

    src_files = sorted(
        str(p.relative_to(ROOT)) for p in (ROOT / "src").rglob("*.rs")
    )
    lines = [
        "# Warden Build & Integrity Evidence Manifest (v18)",
        "",
        f"- **Generated (UTC)**: `{now}`",
        f"- **Source Revision**: `{git_head()}`",
        f"- **Rust modules (`src/**/*.rs`)**: `{len(src_files)}`",
        f"- **Qualification Notice**: Current artifact digest {artifact_label} (full SHA-256: `{artifact_digest}`). Multi-kernel qualification records live in `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and apply only to matching digests.",
        "",
        "## Core Build, Deployment, SBOM & eBPF Artifacts",
        "",
        "| File | Size (bytes) | SHA-256 |",
        "| :--- | ---: | :--- |",
    ]
    for rel in core_files:
        p = ROOT / rel
        if p.is_file():
            lines.append(f"| `{rel}` | {p.stat().st_size} | `{sha256_file(p)}` |")
    if release_bin_size is not None:
        try:
            bin_rel = str(release_bin.resolve().relative_to(ROOT.resolve()))
        except ValueError:
            bin_rel = str(release_bin)
        lines.append(
            f"| `{bin_rel}` | {release_bin_size} | `{artifact_digest}` |"
        )
    lines += [
        "",
        "## Userspace Source Modules (`src/**/*.rs`)",
        "",
        "| File | Size (bytes) | SHA-256 |",
        "| :--- | ---: | :--- |",
    ]
    for rel in src_files:
        p = ROOT / rel
        lines.append(f"| `{rel}` | {p.stat().st_size} | `{sha256_file(p)}` |")
    lines += [
        "",
        "## Verification Commands",
        "",
        "```bash",
        "make bpf",
        "python3 scripts/sync_provenance.py --binary target/release/warden",
        "python3 scripts/check_doc_consistency.py",
        "python3 scripts/check_release_security.py --binary target/release/warden",
        "python3 scripts/check_version_consistency.py",
        "python3 scripts/check_sbom_identity.py --artifact SPDXRef-bpf-object=bpf/warden.bpf.o --artifact SPDXRef-warden=target/release/warden --native-libs target/release/warden",
        "```",
        "",
    ]
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT} ({len(core_files) + len(src_files)} files hashed)")


if __name__ == "__main__":
    main()
