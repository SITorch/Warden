#!/usr/bin/env python3
"""Generate a fresh SHA-256 Evidence Manifest for Warden release artifacts (P2 #17)."""
import datetime
import hashlib
import pathlib
import subprocess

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
    OUT.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core_files = [
        "Cargo.toml",
        "Cargo.lock",
        "Makefile",
        "systemd/warden.service",
        "systemd/warden-xdp.conf.example",
        "systemd/warden-observe-minimal.conf.example",
        "bpf/warden.h",
        "bpf/warden.bpf.c",
        "bpf/warden.bpf.o",
        "bpf/.built-from",
        "docs/release/warden_beta2.spdx.json",
    ]
    release_bin = ROOT / "target" / "release" / "warden"
    src_files = sorted(
        str(p.relative_to(ROOT)) for p in (ROOT / "src").glob("*.rs")
    )
    lines = [
        "# Warden Build & Integrity Evidence Manifest (v18)",
        "",
        f"- **Generated (UTC)**: `{now}`",
        f"- **Source Revision**: `{git_head()}`",
        f"- **Rust modules (`src/*.rs`)**: `{len(src_files)}`",
        "- **Qualification Notice**: The current artifact (`d2dde3fd…`) was requalified on 2026-12-09 on five kernels (Debian 12 6.1, Debian 13 6.12, Rocky Linux 9.9 5.14 with two `io_uring` SKIPs, Ubuntu 22.04 5.15, Ubuntu 26.04 7.0) with one portable artifact; see `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`. Historical FINAL-02 VM results apply only to the earlier FINAL-02 object and are not carried forward.",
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
    if release_bin.is_file():
        lines.append(
            f"| `target/release/warden` | {release_bin.stat().st_size} | `{sha256_file(release_bin)}` |"
        )
    lines += [
        "",
        "## Userspace Source Modules (`src/*.rs`)",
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
        "python3 scripts/check_sbom_identity.py --artifact SPDXRef-bpf-object=bpf/warden.bpf.o --artifact SPDXRef-warden=target/release/warden",
        "```",
        "",
    ]
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT} ({len(core_files) + len(src_files)} files hashed)")


if __name__ == "__main__":
    main()
