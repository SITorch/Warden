#!/usr/bin/env python3
"""Generate a fresh SHA-256 Evidence Manifest for Warden release artifacts."""
import datetime
import hashlib
import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "release" / "EVIDENCE_MANIFEST.md"


def sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core_files = [
        "Cargo.toml",
        "Cargo.lock",
        "Makefile",
        "bpf/warden.h",
        "bpf/warden.bpf.c",
        "bpf/warden.bpf.o",
        "bpf/.built-from",
    ]
    src_files = sorted(
        str(p.relative_to(ROOT)) for p in (ROOT / "src").glob("*.rs")
    )
    lines = [
        "# Warden Build & Integrity Evidence Manifest",
        "",
        f"- **Generated (UTC)**: `{now}`",
        f"- **Rust modules (`src/*.rs`)**: `{len(src_files)}`",
        "",
        "## Core Build & eBPF Artifacts",
        "",
        "| File | Size (bytes) | SHA-256 |",
        "| :--- | ---: | :--- |",
    ]
    for rel in core_files:
        p = ROOT / rel
        if p.is_file():
            lines.append(f"| `{rel}` | {p.stat().st_size} | `{sha256_file(p)}` |")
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
        "cargo fmt --all -- --check",
        "cargo clippy --offline --locked --all-targets -- -D warnings",
        "cargo test --offline --locked",
        "cargo build --release --offline --locked",
        "```",
        "",
    ]
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT} ({len(core_files) + len(src_files)} files hashed)")


if __name__ == "__main__":
    main()
