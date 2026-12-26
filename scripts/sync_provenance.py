#!/usr/bin/env python3
"""Synchronize bpf/warden.bpf.o (and optional release binary) SHA-256 provenance
into bpf/.built-from, docs/release/warden_beta2.spdx.json and
docs/release/EVIDENCE_MANIFEST.md (P2 #16).

Verifies source-to-object integrity using the EXACT same SHA-256 formula as
`Makefile` (`bpf/warden.bpf.c`, `bpf/warden.h`, `bpf/vmlinux.h`) and FAILS
LOUDLY if BPF sources changed without rebuilding `bpf/warden.bpf.o`.

This script deliberately does not rewrite Markdown prose. Document updates are
owned by `scripts/check_doc_consistency.py --fix` (`make docs-sync`), which calls
this script first and then updates only current-authority text, leaving dated
addenda and historical records untouched.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BPF_OBJ = ROOT / "bpf" / "warden.bpf.o"
BUILT_FROM = ROOT / "bpf" / ".built-from"
SBOM_FILE = ROOT / "docs" / "release" / "warden_beta2.spdx.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_makefile_source_digest() -> str:
    """Exact mirror of Makefile line 73:
    `{ sha256sum bpf/warden.bpf.c bpf/warden.h; [ -f bpf/vmlinux.h ] && sha256sum bpf/vmlinux.h; } | sha256sum`
    """
    lines: list[str] = []
    for rel in ("bpf/warden.bpf.c", "bpf/warden.h", "bpf/vmlinux.h"):
        p = ROOT / rel
        if p.is_file():
            lines.append(f"{sha256_file(p)}  {rel}\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def update_sbom_checksum(sbom: dict, spdx_id: str, pkg_name: str, new_sha: str) -> int:
    updated = 0
    for pkg in sbom.get("packages", []):
        if pkg.get("SPDXID") == spdx_id or pkg.get("name") == pkg_name:
            checksums = pkg.setdefault("checksums", [])
            found = False
            for c in checksums:
                if c.get("algorithm") == "SHA256":
                    c["checksumValue"] = new_sha
                    found = True
                    updated += 1
            if not found:
                checksums.append({"algorithm": "SHA256", "checksumValue": new_sha})
                updated += 1
    return updated


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify & synchronize WARDEN release provenance")
    parser.add_argument(
        "--binary",
        type=Path,
        default=ROOT / "target" / "release" / "warden",
        help="Optional release binary path to record in SBOM and Evidence Manifest",
    )
    parser.add_argument(
        "--bootstrap",
        action="store_true",
        help="Allow initializing or rewriting bpf/.built-from from current live files",
    )
    args = parser.parse_args()

    if not BPF_OBJ.exists():
        print(f"ERROR: {BPF_OBJ} does not exist. Run `make bpf` first.", file=sys.stderr)
        return 1

    live_src_digest = compute_makefile_source_digest()
    live_obj_sha = sha256_file(BPF_OBJ)

    # R21-T3-01: Require bpf/.built-from unless --bootstrap is explicitly given,
    # and verify BOTH recorded source digest and recorded object SHA-256.
    if not BUILT_FROM.exists():
        if not args.bootstrap:
            print(
                f"ERROR: {BUILT_FROM} does not exist. Run `make bpf` (or pass --bootstrap) first.",
                file=sys.stderr,
            )
            return 1
    elif not args.bootstrap:
        parts = BUILT_FROM.read_text(encoding="utf-8").strip().split()
        if len(parts) != 2:
            print(
                f"ERROR: {BUILT_FROM} is malformed (expected '<src_sha256> <obj_sha256>').",
                file=sys.stderr,
            )
            return 1
        recorded_src, recorded_obj = parts[0], parts[1]
        if recorded_src != live_src_digest:
            print(
                "ERROR: BPF source files changed without rebuilding bpf/warden.bpf.o!\n"
                f"  recorded .built-from source digest: {recorded_src}\n"
                f"  live source digest (Makefile eq.) : {live_src_digest}\n"
                "Run `make bpf` first before running sync_provenance.py.",
                file=sys.stderr,
            )
            return 1
        if recorded_obj != live_obj_sha:
            print(
                "ERROR: bpf/warden.bpf.o does not match bpf/.built-from object SHA-256!\n"
                f"  recorded .built-from object sha256: {recorded_obj}\n"
                f"  live bpf/warden.bpf.o sha256      : {live_obj_sha}\n"
                "Run `make bpf` first before running sync_provenance.py.",
                file=sys.stderr,
            )
            return 1

    BUILT_FROM.write_text(f"{live_src_digest} {live_obj_sha}\n", encoding="utf-8")
    print(f"Verified bpf/.built-from -> src={live_src_digest[:16]}… obj={live_obj_sha}")

    if SBOM_FILE.exists():
        sbom = json.loads(SBOM_FILE.read_text(encoding="utf-8"))
        u_bpf = update_sbom_checksum(sbom, "SPDXRef-bpf-object", "warden.bpf.o", live_obj_sha)
        u_bin = 0
        if args.binary and args.binary.is_file():
            bin_sha = sha256_file(args.binary)
            u_bin = update_sbom_checksum(sbom, "SPDXRef-warden", "warden", bin_sha)
            print(f"Updated SBOM SPDXRef-warden -> {bin_sha} ({u_bin} entry)")
        SBOM_FILE.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
        print(f"Updated {SBOM_FILE.relative_to(ROOT)} (bpf={u_bpf}, bin={u_bin})")

    # P2 #17 / R42-T3-02: Regenerate EVIDENCE_MANIFEST.md automatically in the same
    # provenance step, forwarding --binary when provided so SBOM and manifest match.
    gen_script = ROOT / "scripts" / "generate_evidence_manifest.py"
    if gen_script.is_file():
        gen_cmd = [sys.executable, str(gen_script)]
        if args.binary:
            gen_cmd.extend(["--binary", str(args.binary)])
        subprocess.run(gen_cmd, check=True)

    print("Provenance sync & Evidence Manifest regeneration complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
