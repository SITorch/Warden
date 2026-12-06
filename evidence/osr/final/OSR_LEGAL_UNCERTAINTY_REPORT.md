# WARDEN OSR-FINAL-03 — Legal Uncertainty Report

status=`LEGAL_REVIEW_REQUIRED` / `PARTIAL` for binary distribution. Prepared
2026-11-25. This is a private report and is not legal advice.

## 1. Resolved for the source candidate

- WARDEN source licensing is declared GPL-2.0 / GPL-2.0-only in `LICENSE`,
  `Cargo.toml`, and eBPF SPDX headers.
- The locked Rust dependency declarations are inventoried in the SPDX 2.3 SBOM
  and `THIRD_PARTY_NOTICES.md`.
- The SBOM digest and structure were verified during the final gates
  (`09dd1a06bc11ac6ac7acd995c87b9e1f251c52953f15dc9e9f3820122bdaf218`,
  79 packages, 78 relationships).
- No userspace release binary, vendored native library, private ZIP, VM
  snapshot, or raw evidence file is present in the candidate.
- The shipped BPF object was rebuilt from WARDEN's own GPL-2.0 eBPF source and
  its digest is unchanged from the FINAL-02 engineering baseline.

## 2. Unresolved native-library declarations

Six SBOM entries are `NOASSERTION`: `libssl.so.3`, `libcrypto.so.3`,
`libgcc_s.so.1`, `libc.so.6`, `libz.so.1`, and `libzstd.so.1`. The optional
direct mTLS transport dynamically links OpenSSL 3; the default bridge does not
require that feature. `clang`, `llvm`, and `libbpf-dev` are build-time tools and
are not redistributed.

The exact redistribution obligations for a binary built with the optional mTLS
feature have not been determined. This is recorded as `LEGAL_REVIEW_REQUIRED`,
not guessed or waived.

## 3. Tooling gap

`cargo deny` is configured at version `0.22.1` in hosted CI with `deny.toml`
policy: allowed permissive licenses plus GPL-2.0-only, yanked advisories as
warnings, multiple versions and wildcards as warnings, and unknown registries or
Git sources denied. It was not available locally, so the local result is
`NOT_RUN`. Hosted execution remains an external blocker.

## 4. Required decision before any binary release

1. Identify the exact binary distribution form and enabled Cargo features.
2. Resolve each `NOASSERTION` native library against the target distribution and
   intended redistribution context.
3. Run `cargo deny check licenses bans advisories sources` in hosted CI and
   triage every finding.
4. Record a written approval or adjust the distribution to avoid the unresolved
   dependency.
5. Re-export and re-run all gates if any source, lockfile, policy, or SBOM file
   changes.

## 5. Current boundary

The OSR-FINAL-03 candidate is a Public Alpha **source** candidate. It does not
authorize a binary release, a package registry upload, a container image, or a
marketing claim of license clearance beyond the statements above.
