# Warden Release Ledger

This ledger is the canonical mapping between a public version, its git tag or
release, and the exact binary artifact. A version string is an immutable
promise: the same version must never name two different binaries.

An entry in **Published releases** may be cited as a public release. An entry in
**Qualification builds** may be cited as evidence, but must not be published
under a version that already names different bytes.

## Published releases

| Version | Tag / release | Date | Artifact SHA-256 | eBPF object SHA-256 | Kernel matrix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `0.1.0-beta.2` | `v0.1.0-beta.2` (source-only; no git tag) | 2026-12-02 | `source-only` | `source-only` | — | published source-only |
| `0.1.0-rc.1` | `v0.1.0-rc.1` (annotated tag; GitHub pre-release) | 2026-12-09 | `d2dde3fd418b4f4fe220f2904215034b8151ce496f9056575c4893caa1c83865` | `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5` | five kernels (78 PASS / 0 FAIL / 2 SKIP) | published as pre-release; production NOT QUALIFIED |

## Qualification builds

| Version | Date | Artifact SHA-256 | eBPF object SHA-256 | Kernel matrix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0.1.0-beta.2` | 2026-12-07 | `1e19c81b717cff505abdf4766f2096f3153482879603dcc3002ececd5f14e144` | `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5` | five kernels | qualification-only; NOT FOR PUBLICATION under beta.2 |
| `0.1.0-rc.1` | 2026-12-09 | `d2dde3fd418b4f4fe220f2904215034b8151ce496f9056575c4893caa1c83865` | `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5` | five kernels (78 PASS / 0 FAIL / 2 SKIP) | release-candidate build; published as pre-release under `v0.1.0-rc.1` |
| `0.1.0-rc.2` | 2026-12-11 | `e822247460f68e0222f1bf979bfc87c010f138b5572bc4295a51fc44d0122282` | `1433eda336014abd9d3e63275a280d999a29f2a7a2d6e0d242f149e87648ba89` | no run (`NOT_RUN`); 5-kernel requalification pending | candidate host build (`v9.1` security hardening), 8,420,696 B on Ubuntu 26.04; NOT FOR PUBLICATION, NOT YET PUBLISHED |

## Rules

1. A published version maps to exactly one artifact. Republishing the same
   version with different bytes is forbidden; bump the version instead.
2. `0.1.0-beta.2` was published source-only on 2026-12-02. The 2026-12-07
   binary is a later requalification build and is evidence only; it must not be
   published as `0.1.0-beta.2`.
3. The next public binary must use a new version. `0.1.0-rc.1` is the
   qualification build over `serde_json` 1.0.157 and was published as the
   `v0.1.0-rc.1` pre-release on 2026-12-09; publishing it under a tag requires
   the same artifact bytes recorded here.
4. A release tag must point at a commit whose `PRQ_05` and ledger rows name the
   same artifact and object checksums as the published binary.
5. `scripts/check_release_ledger.py` enforces these rules in `make docs-check`
   and CI.
