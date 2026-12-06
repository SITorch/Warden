# WARDEN OSR-FINAL-03 — License Inventory

status=`PASS` for the Rust dependency declarations and SBOM structure;
`PARTIAL` / `LEGAL_REVIEW_REQUIRED` for native-library redistribution.
Prepared 2026-11-25. This is a private report.

## 1. Sources

- `docs/release/warden_alpha1.spdx.json` — generated SPDX 2.3 SBOM; SHA-256
  `09dd1a06bc11ac6ac7acd995c87b9e1f251c52953f15dc9e9f3820122bdaf218`.
- `Cargo.lock` and `cargo metadata --locked --offline` — 72 locked Rust packages.
- `LICENSE` — verbatim GNU General Public License version 2.
- `Cargo.toml` — userspace package declares `license = "GPL-2.0"`.
- `bpf/warden.bpf.c` and `bpf/warden.h` — `SPDX-License-Identifier: GPL-2.0`.

Raw package-by-package output is in `raw/OSR_LICENSE_INVENTORY_RAW.txt`.

## 2. SBOM inventory

The SBOM declares SPDX-2.3, data license CC0-1.0, 79 packages, and 78
relationships. License expressions observed:

| Expression | Count |
|---|---:|
| `MIT OR Apache-2.0` | 51 |
| `Apache-2.0 OR MIT` | 6 |
| `Unlicense OR MIT` | 5 |
| `MIT` | 3 |
| `MIT/Apache-2.0` | 3 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 |
| `Apache-2.0/MIT` | 1 |
| `GPL-2.0` | 1 |
| `GPL-2.0-only` | 1 |
| `Zlib` | 1 |
| `NOASSERTION` | 6 |
| **Total** | **79** |

The 72 Rust packages in `cargo metadata` correspond to the permissive and
dual-licensed entries plus the WARDEN package. The SBOM additionally records six
native runtime libraries and the WARDEN root identity.

## 3. Project licensing

WARDEN is presented as GPL-2.0-only. The eBPF sources carry GPL-2.0 SPDX
identifiers because they link against GPL-only kernel helpers. The userspace
crate declaration is GPL-2.0. `THIRD_PARTY_NOTICES.md` is included in the public
candidate and states this without claiming a legal opinion.

## 4. Native libraries with unresolved declarations

| Library | SBOM declaration | Status |
|---|---|---|
| `libssl.so.3` | `NOASSERTION` | `LEGAL_REVIEW_REQUIRED` |
| `libcrypto.so.3` | `NOASSERTION` | `LEGAL_REVIEW_REQUIRED` |
| `libgcc_s.so.1` | `NOASSERTION` | `LEGAL_REVIEW_REQUIRED` |
| `libc.so.6` | `NOASSERTION` | `LEGAL_REVIEW_REQUIRED` |
| `libz.so.1` | `NOASSERTION` | `LEGAL_REVIEW_REQUIRED` |
| `libzstd.so.1` | `NOASSERTION` | `LEGAL_REVIEW_REQUIRED` |

These are recorded runtime libraries, not vendored files in the candidate. The
optional direct mTLS feature dynamically links OpenSSL 3; no native library is
bundled.

## 5. Tooling status

- `cargo audit 0.23.0`: `PASS` locally, 0 advisories; see
  `raw/OSR_CARGO_AUDIT.txt`.
- `cargo deny 0.22.1`: policy configured in `deny.toml` and CI, `NOT_RUN`
  locally because the tool was unavailable. Hosted CI must execute it.
- Hosted license check: `NOT_RUN`.

## 6. Boundary

Do not publish a userspace binary or claim complete redistribution clearance
until the six `NOASSERTION` native libraries and the intended distribution form
have been reviewed. The current candidate is source, documentation,
configuration, and a WARDEN-built BPF object; it is not a binary release.
