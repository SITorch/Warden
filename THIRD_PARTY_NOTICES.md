# Third-party notices

This file summarizes licensing information for the public WARDEN Beta source
candidate. It is not a legal opinion.

## WARDEN project material

WARDEN is licensed under **GPL-2.0-only**. The root `LICENSE` contains the
verbatim GNU General Public License version 2 text. The eBPF sources carry
`SPDX-License-Identifier: GPL-2.0`; the userspace package declares
`license = "GPL-2.0-only"` in `Cargo.toml`. The two eBPF SPDX headers retain
the kernel-project `GPL-2.0` spelling; changing them is an owner decision and
this document does not infer `or-later` terms from that spelling.

## Rust dependencies

The locked dependency set is recorded in `Cargo.lock` and the generated
`docs/release/warden_beta2.spdx.json` SBOM (SPDX 2.3, 97 packages, 96
relationships). The SBOM was refreshed on 2026-12-21 to include the pinned
`rustls`/`ring` Cargo.lock dependency graph present in the `0.1.0-rc.9` tree;
its document identity was updated on 2026-12-23 for the unpublished,
unqualified `0.1.0-rc.10` source candidate, recording the rc.10 candidate
binary (11,155,672 bytes, SHA-256
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`) and its
embedded eBPF object (2,249,120 bytes, SHA-256
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`), and
lists only the native libraries actually needed by that candidate binary
(`libm.so.6`, `libc.so.6`). This is a lock-aligned metadata update for the
unpublished `0.1.0-rc.10` source candidate: it claims no tag, published
package or qualification, and any publication still requires fresh
qualification from scratch; the rc.9 SBOM prose is historical for that prior
candidate only. The observed license distribution in the SBOM is:

- 66 packages under `MIT OR Apache-2.0`.
- 7 under `Apache-2.0 OR MIT`.
- 3 under `MIT/Apache-2.0` and 1 under `Apache-2.0/MIT`.
- 5 under `Unlicense OR MIT`.
- 3 MIT-only packages.
- 2 ISC-licensed packages (`rustls-webpki`, `untrusted`).
- 1 package under `Apache-2.0 AND ISC` (`ring`).
- 1 package under `Apache-2.0 OR ISC OR MIT` (`rustls`).
- 1 BSD-3-Clause package (`subtle`).
- 1 package under `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` (`wasi`).
- 1 package under `(MIT OR Apache-2.0) AND Unicode-3.0`.
- 1 Zlib-licensed package.
- 2 WARDEN entries under GPL-2.0-only (root package and eBPF object).
- 2 native runtime library entries (`libc.so.6`, `libm.so.6`) with `NOASSERTION`.

`cargo metadata --locked` reports 94 Rust packages (93 dependency crates plus
the WARDEN root package); the SBOM has 97 entries because it also records the
two native runtime libraries and the WARDEN eBPF object.

The exact package-by-package inventory, versions, evidence sources, and
redistribution status are retained in the private OSR license inventory and
legal-uncertainty report; raw private evidence is not part of this public
candidate.

## Native and build-time components

- The frozen rc.8 candidate's optional direct mTLS bridge bound to the host
  OpenSSL 3 API through `extern "C"` in `src/tls.rs` and dynamically linked the
  host's `libssl.so.3` and `libcrypto.so.3`. Those libraries are not bundled in
  this public source candidate. The unqualified rebuilt working tree replaces
  that linkage with pinned Rust crates: `rustls` 0.23.46
  (Apache-2.0 OR ISC OR MIT) with the `ring` 0.17.14 provider
  (Apache-2.0 AND ISC), plus transitive `rustls-webpki`/`untrusted` (ISC),
  `rustls-pki-types`/`getrandom` (MIT OR Apache-2.0), `zeroize`
  (Apache-2.0 OR MIT) and `subtle` (BSD-3-Clause). Their exact resolved
  versions and checksums are in `Cargo.lock` and the SBOM. Those crates are
  dependencies of the unpublished, unqualified rc.10 candidate binary; that
  binary (`target/release/warden`, 11,155,672 bytes, SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, max
  `GLIBC_2.34`) is recorded in PRQ_05 and the release ledger but no rc.10
  qualification is claimed. These crates were already present in the rc.9
  tree and remain dependencies of the rc.10 tree; the rc.9 artifact
  (`93456cbe…`, 11,158,400 bytes) is historical only.
- The default bridge uses cleartext HTTP over `std::net`; TLS is expected to be
  terminated at a trusted edge where applicable.
- `clang`, `llvm`, and `libbpf-dev` are build-time tools. They are not vendored
  or redistributed in this candidate.
- The shipped `bpf/warden.bpf.o` is generated from WARDEN's own GPL-2.0 eBPF
  source using the recorded toolchain. No third-party binary is bundled.

## Redistribution boundary

The public source candidate contains source, configuration, documentation and
the WARDEN-built BPF object. It does **not** contain a userspace release binary,
private ZIP archives, VM snapshots, raw evidence, or vendored native libraries.
Exact redistribution conditions for a future binary distribution, including the
dynamically linked native libraries and the two `NOASSERTION` SBOM entries,
remain `LEGAL_REVIEW_REQUIRED`. Do not publish or ship a binary until that
review is complete.
