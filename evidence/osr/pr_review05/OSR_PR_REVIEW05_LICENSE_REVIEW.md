# OSR PR-REVIEW-05 License and SPDX Review

Mission: `WARDEN-OSR-PR-REVIEW-05`

## Evidence sources

* `raw/PR05_FULL_DIFF.diff` — exact `Cargo.toml` change.
* `raw/PR05_LICENSE_DIGESTS.txt` — head-side digests.
* `raw/PR05_GH_JOB_139430467918_LOG.txt` — hosted `cargo deny` evidence.
* `raw/PR05_HOSTED_LOG_FACTS.txt` — parsed dependency/license facts.
* `raw/PR05_GH_REPO.json` — GitHub-detected license.

## Change examined

Only one license-related line changed:

```diff
-license = "GPL-2.0"
+license = "GPL-2.0-only"
```

No other manifest field changed.

## Verification findings

1. **Root LICENSE** — unchanged from baseline and contains the GNU General Public License, Version 2, June 1991, with the standard verbatim license text. It does not add an “or later” grant.
2. **Cargo metadata** — `Cargo.toml` now declares the correct SPDX expression `GPL-2.0-only`.
3. **cargo-deny policy** — unchanged `deny.toml` allows `GPL-2.0-only` in addition to permissive dependency licenses. Hosted step `License and bans policy` succeeded on the exact PR head (`bans ok, licenses ok`).
4. **No broader expression** — no `GPL-2.0-or-later`, `Apache-2.0` project license, dual license, or other broadening was introduced.
5. **eBPF headers** — `bpf/warden.bpf.c` and `bpf/warden.h` remain unchanged and carry `SPDX-License-Identifier: GPL-2.0`, the deprecated SPDX alias equivalent to GPL-2.0-only. This remains consistent with the GPLv2-only project intent.
6. **Generated/embedded artifacts** — `Cargo.lock`, `docs/release/warden_alpha1.spdx.json`, `bpf/warden.bpf.c`, `bpf/warden.h`, and `bpf/warden.bpf.o` are byte-identical to baseline.
7. **GitHub detection** — API reports `license.spdx_id = GPL-2.0`. GitHub's detector is coarser than crate metadata and uses the legacy identifier; it is not a broader grant and does not contradict the source-level `GPL-2.0-only` metadata.
8. **Exact-head evidence** — hosted dependency job `139430467918` and all steps succeeded for run `45677956220`, head SHA `b7485e3e6271c83aebb59a5fcb59dd59cc397fd3`.

## Documentation discrepancy (non-blocking observation)

`THIRD_PARTY_NOTICES.md` still says:

```text
the userspace package declares `license = "GPL-2.0"` in `Cargo.toml`.
```

That sentence is stale after the PR change. It should be corrected in a separate narrow documentation change or as an owner-approved follow-up. It does not broaden the license grant or change the PR's SPDX metadata.

## Separate legal limitation retained

This review does not approve binary redistribution. `THIRD_PARTY_NOTICES.md` still records native runtime library entries with `NOASSERTION`, and the prior limitation remains:

```text
BINARY_DISTRIBUTION = LEGAL_REVIEW_REQUIRED
```

## Conclusion

`LICENSE_REVIEW=PASS`, with a stale documentation sentence noted as a non-blocking follow-up. `LICENSE_SCOPE_BROADENED=NO`.
