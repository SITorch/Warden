# WARDEN-OSR-HOTFIX-04 — GPL/SPDX/cargo-deny reconciliation

## Authoritative licensing intent

The intended project grant is `GPL-2.0-only`. Evidence inspected in the baseline
tree:

| Source | Observation |
|---|---|
| Root `LICENSE` | Verbatim GNU GPL version 2 text |
| `THIRD_PARTY_NOTICES.md` | “WARDEN is licensed under **GPL-2.0-only**” |
| `CONTRIBUTING.md` | Contributor license stated as `GPL-2.0-only` |
| `docs/release/PRQ_09_LICENSE_ATTRIBUTION_REPORT.md` | Project license `GPL-2.0-only` |
| SBOM `docs/release/warden_alpha1.spdx.json` | Root package `licenseConcluded: GPL-2.0-only`; legacy `licenseDeclared: GPL-2.0` |
| eBPF SPDX headers | Legacy short form `GPL-2.0` |
| `Cargo.toml` baseline | Deprecated/ambiguous `license = "GPL-2.0"` |

The license text was not rewritten. No switch to Apache-2.0 or
GPL-2.0-or-later was made.

## cargo-deny 0.22.1 diagnosis

The exact hosted diagnostic in run `45663293297` was:

```text
warning[parse-error]: error parsing SPDX license expression
  Cargo.toml: license = "GPL-2.0"
error[rejected]: failed to satisfy license requirements
warning[license-not-encountered]: license was not encountered
  deny.toml: "GPL-2.0-only"
bans ok, licenses FAILED
```

Official cargo-deny license-configuration documentation confirms the distinction
between deprecated short GNU identifiers and the current `-only` / `-or-later`
SPDX forms. The narrowest correct fix was to update the Cargo package metadata to
the current precise identifier already present in the allow-list.

## Change made

```diff
-license = "GPL-2.0"
+license = "GPL-2.0-only"
```

`deny.toml` was not edited. The allow-list still contains only the intended
`GPL-2.0-only` grant; no `GPL-2.0`, `GPL-2.0-or-later`, wildcard, or blanket
copyleft permission was added.

## Integrity preservation

| Object | Before | After | Result |
|---|---|---|---|
| `Cargo.lock` SHA-256 | `509d60d0d324a152ea174ed68da2bf79dca2dd8716266bc46d8d692946f51a8f` | same | unchanged |
| `deny.toml` SHA-256 | `02d5de79f19e1fbe2ba1d7221125a68e1ad2afa02f5f20a1133ad190023aaf96` | same | unchanged |
| `LICENSE` SHA-256 | recorded in final candidate manifest | same | unchanged |
| `Cargo.toml` SHA-256 | `4a0b7785782a25f72b9e1ebd9df9ea604b7fd72c632524416f3666e41c8a086e` | `9976c4def287c1ff21d34e8094d968f855486af70eafc5a492243f838f6d573b` | intended metadata change only |

No `cargo update` was run. No dependency version changed.

## Verification

- Local cargo-deny 0.22.1: `advisories ok, bans ok, licenses ok, sources ok`
  (`raw/local-final/cargo_deny.log`).
- Hosted cargo-deny 0.22.1 in run `45677956220`: job
  `139430467918` completed `success`; command was
  `cargo deny check licenses bans`, output `bans ok, licenses ok`
  (`raw/OSR_HF04_HOSTED_FINAL_JOB_139430467918_LOG.txt`). Duplicate-crate
  warnings are non-failing and pre-existing.
- Hosted cargo-audit 0.23.0 scanned 72 locked crate dependencies with no
  vulnerabilities.

`LICENSE_POLICY=PASS`. Binary redistribution remains a separate unresolved legal
gate because native runtime libraries are still `NOASSERTION`.
