# WARDEN-OSR-HOTFIX-04 — Clippy remediation

## Failure addressed

Hosted run `45663293297`, Rust 1.100.0:

```text
src/btf_compat.rs:335
error: using `chunks_exact` with a constant chunk size
clippy::chunks_exact_to_as_chunks
```

The original code parsed a `FUNC_PROTO` parameter area with
`proto.extra.chunks_exact(8).take(proto.vlen as usize)`. Each parameter is an
8-byte `struct btf_param { name_off, type }`; the type id is bytes 4..8.

## MSRV compatibility decision

The package declares no `rust-version`. Hosted CI uses stable Rust 1.100.0.
`slice::as_chunks::<N>()` stabilized in Rust 1.88, so it is available on the
target toolchain without raising any declared MSRV. No lint suppression was
added.

## Exact change

A small helper was introduced in `src/btf_compat.rs`:

```rust
fn prototype_param_type_ids(extra: &[u8], vlen: usize) -> Vec<u32> {
    let (chunks, _remainder) = extra.as_chunks::<8>();
    chunks
        .iter()
        .take(vlen)
        .map(|param| u32::from_le_bytes([param[4], param[5], param[6], param[7]]))
        .collect()
}
```

The `signature()` method now calls that helper. Semantics are preserved:

- full 8-byte chunks only;
- trailing partial bytes are ignored exactly as with `chunks_exact(8)`;
- `vlen` still bounds the number of observed arguments;
- the existing `args.len() != proto.vlen` check still converts truncated
  parameter areas into an explicit incompatibility;
- no new indexing or panic path;
- no BTF parsing or compatibility-classification change.

## Regression tests added

Two focused tests were added in the existing `btf_compat::tests` module:

- `as_chunks_parameter_extraction_preserves_exact_chunk_semantics`
  - one complete chunk;
  - three complete chunks;
  - non-empty remainder;
  - no complete chunk with empty/non-empty partial input;
  - truncated input;
  - empty slice with `usize::MAX` request.
- `a_short_prototype_argument_area_is_still_an_explicit_incompatibility`
  - pins the caller's observed-vs-declared argument count error path.

Both tests passed locally on rustc 1.100.0 and were included in the hosted run.

## Verification

| Check | Result | Evidence |
|---|---|---|
| `cargo +1.100.0 fmt --all -- --check` | PASS | `raw/local-final/cargo_fmt_check.log` |
| `cargo +1.100.0 check --all-targets --locked --offline` | PASS | `raw/local-final/cargo_check.log` |
| Targeted `btf_compat::tests` | PASS | `raw/local-final/btf_targeted.log` |
| `cargo +1.100.0 clippy --all-targets --all-features --locked --offline -- -D warnings` | PASS | `raw/local-final/cargo_clippy.log` |
| Hosted Clippy on exact final commit | PASS | hosted run `45677956220`, job `139430468684` |

The original local Rust 1.95.0 test attempt from a `/tmp` target directory
showed four environment-sensitive `detect`/`events` failures; rerunning with the
target directory under `/home/anonymous/.cache/warden-hotfix04-target-1.100` on
Rust 1.100.0 produced 723 passed / 0 failed / 2 ignored. That earlier result is
not a source regression and is not the basis of the final status.
