# OSR PR-REVIEW-05 Clippy Fix Review

Mission: `WARDEN-OSR-PR-REVIEW-05`
Target: `src/btf_compat.rs`

## Evidence sources

* `raw/PR05_FULL_DIFF.diff` — exact source change.
* `raw/PR05_GH_JOB_139430468684_LOG.txt` — hosted Clippy and test evidence for exact PR head.
* `raw/PR05_HOSTED_LOG_FACTS.txt` — parsed hosted facts and computed test totals.
* `raw/PR05_LOCAL_REPRODUCTION.txt` — isolated local reproduction output.

## Change examined

A new helper was introduced:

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

The call site:

```rust
let param_type_ids = prototype_param_type_ids(&proto.extra, proto.vlen as usize);
let mut args = Vec::with_capacity(param_type_ids.len());
for type_id in param_type_ids {
    args.push(self.observed_arg(type_id)?);
}
if args.len() != proto.vlen as usize { /* existing error path */ }
```

replaces the previous `proto.extra.chunks_exact(8).take(proto.vlen as usize)` loop.

## Independent semantic review

1. **Input element type and chunk size** — unchanged: the input remains a byte slice and the ABI unit remains an 8-byte `struct btf_param { name_off, type }`.
2. **Type-id extraction** — unchanged: the second u32 is still bytes 4..8 of each 8-byte chunk, decoded little-endian.
3. **Complete chunk count** — `as_chunks::<8>()` yields the same complete 8-byte chunks as `chunks_exact(8)`. `.take(vlen)` preserves the previous declared-argument cap.
4. **Remainder** — partial trailing bytes are ignored by `as_chunks::<8>()`, matching `chunks_exact(8)`. The caller's existing `args.len() != proto.vlen` check still converts a truncated declared argument list into an explicit incompatibility/error.
5. **Truncated data** — preserved: complete chunks are consumed, partial bytes are not manufactured into type IDs, and a short prototype remains incompatible rather than a silent match.
6. **Panic paths** — no new indexing panic was found. The helper indexes `param[4..8]` only on complete 8-byte chunks. Empty input with `usize::MAX` is covered by a test and does not panic.
7. **BTF classifications** — the observed arguments are still resolved through the unchanged `self.observed_arg(type_id)?` path; existing error propagation remains intact.
8. **Existing error handling** — the declared-vs-observed count guard and all surrounding parsing/error logic are unchanged.
9. **MSRV / API support** — `Cargo.toml` declares no `rust-version`. CI pins stable Rust `1.100.0`; `slice::as_chunks` is stable well before that version. No unsupported API was introduced relative to the declared toolchain.
10. **No lint suppression** — no `#[allow(clippy::...)]`, `#[expect(clippy::...)]`, or configuration-based suppression was added. The lint is addressed by using the recommended stable API.

## New regression tests

Two tests were added:

* `as_chunks_parameter_extraction_preserves_exact_chunk_semantics`
  * one complete chunk, no remainder;
  * three complete chunks;
  * non-empty trailing remainder ignored;
  * partial-only input with `vlen=0` and `vlen=1`;
  * truncated input yields only complete chunks;
  * empty input with `usize::MAX` yields no IDs.
* `a_short_prototype_argument_area_is_still_an_explicit_incompatibility`
  * pins the existing incompatible classification for a short prototype argument area.

These tests exercise the real boundaries introduced by the `chunks_exact` → `as_chunks` migration.

## Hosted verification on exact PR head

Evidence: run `45677956220`, job `139430468684`, step `Clippy`, and steps `Rust formatting`, `Compilation check`, `Unit and integration tests`.

* Hosted `rustc 1.100.0 (0ef1bc386 2026-11-09)`.
* `cargo fmt --all -- --check`: success.
* `cargo check --all-targets --locked --offline`: success.
* `cargo test --locked --offline`: 723 passed / 0 failed / 2 ignored.
* `cargo clippy --all-targets --all-features --locked --offline -- -D warnings`: success.
* Release build: success.
* All four hosted jobs and all listed steps: success.
* No `##[error]` lines in normalized logs.

## Isolated local reproduction

Performed in `/tmp/opencode/osr/prreview05.CQiYJF/WARDEN`, detached at exact PR head, with `cargo +1.100.0`, without touching the canonical repository.

* `cargo fmt --all -- --check`: exit 0.
* `cargo check --all-targets --locked --offline`: exit 0.
* Focused `cargo test --locked --offline btf_compat`: 6 passed / 0 failed, including both new tests.
* `cargo clippy --all-targets --all-features --locked --offline -- -D warnings`: exit 0.
* A full local `cargo test` attempt was environment-blocked by local disk quota while tests wrote temporary files. This was not a source-code failure; the hosted run on the exact same SHA completed the full suite successfully.

## Conclusion

`CLIPPY_REVIEW=PASS`. The fix is semantically restrictive, preserves remainder/truncation behavior, adds meaningful boundary tests, introduces no lint suppression, and reproduces cleanly under Rust 1.100.0.
