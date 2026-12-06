# WARDEN OSR-FINAL-03 — Fallback Pattern Classification

status=`PASS` for no unresolved secret exposure; broad regex matches are
classified, not treated as findings. Prepared 2026-11-25. This is a private
report.

## 1. Method

The final gate ran a deliberately broad fallback regex over every text file in
the candidate. It reports path/line/snippet detail in
`raw/OSR_FALLBACK_PATTERN_DETAIL.txt`. Dedicated gitleaks 8.30.1 scans of the
candidate and canonical tree returned **0 findings** each
(`raw/OSR_GITLEAKS_*.json`, `raw/OSR_GITLEAKS_SCAN_EXITS.tsv`).

Final counts:

| Pattern | Matches | Classification |
|---|---:|---|
| `private_ip` | 44 | Synthetic/test/documentation RFC1918 literals; no live infrastructure identified |
| `credential_assignment` | 41 | Field names, placeholders, test fixtures, redaction tests, docs describing patterns |
| `home_path` | 9 | Synthetic `/home/user`, `/home/u`, `/home/dev` and a documented `/home/...` redaction marker |
| `signed_url` | 3 | `&mac=` parameter references in tests/docs; no signed URL value |
| `private_key_block` | 0 | No PEM private-key block |
| `parent_area` | 0 | All 7 remaining source/test comment tokens were redacted in the export |

## 2. Per-class evidence

### Private IP literals (44)

Appear in `bpf/warden.bpf.c`, `config/warden.toml`, historical sanitization
documentation, `scripts/phase6_privileged_validation.sh`, and Rust source/test
fixtures (`src/bridge.rs`, `src/config.rs`, `src/detect.rs`, `src/events.rs`,
`src/explain.rs`, `src/net_snap.rs`). Observed values include `10.0.0.5`,
`10.0.0.7`, `10.8.0.5`, `10.9.8.7`, `10.99.0.1`, `172.16.0.1`,
`192.168.1.9`, `192.168.100.10`, and `192.168.122.3`. They are used as
synthetic connect/dial fixtures, test expectations, and examples in the
sanitization report. gitleaks does not classify them as secrets.

### Credential assignments (41)

Appear as Rust field declarations (`api_key: String`, `secret: Option<String>`,
`secret: Option<&str>`), obvious placeholders (`REPLACE_WITH_SENTINEL_CLIENT_API_KEY`,
`REPLACE_WITH_A_LONG_RANDOM_SHARED_SECRET`, `"k"`, `"s"`, `"wrong"`), redaction
tests (`[REDACTED]`, `'literal-secret'`, `'hmac-value'`), header construction
(`API-Key: {key}`), and documentation describing pattern syntax. No real API
key, bearer token, password, shared secret, or private key was identified.

### Home paths (9)

`/home/user`, `/home/u`, and `/home/dev` are synthetic test paths in detector
and proc-scan fixtures. `/home/...` appears only as a documented redaction
marker. The builder replaced all 4 occurrences of the actual builder home path
in exported text files; no `/home/anonymous` path remains in the candidate.

### Signed URL references (3)

`&mac=` appears as a parameter name in `scripts/live_bridge_check.py` and
`src/heartbeat.rs` tests and in documentation. No complete signed URL, `mac=`
value, or heartbeat endpoint with a live signature is present.

### Parent-project tokens (0 final)

The pre-redaction detail (`raw/OSR_FALLBACK_PATTERN_DETAIL.pre-parent-redaction.txt`)
showed 7 `Backend/` tokens in source comments and ABI tests. The export builder
removed those as export-only redactions along with 14 documentation occurrences,
for 21 total. Canonical source comments were not rewritten; the private tree is
not the public export.

## 3. Conclusion

The broad fallback regex is intentionally over-inclusive and its matches are
not secret findings. With dedicated gitleaks clean on both the exact candidate
and the canonical tree, no unresolved secret exposure is claimed. Hosted
full-history gitleaks remains `NOT_RUN` and is a separate external gate.
