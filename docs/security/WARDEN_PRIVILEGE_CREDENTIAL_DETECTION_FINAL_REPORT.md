# WARDEN privilege-transition and credential-access detection — qualification report

Status: **SOURCE IMPLEMENTATION COMPLETE; UNIT/STRUCTURAL VALIDATION PASSED; LIVE KERNEL VALIDATION NOT PERFORMED; PRODUCTION QUALIFICATION NOT GRANTED.**

This report is for owner review only. It is not an enforcement change, a deployment authorization, a merge request approval, or a release note. The agent made no kernel state changes beyond rebuilding the local eBPF object, no privileged attach, no credential or permission changes, no remediation, no push, no merge, no tag and no release.

---

## 1. Document control

| Item | Value |
|---|---|
| Report ID | `WARDEN-PRIVILEGE-CREDENTIAL-DETECTION-01` |
| Date | 2026-11-28 |
| Branch | `warden/privilege-credential-detection-01` |
| Original branch | `main` |
| Base HEAD | `dbad50704cf6d60b571edddec9b616ae60ac8e16` |
| Worktree state | All mission changes remain uncommitted; unrelated persistence and `ml_lab` work was preserved |
| Reviewer | Owner / security engineering |
| Classification | Detection and audit; report-only for all new findings |
| Evidence bundle | `Warden/evidence/credential_detection/` |

The verdict words are deliberately separate:

- **Source implementation** — the code and ABI are present and internally consistent.
- **Unit/structural validation** — unprivileged compiler, test, config and artifact checks passed.
- **Kernel validation** — no verifier/attach/map/controlled-transition evidence was collected.
- **Production qualification** — not granted.

---

## 2. Executive qualification verdict

| Layer | Verdict | Basis |
|---|---|---|
| Source implementation | **PASS for the declared detection/audit scope** | New append-only kinds 15/16, optional set*id probes, sensitive metadata observation, report-only judges, config, telemetry and docs are present in the tree |
| Unit / structural validation | **PASS** | `cargo test --locked`: 748 passed, 2 privileged tests ignored; `cargo fmt -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo check --all-targets --locked` clean |
| Config and artifact validation | **PASS WITH EXPECTED WARNINGS** | Both shipped configs pass `--config-validate --strict`; warnings are the deliberate empty app-cgroup case. Embedded object equals the on-disk object byte-for-byte |
| Live kernel validation | **NOT PERFORMED** | Host is `7.0.0-15-generic`, UID 1000, `CapEff=0x0`; no `bpf()`, verifier, attach, map bump, controlled transition or sensitive-file access test ran |
| Optional probe attachability | **UNKNOWN** | Six static-symbol `security_task_fix_set*` probes are compiled and best-effort; loader reports absence loudly, but no target kernel attachment was observed |
| Production qualification | **NOT QUALIFIED** | Unit tests cannot establish live attach, verifier acceptance, workload cost, namespace behaviour or absence of sensitive leakage on a real host |

**Bottom line:** this is a completed, locally validated source change, not a deployable guarantee. It is safe to review as detection-only code; it is not safe to describe as live-validated or production-ready.

---

## 3. Mission scope and non-goals

### In scope

- Distinguish **attempts** from **committed transitions**.
- Carry full credential context without changing the fixed `RawEvent` size.
- Correlate a set*id LSM result with a later `commit_creds` state on `(actor pid, thread id)`.
- Report UID 0 numerically with namespace scope; never infer host root from a namespace-local UID.
- Observe explicitly named sensitive files using metadata only.
- Keep every new finding report-only: `wants_kill=false`, `process.cmdline=None`.
- Preserve the legacy `WARDEN_CREDS` tripwire and its configurable response path byte-for-byte.

### Explicitly out of scope

- No process kill, block, quarantine, key rotation, permission/capability change, SUID/SGID change, auth-config change or remediation. <!-- gitleaks:allow -->
- No file contents, hashes, password hashes, private keys, cryptographic material, sudo I/O, environment secrets or xattr values.
- No new denial path: sensitive entries always install `deny_intents=0`.
- No `no_new_privs` claim; the field is unavailable in the supplied BTF/vmlinux.h.
- No standalone chmod/setattr sensor; SUID/SGID and file-capability xattr **presence** are context on a committed credential transition only.
- No claim that an LSM approval means the syscall succeeded or a credential was installed.

---

## 4. Prerequisite reports and lineage

The following prerequisite reports were required as references but are **absent from this checkout**:

- `WARDEN-DEEP-DETECTION-FOUNDATION-AUDIT-01`
- `WARDEN-DETECTION-Foundation-AND-TELEMETRY-INTELLIGENCE-01`

Consequence:

- The new work was reconciled directly against the current source, tests, config engine, telemetry and coverage matrix.
- Historical mission reports present in the tree were reviewed and explicitly labeled where their program counts or digests no longer describe the current object.
- No foundation-level lineage claim is made. This limitation is recorded rather than silently filled with inference.

---

## 5. Change inventory and compatibility boundary

### Primary implementation files

| Path | Role |
|---|---|
| `Warden/bpf/warden.h` | Authoritative append-only ABI: kinds 15/16, phases, hooks, flags, 17 kind slots |
| `Warden/bpf/warden.bpf.c` | `commit_creds` snapshot producer, six optional set*id probes, observe-only guard path |
| `Warden/src/events.rs` | ABI mirror, `CredSnapshot` / `CredAttempt` decoders, 344-byte record folding |
| `Warden/src/detect.rs` | Credential judges, correlation, namespace/capability interpretation, sensitive observation, privacy checks |
| `Warden/src/loader.rs` | Config slots, counters, optional probe attach, coverage reporting, 17 counter slots |
| `Warden/src/main.rs` | Startup/SIGHUP emit gates, guard refresh, probe-coverage reporting |
| `Warden/src/config.rs`, `src/config_engine.rs` | New sections, strict validation, profiles, planner, risk text |
| `Warden/src/explain.rs` | Both new kinds, their keys, record builders and report-only wording |
| `Warden/src/telemetry.rs` | Declared unsupported coverage in live and cap-less views |
| `Warden/src/health.rs` | Current object identity fixture |
| `Warden/tests/` | ABI, program-count, slot, detector, config and mirror tests |
| `Warden/README.md`, `DESIGN.md`, `docs/security/…` | Operator and architecture reconciliation |

### Compatibility decisions

- Legacy `WARDEN_CREDS = 5` was kept byte-for-byte; `judge_creds` and `respond.kill_privilege_escalation` were not altered.
- New kinds were appended: `WARDEN_CRED_STATE = 15`, `WARDEN_CRED_ATTEMPT = 16`.
- `WARDEN_KIND_SLOTS` / `KIND_SLOTS` were widened from 16 to 17 because kinds are indexed by discriminant.
- Config slots stayed at `CFG_CRED_STATE_EMIT=14`, `CFG_CRED_ATTEMPT_EMIT=15`, `CFG_SLOT_COUNT=16`.
- The packed records ride in `warden_event.filename`; `RawEvent` remains exactly 344 bytes.
- Program count is now 38; counter slots are 17.

---

## 6. Architecture and data flow

```mermaid
flowchart LR
    subgraph Kernel
      A[commit_creds] -->|full snapshot| B[WARDEN_CRED_STATE 15]
      C[security_task_fix_set*<br/>optional kprobe/kretprobe] -->|entry/result| D[WARDEN_CRED_ATTEMPT 16]
      E[LSM file/inode guard<br/>observe_intents] -->|metadata only| F[Access record<br/>OBSERVED + ALLOW_ROOT flags]
    end

    B --> G[344-byte ring record]
    D --> G
    F --> G

    G --> H[events.rs decode<br/>no content, no argv]
    H --> I[detect.rs judges]
    I --> J[report-only Finding<br/>wants_kill=false<br/>cmdline=None]
    J --> K[Existing delivery / spool]

    L[Config + reload] -->|emit gates / exact paths| Kernel
    M[Telemetry] -->|blind spots + drops| N[Health / self-degraded]
```

The design reuses the existing Aya loader, ring buffer, process identity, detector framework, configuration engine, health model and delivery path. No parallel subsystem was introduced.

---

## 7. ABI contract and event layouts

| Structure | Location | Size | Fields and offsets |
|---|---|---|---|
| `RawEvent` | fixed record | 344 bytes | unchanged |
| `CredSnapshot` | `filename` | 192 bytes | version 0, change mask 4, UID/GID words through 72, `old_caps[5]` at 72, `new_caps[5]` at 112, securebits/nsupp 152–167, namespace inums 168/176, `thread_id` 184 |
| `CredAttempt` | `filename` | 64 bytes | phase 0, hook 4, flags 8, signed `ret` 12, UID/GID quads 16–47, cap 48, ngroups 56, `thread_id` 60 |

Safety properties:

- Unknown phase or hook values are rejected by the Rust decoder rather than guessed.
- Short buffers are rejected; an arbitrary-byte decode test ensures no panic and no silent semantic upgrade.
- Packing is pinned on both C and Rust sides by ABI tests.
- The embedded object is pinned byte-for-byte to `bpf/warden.bpf.o`.

---

## 8. Committed credential-state producer

`kprobe/commit_creds` emits a snapshot for every tracked credential change, including drops, saved/filesystem-ID-only changes and capability-set narrowing. This is an audit stream, not only an escalation tripwire.

The finding carries:

- before/after UID, GID and filesystem IDs;
- effective, permitted, inheritable, bounding and ambient capability sets;
- securebits and supplementary-group count;
- user namespace inode, parent inode and relation to the agent's namespace;
- kernel `thread_id`, explicitly labelled as not the process pid;
- executable context: mode bits and xattr **presence** booleans only;
- correlated prior set*id result records, if any;
- `committed=true`, `report_only=true`, `attempt_is_commitment=false`.

Severity ladder:

| Condition | Severity |
|---|---|
| euid became 0 in the agent's namespace | Critical |
| euid became 0 elsewhere, or sensitive capability gained | High |
| Other capability widening, groups, securebits or namespace change | Medium |
| Drops, saved/filesystem-ID-only changes, narrowing | Low |
| Routine `sudo`/`su`/`sshd`, when configured to be shown | Low |

No kill decision is consulted on this path.

---

## 9. Optional set*id attempt probes

Six optional static-symbol probe pairs ship:

| Hook | Entry | Result |
|---|---|---|
| `security_task_fix_setuid` | `kprobe` | `kretprobe` |
| `security_task_fix_setgid` | `kprobe` | `kretprobe` |
| `security_task_fix_setgroups` | `kprobe` | `kretprobe` |

Semantics:

- `ENTRY` is an attempt only.
- `RESULT` with `ret < 0` is a rejected attempt (`setid_attempt_rejected`, Medium).
- `RESULT` with `ret >= 0` is retained as bounded correlation evidence and normally produces no separate finding, because approval is common.
- An approved result is never described as a committed transition.
- Missing static symbols degrade attempt coverage loudly; startup is not blocked and committed-state observation remains available.

Attachability on the target kernel remains **UNKNOWN** because no privileged load was performed.

---

## 10. Thread correlation and attempt/state semantics

```mermaid
sequenceDiagram
    participant P as Process thread (pid, tid)
    participant L as security_task_fix_set* probe
    participant S as Attempt stash
    participant C as commit_creds probe
    participant D as Detector

    P->>L: setuid/setgid/setgroups
    L->>S: RESULT keyed by (actor pid, tid)
    P->>C: credential commit
    C->>D: CredSnapshot with thread_id
    D->>S: consume only matching (pid, tid) within window
    D->>D: emit committed finding with correlated_attempts
```

Guarantees:

- The key is exactly `(actor pid, kernel thread id)` carried in both records.
- A thread is never inferred from a pid.
- Correlation is time-bounded by `attempt_correlation_window_secs` (default 5 s) and bounded in count by `attempt_max_threads` (default 4096).
- Matching attempts are consumed once; a rejected attempt remains a standalone attempt finding.
- `lsm_approved` is reported as a fact about the LSM verdict, never as a success claim.

---

## 11. Capability, securebits and namespace interpretation

- Capability names are resolved through the existing 41-entry table; unknown configured names are rejected in strict validation rather than becoming a zero mask.
- Sensitive capabilities default to a conservative set including `CAP_SETUID`, `CAP_SETGID`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SETFCAP`, `CAP_PERFMON` and `CAP_BPF`.
- Gains are reported per set: effective, permitted, inheritable, bounding and ambient.
- Securebits and supplementary-group changes are reported as context; they are not silently upgraded into capability gains.
- UID 0 is rendered numerically. Namespace scope is one of `unknown`, `numerically_reported_scope_unknown`, `same_namespace_as_agent` or `different_user_namespace`.
- `host_root_claim` is always `false`. A different namespace cannot be described as host root.

`no_new_privs` has no field in the available BTF/vmlinux.h. No finding claims it. Securebits may hint at related policy, but the hint is explicitly not a claim.

---

## 12. Sensitive-file metadata observation

| Property | Implementation |
|---|---|
| Path model | Exact absolute paths only; no globbing or content-derived guesses |
| Kernel policy | Same inode map as guarded files, but always `deny_intents=0` |
| Flags | `WARDEN_ACCESS_OBSERVED = 0x200`, `WARDEN_ACCESS_ALLOW_ROOT = 0x400` |
| Finding | `FindingType::SensitiveFileObserved` → `endpoint:sensitive_file_observed` |
| Distinction | Kept ahead of the denied/shadow branch; never `endpoint:access_denied` |
| Emitted data | dev/ino, intent, hook, actor uid, authorized uid, allow-root flag |
| Never emitted | file contents, hashes, password hashes, keys, sudo I/O, env secrets, xattr values, cmdline |
| Severity | Low for an authorized actor, Medium otherwise |
| Enforcement | None; `denied=false`, `semantics="access was allowed; this is observation, not enforcement"` |

The shipped operational sample leaves `sensitive_files.files` empty because observation has hot-path cost and no profile should guess what matters to an operator. Strict validation requires an absolute path and a real intent (`read`, `write`, `exec`).

---

## 13. Report-only enforcement and privacy boundary

All new findings are constructed with:

- `wants_kill: false`;
- `process.cmdline: None`;
- explicit `privacy` detail fields recording `cmdline: null`, `file_contents_read: false`, `xattr_values_read: false` where relevant.

The explain path states report-only semantics rather than quoting a kill toggle the new detector never consults. The legacy `judge_creds` path is untouched: it still produces `uid_to_root` Critical and `capability_gain` High with the existing `respond.kill_privilege_escalation` behaviour and existing suppression logic.

This boundary is a hard requirement. A future change that routes a new finding into the responder would be a functional regression, not an enhancement.

---

## 14. Configuration, profiles and reload

New sections:

| Section | Defaults / meaning |
|---|---|
| `[credential_detection]` | enabled; state and attempt emit on; app-scoped; 5 s correlation window; 4096 retained keys; sensitive capability list; executable context on; expected plumbing shown at Low |
| `[sensitive_files]` | empty by default; exact absolute paths with `read`/`write`/`exec` intents; observation only |

Strict validation results:

| File | Result |
|---|---|
| `config/warden.toml` | `PASS_WITH_WARNINGS` |
| `config/warden.example.toml` | `PASS_WITH_WARNINGS` |

Both warnings are the intended empty-app-cgroup condition:

1. app-only egress/listen judgement would otherwise be silent;
2. app-only credential audit would otherwise be silent.

`warden --profile balanced` regenerates both sections. `--config-plan` reports the credential audit as enabled, sensitive observation as disabled because no paths are named, and explicitly says it is a simulation with no `bpf()` call, attach or service action.

---

## 15. Telemetry, health and degradation

Live and cap-less telemetry views both publish these unsupported claims:

| Claim name | Meaning |
|---|---|
| `no_new_privs_observation` | no BTF field; no finding claims it |
| `setid_probe_coverage` | six optional static-symbol probes may be absent; absence is DEGRADED, not clean |
| `standalone_mode_change_observation` | no chmod/setattr sensor; SUID/SGID/file-cap presence is context on a committed transition only |

They reduce the aggregate to `PARTIALLY_BLIND` even when ring counters are clean. The cap-less `--health --json` wire text now carries the same prose as the live report, so a consumer can see which credential coverage is missing.

The health build fixture was corrected to the current embedded object: 1,322,264 bytes, FNV-1a `0xfafa3da70f8a08c8`. The `--version` line explicitly states that this digest identifies the object compiled into that binary, not one loaded by a running agent.

---

## 16. Detection decision matrix

| Evidence | Committed? | Finding reason | Default severity | Kill? | Cmdline? |
|---|---|---|---|---|---|
| `commit_creds`: euid→0 in agent namespace | Yes | `credential_state_committed` | Critical | No | None |
| `commit_creds`: euid→0 in another namespace | Yes | `credential_state_committed` | High | No | None |
| `commit_creds`: sensitive capability gained | Yes | `credential_state_committed` | High | No | None |
| `commit_creds`: other widening / scope / groups / securebits | Yes | `credential_state_committed` | Medium | No | None |
| `commit_creds`: drop, saved-ID-only, narrowing | Yes | `credential_state_committed` | Low | No | None |
| set*id LSM entry | No | `setid_attempt_observed` | Low / Info | No | None |
| set*id LSM rejected | No | `setid_attempt_rejected` | Medium | No | None |
| set*id LSM approved | No | normally no separate finding; correlation evidence only | — | No | None |
| Sensitive path access allowed, authorized uid | No | `sensitive_file_observed` | Low | No | None |
| Sensitive path access allowed, other uid | No | `sensitive_file_observed` | Medium | No | None |
| Legacy `WARDEN_CREDS` escalation | Yes | legacy `judge_creds` | Critical / High as before | Existing config gate | Existing behaviour |

---

## 17. Validation method and gate results

All commands were run unprivileged in the checkout.

| Gate | Command | Result |
|---|---|---|
| BPF build | `make bpf` | passed; 5 `bpf/vmlinux.h` declaration warnings only |
| Format | `cargo fmt -- --check` | clean |
| Unit + integration | `cargo test --locked` | 748 passed, 2 ignored, 0 failed |
| Lint | `cargo clippy --all-targets --all-features -- -D warnings` | clean |
| Type/check | `cargo check --all-targets --locked` | clean |
| Strict config | `warden --config-validate --strict --config config/warden.toml` | PASS_WITH_WARNINGS |
| Strict config | `warden --config-validate --strict --config config/warden.example.toml` | PASS_WITH_WARNINGS |
| Profile catalog | `warden --profile-list --config-json` | five profiles; schema `warden.profile-catalog.v1` |
| Profile generation | `warden --profile balanced` | generated both new sections |
| Config plan | `warden --config-plan --config config/warden.toml --config-json` | PASS_WITH_WARNINGS; simulation notice present |
| Object identity | `warden --version` | matches on-disk object |

The two ignored tests are privileged BPF-LSM qualification tests excluded from the default suite by design.

---

## 18. Positive / negative / edge / privacy test matrix

| Class | Representative test | What it proves |
|---|---|---|
| Positive committed state | `credential_state_finding_is_committed_report_only_and_metadata_only` | Root transition produces report-only finding with `committed=true`, correct thread and no cmdline value |
| Positive rejected attempt | `a_rejected_attempt_is_reported_without_claiming_a_commit` | Rejection is an attempt finding, not a commit |
| Positive correlation | `an_approved_attempt_correlates_only_with_the_same_thread` | Same `(pid, tid)` result appears in `correlated_attempts` |
| Negative correlation | same test, different thread | A different kernel thread is never inferred from the actor pid |
| Edge attempt phase | `an_entry_record_is_an_attempt_not_a_commitment` | Entry cannot be read as a commit |
| Namespace edge | `uid_zero_in_another_user_namespace_is_not_labelled_host_root` | UID 0 elsewhere is numerically reported with different scope and `host_root_claim=false` |
| Scope negative | `no_app_cgroup_keeps_the_new_credential_stream_quiet` | Empty app scope silences the new stream rather than judging every login |
| Sensitive observation | `sensitive_file_observation_is_not_a_denial` | `endpoint:sensitive_file_observed`, `denied=false`, metadata-only, no cmdline, no kill |
| Privacy | `a_cached_secret_cmdline_never_reaches_a_credential_finding` | Cached argv cannot leak into the new finding |
| ABI edge | `a_decodable_record_keeps_every_scalar_and_folds_exactly_as_documented` | All scalars and both folded records match documented offsets |
| ABI pinning | `assert_abi_size` + `credential_records_reject_unknown_versions_phases_hooks_and_short_buffers` | 344/192/64 sizes pinned in Rust and C header; unknown version/phase/hook and truncated buffers rejected |
| Fuzz / robustness | `decode_never_panics_and_never_breaks_its_own_promise_on_arbitrary_bytes` | Arbitrary bytes cannot panic or upgrade semantics |
| Config negative | `unknown_capability_names_are_refused_only_when_the_audit_is_enabled` | Misspelled capability is rejected, not silently zeroed |
| Config negative | `sensitive_files_require_an_absolute_path_and_a_real_intent` | Relative paths and empty/unknown intents are refused |
| Config default | `credential_detection_and_sensitive_files_default_to_safe_report_only_values` | Defaults are report-only and sensitive paths are empty |
| Counter slots | `every_decodable_kind_has_a_counter_slot` | All 17 discriminants have slots |
| Program inventory | `the_shipped_program_set_is_exactly_the_documented_thirty_eight` | 38-program set matches docs |
| Telemetry | `credential_coverage_gaps_are_named_and_published_in_both_views` | Claim names reduce to `PARTIALLY_BLIND`; wire text carries all three gaps |
| Mirror parity | `vendored_docs_match_the_repository_mirrors_when_present` | Canonical and repository coverage docs are byte-identical |

These are source and structural facts. They do not substitute for live kernel evidence.

---

## 19. ATT&CK relevance

Mappings describe the **evidence available to analytics**, not a claim that Warden automatically detects an adversary.

| Technique | Evidence contributed | Boundary |
|---|---|---|
| T1548.001 Setuid/Setgid | Verified committed UID/GID/capability changes; optional set*id entry/rejection attempts; `(pid, tid)` correlation | Attempts are not commits; approval is not success; probe attachability unvalidated |
| T1548 Privilege escalation (general) | Capability-set widening, securebits changes, supplementary-group changes, namespace scope | UID 0 is numeric and scoped; no host-root claim |
| T1005 Data from Local System / T1552 Unsecured Credentials | Metadata-only observation of explicitly named sensitive paths | No contents, hashes, keys, xattr values or argv; allowed access is observation |
| T1078 Valid Accounts | Routine `sudo`/`su`/`sshd` transitions remain visible at Low in the new audit stream | Existing legacy suppression is unchanged; presence of routine plumbing is not malicious by itself |
| T1068 Exploitation for Privilege Escalation | A committed capability/root transition may be corroborating evidence | No exploit-specific signature or causal claim |

No mapping in this report upgrades a finding into an attribution or compromise verdict.

---

## 20. Focused privacy / security review

A focused source review was performed against the invariants below. The result is incorporated here.

| Invariant | Result | Notes |
|---|---|---|
| No sensitive contents, hashes, secrets or xattr values | **PASS in source** | BPF emits metadata only; xattr handling is presence-only via length/errno; no value buffer is read |
| Sensitive entries never deny | **PASS** | `deny_intents=0`; observation flags are separate from denied/shadow semantics |
| New findings report-only | **PASS** | `wants_kill=false`, `cmdline=None` in all new constructors; explain text matches |
| ABI agreement | **PASS structurally** | C/Rust layouts and 344-byte record pinned by tests |
| Attempts not commits | **PASS** | Phase gating, result retention and correlation wording enforced |
| Thread identity | **PASS** | Key is `(pid, tid)` from records; no inference from pid |
| Namespace honesty | **PASS** | `host_root_claim=false`; scope string differentiates namespaces |
| Config validation | **PASS** | Unknown caps, relative paths, empty intents and empty app scope are handled explicitly |
| Optional probe degradation | **PASS in source** | Missing targets are reported, not silently treated as clean |
| Program/slot counts | **PASS structurally** | 38 programs and 17 slots pinned by tests |
| Docs no false live claim | **PASS after reconciliation** | New work marked source-complete/not live-qualified; historical counts labeled |

No confirmed privacy or enforcement regression was identified in the reviewed source. The review's one residual gap — implicit rather than pinned credential layout sizes — was closed by adding C static asserts for 192/64 bytes and thread-id offsets 184/60, plus Rust decoder tests that reject short buffers and unknown versions, phases and hooks.

The review is source-focused and unprivileged; it cannot prove runtime absence of leakage or successful attachment.

---

## 21. Evidence and artifact identity

Evidence bundle: `Warden/evidence/credential_detection/`

| File | Evidence |
|---|---|
| `bpf-build.log` | Final `make bpf` output |
| `fmt-check.log` | Final format gate |
| `check-all-targets.log` | Final `cargo check` |
| `clippy-all-targets.log` | Final clippy gate |
| `cargo-test-all.log` | Full unit + integration run |
| `config-validate-strict.log` | Strict validation of `config/warden.toml` |
| `config-validate-example-strict.log` | Strict validation of generated example |
| `config-plan.json` | Read-only config simulation |
| `profile-list.json`, `profile-balanced.toml` | Config-engine outputs |
| `version.txt`, `object-metadata.txt` | Object identity |
| `environment.txt` | Host/kernel/capability honesty |
| `SHA256SUMS` | Evidence integrity manifest |

Current embedded object:

| Property | Value |
|---|---|
| Size | 1,322,264 bytes |
| SHA-256 | `4a3fdeae113d0d7fcd33b5be485b28b5e3a97235ef40362ae7605bcc0694ab08` |
| FNV-1a/64 | `0xfafa3da70f8a08c8` |
| Source stamp | `bpf/.built-from` |
| Programs | 38 |
| Counter slots | 17 |

FNV-1a is a build-identity digest, not a security hash.

---

## 22. Limitations, owner actions and final verdict

### Open limitations

| Limitation | Impact |
|---|---|
| Mandatory prerequisite reports absent | No independent foundation-lineage confirmation in this checkout |
| No verifier/attach on the target kernel | Compiled probes may fail to load or attach; static symbol availability is unknown |
| No controlled credential transitions | Real kernel field values, namespace scope and thread correlation are unproven live |
| No sensitive-path access test | Wire-shape privacy is source/unit proven, not runtime observed |
| No `no_new_privs` source | Explicit blind spot |
| No standalone mode-change sensor | SUID/SGID/file-cap changes are context only |
| No soak / load measurement | Hot-path cost of sensitive observation and extra probes is unknown |
| No SENTINEL live delivery test | Findings may spool; delivery is unchanged but not re-qualified |
| Unit suite dominance | Green unit tests must not be read as operational readiness |

### Required owner actions before qualification

1. Reconcile the two mandatory prerequisite foundation reports, or explicitly accept their absence as a known lineage gap.
2. Run the privileged VM gate: verifier acceptance, program/attach inventory, optional probe degradation report, controlled setuid/setgid/setgroups success and rejection, committed `commit_creds` correlation, same/different namespace checks, named sensitive-path access, ring-drop observation and wire privacy inspection.
3. Confirm 38 expected programs and 17 counter slots against the loaded kernel, not only the ELF.
4. Measure workload cost with sensitive paths enabled and with all six probes attempted.
5. Review the exact config intended for deployment; avoid leaving app-only credential audit enabled with an empty app scope unless silence is intentional.
6. Decide separately whether to permit any operational rollout. This report does not authorize it.

### Final verdict

- **Source implementation:** complete for the declared detection/audit scope.
- **Unit and structural validation:** passed; 748 tests passed, 2 privileged tests ignored.
- **Kernel validation:** not performed; explicitly `UNKNOWN` / `NOT VALIDATED`.
- **Production qualification:** **NOT GRANTED**.

The work is ready for owner review and for a privileged validation gate. It is not ready to be called live-validated, production-ready, or safe to enforce. No push, merge, tag or release was performed.
