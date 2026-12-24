# Amendment 3 — Phase 4 pinned policy set and fixture contract

**Parent campaign:** `RC9-PRE-FIX-2026-12-22` (`PRE_REGISTRATION.md`)
**Amendment recorded (UTC):** `2026-12-22T14:10:00Z`
**Continuation ID:** `RC9-PRE-FIX-2026-12-22-A2`
**Evidence class:** `PRE_FIX_DISCOVERY — NOT QUALIFICATION (continuation A2 legacy-signature compatibility mode)`
**Frozen artifact/object:** unchanged (`93456cbe…` / `c050b2e6…`)

## 1. Policy files and pre-execution pinning

`PRE_REGISTRATION.md` §7.2 requires the Phase 4 policies to be written and
pinned by SHA-256 before any Phase 4 execution. All eight policy files were
authored under `evidence/rc9-pre-fix-campaign/policies/` before the first
Phase 4 harness or trigger was run. Their hashes are pinned in
`policies/MANIFEST.sha256` (verifiable with
`cd evidence/rc9-pre-fix-campaign && sha256sum -c policies/MANIFEST.sha256`):

| Policy | SHA-256 | Purpose |
| --- | --- | --- |
| `policies/detect.toml` | `d2fb8cf11dc0a1609f15605d316c22b81f8f0d0c73d23319605c7000542aedc2` | Observe-mode detect corpus (`mode="observe"`, all kill responders and `enforce.arm` false) |
| `policies/lsm.toml` | `2982417a01f572cc9e9ef6ed57f60a7ebb17a27d96411ec3a352943e619afc53` | Armed guarded-file LSM corpus (`mode="enforce"`, `enforce.arm=true`) |
| `policies/lsm_shadow.toml` | `0012b73998cc81292253520426a524c315d64562851af1676c32ba272f70e4d9` | Matched shadow control (`enforce.arm=false`, same guarded file) |
| `policies/egress.toml` | `94c9af67220de4e885d0686c1817b11bd547f5a7cb15c45446e040b9de0fc5e6` | Armed cgroup-v2 egress corpus (`egress.enabled=true`, `arm=true`) |
| `policies/respond.toml` | `4d00b5db254e72129e9d26415b8e15b69aca3dda800814412f95100af321bef8` | Responder policy with only `kill_takedown_attacker=true` |
| `policies/respond_reverse_shell.toml` | `891be5c1609b8989fd23f3eed1ed5b3592c359ee50708f86cf3f2eb6a8c734b2` | Responder policy with only `kill_reverse_shell=true` |
| `policies/respond_privilege_escalation.toml` | `639332a8c6d19e8bffd9982afc7ed14b20f30adae4dddb09c38286068c0ecb62` | Responder policy with only `kill_privilege_escalation=true` |
| `policies/respond_ransomware.toml` | `29a72f98ceeb07578efb905437d397a707ba60f8e9238dfa21782efd34f190ff` | Responder policy with only `kill_ransomware=true` |

`PRE_REGISTRATION.md` §7.2 and Amendment 2 describe `respond.toml` in the
abstract with "one responder class enabled at a time in isolated phases".
To satisfy that isolation requirement with explicit, independently auditable
files, the single `respond.toml` policy was split into four pre-execution
variants. `respond.toml` is the takedown-only policy; the other three remain
takedown-off. This is a policy-set encoding change only: no artifact, source,
or binary was modified, and none of the files was edited after execution.

## 2. Pre-execution validation

The eight files were pushed to the disposable VM `w-rc9-campaign`, copied to
root-owned mode-0600 paths under `/root/qual/policies/`, and validated with
the frozen artifact:

```
/root/qual/bin/warden --check --strict --config /root/qual/policies/<name>.toml
```

All eight exited 0 with `config OK` (`mode=Observe` for `detect.toml` and
`egress.toml`; `mode=Enforce` for the other six). Raw validator output is
preserved under `phase4-fpfn/policy-check/*.out`. The SHA-256 of the VM
root-owned copies matches `policies/MANIFEST.sha256` exactly.

The strict checker emits posture warnings only (for example the empty
`bpf_rules.allow_loader_exes` identity list and the documented name-only
suppression posture); these are validation notes, not failures, and are kept
verbatim in the preserved output.

## 3. Fixed Phase 4 fixture contract

The disposable VM fixture is confined to `/tmp/warden-p4`, the throwaway
cgroup `/sys/fs/cgroup/warden_p4_app`, and loopback ports 47898 (allowed),
47899 (denied), and 47811 (local bridge sink). Nothing outside the VM is
touched.

| Fixture | Value |
| --- | --- |
| App cgroup substring | `warden_p4_app` |
| App cgroup path | `/sys/fs/cgroup/warden_p4_app` |
| Bridge sink URL | `http://127.0.0.1:47811/api/v1/ingest/findings` |
| Bridge API key | `warden-p4-local-sink-key` |
| Allowed loopback TCP port | `47898` |
| Denied loopback TCP/UDP ports (v4/v6) | `47899` (`127.0.0.1` and `::1`) |
| Guarded file | `/tmp/warden-p4/guard.key` (`authorized_uid=65534`, `deny=["read","write"]`, `allow_root=false`) |
| Protected victim executable | `/tmp/warden-p4/victim` (uid `65534`) |
| Mount source | `/tmp/warden-p4/mount_src` |
| Persistence directory needle | `p4_persist` |
| Watched canary basename | `p4_canary.txt` |

The local sink runs only inside the VM on loopback and records the bridge
POST envelopes. The legacy-signature compatibility setting from Amendment 2
does not apply to Phase 4 because Phase 4 has no remote-command input.

## 4. Retention and non-qualification

Every harness run and every custom-corpus repetition retains its raw
daemon/bridge logs, exit status, and cleanup verification. Failed, blocked,
or mismatched units stay recorded as such and are never converted to PASS.
All Phase 4 output is discovery evidence for the frozen rc.9 object and is
**not** qualification of rc.9 or any future rebuilt object. Production remains
**`NOT QUALIFIED`**.
