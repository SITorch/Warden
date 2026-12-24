# WARDEN Sensor Capability Matrix

This matrix records what the current source can **observe or declare**. It is
not a kernel qualification, live test result, or qualification claim.

## 1. Core sensors reused without change

| Sensor | Kernel source | Evidence emitted | Qualification status |
|---|---|---|---|
| Process execution | tracepoint/kprobe path | `Exec` event; shell/staging judgments | Source/test verified; not live-qualified |
| Signal delivery | `security_task_kill` | `Signal` event with delivery class | Source/test verified; not live-qualified |
| Ptrace access | `security_ptrace_access_check` | `Ptrace` event with mode | Source/test verified; not live-qualified |
| Connect | `security_socket_connect` | `Connect` event | Source/test verified; not live-qualified |
| Credential change / attempt | commit_creds path | `Creds`, cred-state, cred-attempt findings | Source/test verified; not live-qualified |
| Module load / BPF load | module and `security_bpf` paths | `ModuleLoad`, `BpfLoad` events | Source/test verified; not live-qualified |
| File rename/unlink/create | inode LSM/kprobe paths | `File` events | Source/test verified; not live-qualified |
| Service artifact create | service-manager path | `Service` event | Source/test verified; not live-qualified |
| Listen | `security_socket_listen` | `Listen` event | Source/test verified; not live-qualified |
| Mount | `sb_mount` path | `Mount` event | Source/test verified; not live-qualified |
| Process lifecycle (`fork`/`exit`) | `tp/sched/sched_process_fork`, `tp/sched/sched_process_exit` | `Fork` / `Exit` lifecycle edges | Source/test verified; not live-qualified |
| In-memory `mprotect` / anon `mmap(RWX)` | `kprobe/security_file_mprotect`, `kprobe/security_mmap_file` | `Mprotect` (`W^X` / anonymous `PROT_EXEC`) event | Source/test verified; observe-only; not live-qualified |
| Guarded-file access | thirty BPF-LSM programs (including optional `inode_rmdir`, `inode_link`, `inode_getattr`, `bpf_map`, `task_alloc`, `sb_pivotroot`, `task_kill`, `bpf`, xattr, `file_ioctl`, `socket_sendmsg`, `netlink_send` and mount/process guards) | `Access` event and verdict | Attachment state reported; enforcement unchanged |

## 2. Per-hook attachment state

| Hook group | State source | Failure/degradation behavior |
|---|---|---|
| BPF-LSM programs | `LsmHookState` per program | Incomplete set rolls back confirmed links; `lsm_hook_attachment` claim is degraded |
| `__inet_stream_connect` start/result | `NetworkHookCoverage::connect_start/connect_result` | Either half may fail; `connect_pair_complete()` is false and the claim is degraded |
| `inet_accept` start/flow | `NetworkHookCoverage::accept_start/accept_flow` | Either half may fail; `accept_pair_complete()` is false and the claim is degraded |
| Net-volume fexit programs | existing `VolumeHooks` | Existing cause-coded skip/UNKNOWN behavior reused; no new engine |
| Live re-attachment | none on current path | Declared `UNKNOWN`; never inferred from a quiet ring |

## 3. Network enrichment pairs

| Pair | Two halves | Why both matter | Current claim |
|---|---|---|---|
| Dial verdict | `warden_on_connect_start`, `warden_on_connect_result` | Entry supplies destination; result supplies outcome. One half alone cannot produce a verified verdict. | Per-half state + `network_hook_attachment` |
| Accepted flow | `warden_on_accept_start`, `warden_on_flow` | Entry stashes child pointer; return reads it. One half alone cannot name an inbound peer. | Per-half state + `network_hook_attachment` |

The ABI tests pin both halves through a whitespace-normalized view of the
optional attach table and require the degrading `attach_one_kprobe` seam. This
preserves the two-half invariant after the Phase 2 refactor.

## 4. Visibility matrix

| Condition | Old behavior risk | Current behavior |
|---|---|---|
| Tamper-shaped event judged benign | Silent, indistinguishable from no event | Observation counted; finding count remains zero |
| Optional probe missing | Whole-agent startup failure or hidden gap | Per-half failure, warning, degraded claim |
| Partial LSM set | Partial enforcement presented as complete | Confirmed links rolled back |
| Ring counters unreadable | Zero loss implied | `RingLoss::unknown`; no zero invented |
| Pipeline stage not instrumented | Zero or clean state implied | `None`/UNKNOWN; never summed as zero |
| Missing start time | Bare pid correlation | Unresolved identity; no cross-event inheritance |

## 5. Boundaries

- No content inspection, payload logging, or credential capture.
- No new detector, correlation engine, or parallel runtime.
- No kernel, live, production, or enforcement qualification.
- No claim that a missing optional probe is safe; it is a declared blind spot.
