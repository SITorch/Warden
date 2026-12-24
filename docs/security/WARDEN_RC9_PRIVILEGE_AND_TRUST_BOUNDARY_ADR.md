# WARDEN rc.9 Privilege, Crypto-Boundary and Modularity Architecture Decision Record

**Status:** accepted for rc.9 engineering; Phase 1a implemented, Phase 1b broker foundation implemented, Phase 1c responder-broker and `ReadProcIdentity` metadata-boundary wiring implemented (core drops `CAP_SYS_PTRACE` and `CAP_KILL` in priv-broker mode), and Phase 2 crypto boundary (`rustls`/`ring`) implemented in the working tree. All are unqualified; the brokers are opt-in and are not the default attach/responder path.
**Audience:** maintainers, security reviewers, packaging/qualification operators.
**Scope:** privilege architecture (`CAP_SYS_ADMIN` and friends), OpenSSL/TLS
boundary, and large-file modularization for the next release candidate.
**Supersedes:** no existing document. `docs/ARCHITECTURE_V2_WORLD_CLASS.md`
remains the historical design narrative.

> **Freeze notice.** rc.8 qualification applies only to the frozen rc.8 artifact
> `034c7517fdcad697bee6bed4d2c3f0c4bf3fce50fb7f3fed00c34eec9f46a10a` and object
> `de280808ef456edf68879add280b96d33849f78a151a89bfdc54ffde556d7932`.
> Source changes described here invalidate any binary rebuilt from this working
> tree. No qualification, production-readiness, or release claim is made for
> such a rebuild; rc.9 evidence must be collected from scratch on the final
> artifact. Historical rc.1–rc.8 evidence never transfers.
>
> The current rebuilt working-tree object is 2,249,120 bytes, SHA-256
> `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
> `c05189a4cf75ef6d`, `bpf/.built-from` source digest
> `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`; 84
> program sections / 90 symbols / 75 logical programs (32 observational
> sensors, 6 `fexit` counters, thirty BPF-LSM hooks, 4 cgroup egress gates,
> 2 `cgroup_skb` wire taps, 1 optional XDP shield; plus 6 cross-kernel ABI
> variants and 9 `fentry` trampolines). It has **not been requalified as a
> whole**: on the current Release Candidate 9 object the five guest-kernel rows
> were separately executed from scratch and all `PASS` (253 PASS / 0 FAIL / 0 BLOCKED each;
> 1,265 PASS / 0 FAIL / 0 BLOCKED total) on Debian 12 `6.1.0-59-amd64`, Debian
> 13 `6.12.122+deb13-amd64`, Rocky Linux 9.9 `5.14.0-741.37.1.el9_9.x86_64`,
> Ubuntu 22.04 `5.15.0-208-generic` and Ubuntu 24.04 `6.8.0-155-generic`,
> with all 30 BPF-LSM hooks attached on every kernel and one explicit `NOT_RUN`
> containment-armed `lsm/socket_create` check per guest not counted as PASS; the
> standalone egress (96/96) and kill-responder (49/49) matrices `PASS` on one
> Debian 12 guest (`evidence/rc9-kernel-matrix-v3/`), bounded to their own
> surfaces; the rebuilt object's `warden_egress_pkt` program passed a
> kernel-7.0 verifier-load diagnostic (`LOAD OK`, not a qualification row); the
> bare-host qualification row `PASS`ed 57 PASS / 0 FAIL / 0 BLOCKED / 0 SKIPPED
> with host config unchanged on host kernel `7.0.0-15-generic`; the clean-host
> installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4 FAIL / 0
> BLOCKED / 0 SKIPPED on four `systemctl reload` checks with post-reboot
> `NOT_RUN` because the armed self-cgroup guard denies systemd's reload helper
> cgroup attach (`status=219/CGROUP`); `evidence/rc9-kernel-matrix-v3/TOTALS.txt`
> records `pass=1524 fail=4 blocked=0`; earlier rc.9 v2 bare-host attempts on
> the superseded rc.9 artifact/object are historical only (see `PRQ_05` §0.5).
> Every remaining unexecuted privileged qualification row on the current
> Release Candidate 9 object is `NOT_RUN`, no
> rc.9 tag, package, published artifact or qualification record is claimed, and
> production remains `NOT QUALIFIED`. The evidence under
> `evidence/rc9-kernel-matrix-v3/` is recorded on the unpublished, unqualified
> rc.9 candidate binary `93456cbe186aa9…` (11,158,400 bytes) and object
> `c050b2e6…`; it does not qualify that candidate as a whole.

## 1. Context and current facts

Warden ships as one long-running Rust daemon that loads and attaches a
CO-RE eBPF object, reads events, evaluates detections, and can act in enforce
mode. Three properties dominate its security review:

1. **Capability breadth.** `systemd/warden.service` grants one process:
   `CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_KILL CAP_SYS_ADMIN CAP_NET_ADMIN`
   in both `AmbientCapabilities` and `CapabilityBoundingSet`.
   `CAP_SYS_ADMIN` is required because `perf_event_open(2)` for tracepoints and
   kprobes is gated on it whenever `kernel.perf_event_paranoid > 1` (default 2,
   lab/deployment hosts 3–4). `CAP_NET_ADMIN` is required for
   `CgroupSockAddr`/`CgroupSkb`/XDP attachment at startup. This combination is
   effectively root-equivalent: `CAP_SYS_ADMIN` permits arbitrary `bpf(2)` and
   `perf_event_open(2)` use, `CAP_SYS_PTRACE` breaks cross-user process
   isolation (the absence of `CAP_DAC_OVERRIDE` blocks root-owned
   `/proc/<pid>/mem`, but not every ptrace-gated operation), and
   `CAP_NET_ADMIN` alters host networking. systemd's seccomp filter blocks
   mount/reboot/kexec/io_uring but is a second fence, not a substitute for
   least privilege.
2. **OpenSSL linkage (removed in the rc.9 working tree).** The frozen rc.8
   binary dynamically linked `libssl.so.3` and `libcrypto.so.3` for optional
   mTLS (`src/tls.rs`) and Ed25519 signature verification (`src/cloud_sync.rs`,
   now `src/crypto.rs`), which contradicted the otherwise small attack surface
   and was visible in every `ldd` / SBOM review. The working tree replaces both
   with `rustls` 0.23.46 and its `ring` 0.17.14 provider behind the same module
   boundaries; a binary rebuilt from this tree has no `libssl`/`libcrypto`
   dynamic linkage (see §4).
3. **Monolithic files.** Before this change `src/detect.rs` was 14,207 lines,
   `src/main.rs` 6,818, `src/cloud_sync.rs` 6,732 and `src/config.rs` 6,319.
   Large fractions were inline tests (5,527 lines in `detect.rs` alone) and
   `main.rs` held a 3,700-line `run()` function. Reviewers and automated
   static analysis flag this even when the code is correct.

### 1.1 Trust boundary and untrusted inputs

| Input | Reaches | Trust |
| --- | --- | --- |
| `/etc/warden/warden.toml` | config loader, SIGHUP reload | Local, root-owned, still parsed defensively |
| eBPF ring records (comm, paths, argv, network metadata) | `events`, `detect`, `procscan` | Attacker-influenced: any local process can set `comm`, paths, DNS names, packet payloads |
| Cloud HTTP/SSE responses, remote commands | `bridge`, `deliver`, `cloud_sync` | Remote, authenticated only after parsing framing/signature envelopes |
| Bridge spool / state files | `deliver`, `cloud_sync` | Local, potentially corrupt or attacker-written if host is partly compromised |
| Operator CLI flags / environment | `main` | Local invocation; not a long-running privilege path |

The long-running daemon therefore parses attacker-influenced data continuously.
Every capability it still holds at that point is reachable by a memory-safety or
logic exploit in a parser or protocol handler.

## 2. Decision summary

| Area | Decision | Priority | Timing |
| --- | --- | --- | --- |
| Capabilities | Split setup-only capabilities out of the event loop immediately (Phase 1a); then move all kernel-loading and attach authority into a fixed-protocol privileged broker (`warden-bpf`) while the core runs with no ambient capabilities except the narrow runtime set, and later none (Phase 1b/1c) | Highest | Phase 1a in this change; 1b/1c next |
| Cryptography | Do **not** write custom TLS or signature primitives. Replace the OpenSSL backend with audited, pinned Rust crates (`rustls` + `ring`) behind the existing `crypto`/`tls` module boundaries; eliminate `libssl`/`libcrypto` from the daemon's dynamic linkage | High | Phase 2 implemented in working tree; SBOM and requalification pending |
| Modularity | Mechanical, behaviour-preserving extraction of tests and cohesive submodules; no API or wire changes in the same commit as a move | Medium | Started in this change; continues alongside Phase 1b |
| Qualification | Freeze rc.8; rebuild and requalify rc.9 from scratch on the final artifact, including the derived kernel matrix, clean-host installer, bare-host row, egress/kill matrices and 24 h soak | Mandatory | Phase 4 |

Impact ordering is deliberate: capability confinement changes the blast radius
of every other bug and is the item reviewers weigh most; the crypto backend is
the second-most visible dependency finding; file layout is valuable but
mechanical and must follow the process seams so the code is not split twice.

## 3. Target privilege architecture

### 3.1 Roles

```
                 +-------------------------------------------+
                 | warden-bpf (broker, tiny, no network)     |
                 | CAP_BPF CAP_PERFMON CAP_SYS_ADMIN         |
                 | owns: object bytes (sha256 pinned),       |
                 |       BPF load, all attach/detach,        |
                 |       tracefs/perf setup, map creation    |
                 +---------------------+---------------------+
                                       | AF_UNIX SOCK_SEQPACKET
                                       | SO_PEERCRED + FD passing
                                       | fixed verbs only
                 +---------------------v---------------------+
                 | warden-core (uid warden, no network caps) |
                 | CAP_BPF CAP_SYS_PTRACE CAP_KILL in 1b,    |
                 | none after 1c                             |
                 | parses all untrusted input, policy,       |
                 | detections, cloud, responder logic        |
                 +---------------------+---------------------+
                                       | fixed verbs + pidfd/FD
                 +---------------------v---------------------+
                 | warden-priv (optional, Phase 1c)          |
                 | CAP_SYS_PTRACE CAP_KILL only, no network  |
                 | scoped proc reads and signal delivery     |
                 +-------------------------------------------+

                 +-------------------------------------------+
                 | warden-net (optional, Phase 1b)           |
                 | CAP_NET_ADMIN only; XDP/cgroup attach     |
                 | through broker-provided programs; no      |
                 | config or network-input parsing           |
                 +-------------------------------------------+
```

`warden-bpf` and `warden-core` can initially be two systemd units from the same
binary (`warden --broker` / normal mode) or two binaries; packaging may start
with one binary and split executables later. The security property is the
process/UID/capability/seccomp boundary, not the filename.

### 3.2 Capability matrix

| Capability | Today | Phase 1a (implemented now) | Phase 1b target | Phase 1c target |
| --- | --- | --- | --- | --- |
| `CAP_SYS_ADMIN` | core, lifetime | dropped after attach | broker only during setup; dropped or retained only while owning attach lifecycle | broker only |
| `CAP_PERFMON` | core, lifetime | dropped after attach | broker only during attach | broker only |
| `CAP_NET_ADMIN` | core, lifetime | dropped after attach | `warden-net` during attach; dropped after | `warden-net` during attach; dropped after |
| `CAP_BPF` | core, lifetime | retained (periodic kernel reconciliation uses `BPF_*_GET_NEXT_ID`) | broker for load; core may retain only if reconciliation RPC is not yet moved | broker only; reconciliation via broker |
| `CAP_SYS_PTRACE` | core, lifetime | retained (cross-user `/proc/<pid>` enrichment) | retained in core | `warden-priv` only; core gets scoped metadata via `ReadProcIdentity` and drops the capability (implemented for opt-in priv-broker mode) |
| `CAP_KILL` | core, lifetime | retained (pidfd `SIGKILL`/`SIGSTOP`) | retained in core | `warden-priv` only; pidfd-based scoped requests |
| ambient set | 6 bits, lifetime | cleared | empty for core | empty for core |

Kernel portability note: Linux 6.9+ BPF tokens can delegate a subset of BPF
operations to an unprivileged process. The qualification matrix includes 5.14,
6.1, 6.8 and 6.12, so the broker pattern is the portable baseline; BPF tokens
can be an optimisation for 6.9+ later, not a dependency.

### 3.3 Phase 1a — post-attach capability drop (implemented)

`src/privilege.rs` runs on the main thread immediately after
`Loaded::attach_v4(...)` returns and before any worker thread is spawned or any
untrusted input is processed. It:

1. reads the current capability sets with `capget(2)` (v3 ABI),
2. intersects permitted/effective with `{CAP_KILL, CAP_SYS_PTRACE, CAP_BPF}`
   (monotone: never adds a capability),
3. clears the ambient set with `prctl(PR_CAP_AMBIENT_CLEAR_ALL)`,
4. applies the narrowed sets with `capset(2)`, setting inheritable to empty,
5. re-reads `capget(2)` and `/proc/self/status:CapAmb` and **fails closed**
   unless every capability outside the retained mask is gone and ambient is 0.

Retained capabilities and why each is still required:

- `CAP_BPF`: `loader::KernelBpfInspection` enumerates programs, links and maps
  (`BPF_*_GET_NEXT_ID`) for the periodic drift reconciliation. Map reads/writes
  and ring-buffer consumption use already-open descriptors and need no cap.
- `CAP_SYS_PTRACE`: cross-user `/proc/<pid>/exe` and related enrichment. The
  service deliberately has no `CAP_DAC_OVERRIDE`; root-owned `/proc/<pid>/mem`
  remains blocked by DAC.
- `CAP_KILL`: enforce-mode pidfd signal delivery.

In priv-broker mode (`--priv-socket`), `drop_capabilities_for_priv_broker()`
intersects with `{CAP_BPF}` only: `CAP_KILL` and `CAP_SYS_PTRACE` are added to
the dropped set because signal delivery and cross-user process metadata are
delegated to `warden-priv` through the `ReadProcIdentity` boundary.

Dropped capabilities: `CAP_SYS_ADMIN`, `CAP_PERFMON`, `CAP_NET_ADMIN`.
SIGHUP reloads already cannot attach new hooks or move cgroup/XDP attachments
(attachment is a load-time fact; the runbook documents restart), so no reload
path needs the dropped bits. Failure to drop is fatal to startup rather than a
warning.

**Residual risk after Phase 1a (explicit):** the loader still runs in the same
process during startup, so a compromise during initial configuration/object
load still sees all six capabilities; and `CAP_BPF`, `CAP_SYS_PTRACE`,
`CAP_KILL` remain for the lifetime. The 32-bit `CAP_BPF`+(retained) set cannot
load and attach new tracing/kprobe programs or alter network interfaces, but it
is still broader than the Phase 1b/1c target. Phase 1a closes the common
post-startup compromise path (network/cloud/event parsers) without waiting for
the full broker refactor.

Operational note: capability verification is per-thread; the call site is
before all thread spawns (`cloud_sync`, posture worker, etc.). Unit tests that
spawn worker threads after `run()` are unaffected. `--check`, `--doctor`,
`--health`, `--version` never call the drop and never take capabilities.

### 3.4 Phase 1b — privileged `warden-bpf` broker

Requirements:

1. **Object integrity.** The broker embeds the same `include_bytes!` object as
   the core and refuses to load anything whose length/FNV/SHA-256 differ from
   compile-time constants. No object bytes, paths, or program names are accepted
   from the core.
2. **Fixed attach manifest.** Broker code names the exact programs/hook pairs
   from `loader.rs` (`LSM_PROGRAMS`, tracepoint/kprobe/fentry/fexit tables,
   cgroup and XDP programs). Unknown program names are rejected; no generic
   "attach arbitrary program" opcode exists.
3. **Bounded target validation.** Startup attach requests from the core may
   carry a cgroup directory or interface name only. The broker re-validates:
   cgroup path is under `/sys/fs/cgroup`, opened with `O_PATH|O_NOFOLLOW` with
   trusted ownership; interface name matches the kernel `IFNAMSIZ` charset and
   exists; only manifest-listed programs may target them.
4. **FD handoff.** After load/attach, the broker passes exactly the map and
   ring-buffer descriptors the core needs over `AF_UNIX SOCK_SEQPACKET`
   (`SCM_RIGHTS`), then stays alive owning program/link descriptors (or pins
   links in bpffs owned by the broker UID) and serves status/shutdown only.
   There is no verb that re-attaches, detaches, loads code, writes tracefs,
   signals a process, or opens a core-supplied path.
5. **Peer authentication.** Socket is `0600` owned by the broker UID/root or a
   dedicated group; broker verifies `SO_PEERCRED` uid/gid equals the core
   unit's account and rejects other peers. Protocol version and message length
   are fixed; malformed/oversized messages close the connection.
6. **No network, no parsers.** Broker unit has `RestrictAddressFamilies=AF_UNIX`,
   no TCP/UDP, no config TOML parsing, no cloud/event code, own seccomp
   allowing only `bpf`, `perf_event_open`, `read/openat` on tracefs/bpffs,
   `capget/capset/prctl`, IPC. `MemoryDenyWriteExecute`, `NoNewPrivileges`,
   `ProtectSystem=strict`, `ProtectKernelTunables=false` only if tracefs writes
   are required (prefer broker does not mount/remount tracefs; accept the
   existing group grant or a broker-only tracefs helper).
7. **Failure semantics.** If the broker dies, the core must report degraded
   coverage and fail closed for enforcement claims, not silently continue
   claiming full protection. systemd `PartOf=`/`BindsTo=` and deadman alerting
   cover lifecycle.
8. **Map authority.** Core can write policy/decision maps whose descriptors it
   received. The privilege review must confirm no BPF helper turns map data into
   kernel memory access outside verifier bounds and that no privileged helper
   action (e.g. arbitrary file write) is driven by map data. This is a
   map-schema/BPF-code review item in Phase 1b acceptance.

#### 3.4.1 Implemented broker foundation (working tree, unqualified)

The protocol, session server, core-side client and loader reconstruction are in
the working tree and covered by unit tests with fake backends; no privileged
live attach has been run and the default `warden.service` still loads locally.
The broker transport is opt-in through `--broker` (server) and
`--broker-socket PATH` (core).

| Piece | Location | Behaviour |
| --- | --- | --- |
| Protocol, framing, manifest pins | `src/broker.rs` | 64 KiB payload cap, fixed 16-byte header, `SOCK_SEQPACKET` + `SCM_RIGHTS` (descriptor count cap), compile-time pinned object manifest (length/FNV-1a/SHA-256), `AttachSpec` validation (absolute cgroup paths under `/sys/fs/cgroup`, no `.`/`..`/NUL, bounded lists, interface name validation, unknown flags/versions rejected) |
| Session server/client | `src/broker/session.rs` | `Hello` returns the pinned manifest; `Attach` performs one fixed load, hands off duplicated map descriptors, rejects duplicate attach; `Status` and `Shutdown` only; request-direction descriptors, malformed frames and wrong message kinds fail closed; server authenticates core via `SO_PEERCRED` uid/gid and keeps accepting after rejecting an unauthorized peer; client authenticates broker uid/gid (default `0:0`) and compares the manifest before attaching; a fatal capability-drop failure is recorded by the backend and closes the session, rejecting any further attach |
| Attach metadata codec | `src/broker/metadata.rs` | Bounded wire codec for the exact `Loaded` attach facts the core needs (hook states, egress/XDP state, BpfSnapshot, map presence mask); tags distinguish absent from empty strings; strings/counts bounded and trailing bytes rejected |
| Loader reconstruction | `src/loader.rs`, `src/loader/broker_fds.rs`, `src/loader/inspection.rs` | `MapFdBundle`/`FdCursor` enforce mask order and reject missing/trailing descriptors; `Loaded::from_broker` verifies mask and LSM consistency, requires all 19 required map slots, reconstructs map handles from passed descriptors (non-BPF descriptors fail cleanly), and keeps the broker connection alive |
| Listener policy | `src/broker.rs` | Socket mode restricted to `0600` (default, same-account core) or `0660` (dedicated shared group) with optional explicit `--broker-socket-gid`; world-accessible modes are refused before bind; zero-length datagrams carrying descriptors are rejected; socket removed on broker exit |
| Broker capability drop | `src/broker/session.rs` | After a successful attach the broker calls `drop_setup_capabilities()` and fails closed; a failed verification latches a fatal backend state that closes the session and refuses a second attach; the core still calls it after broker attach as a verified no-op/defence in depth |
| Liveness | `src/loader.rs`, `src/main.rs`, `src/telemetry.rs` | `Loaded::broker_alive()` peeks the retained seqpacket connection; closed peer or unsolicited pending data is treated as dead, and the periodic refresh tick logs a loud VOID/degraded error once per transition via a `broker_loss_reported` latch. The same latch emits one sealed `endpoint:self_degraded` finding (`signal=broker_link_lost`, `protection_claim=void`, no kill intent) to the deliverer and SIEM so platform telemetry cannot read a dead broker as a quiet host. `--health` remains cap-less `/proc`-only and does not read the in-memory latch |

Broker unit tests in `src/broker/tests.rs` (33 tests) cover framing bounds,
manifest pins, `AttachSpec` validation, descriptor count/order, peer credential
checks, listener modes, zero-length descriptor frames, unauthorized-peer
continuation, duplicate attach, fatal backend closure and default `0600`
listener creation. Loader tests (35 tests) cover `FdCursor` and
`Loaded::from_broker` consistency checks.

Packaging status: `systemd/warden-bpf.service` and the opt-in
`systemd/warden-broker.conf.example` drop-in are shipped, and
`scripts/install_wizard.sh` installs the broker unit (not enabled) and writes
`/etc/warden/broker-ids.env` from the `warden` account's numeric UID/GID when
installing as root. The default `warden.service` and `systemctl enable --now
warden.service` path remain local attach; the broker unit fails loudly at CLI
parsing if the environment file is missing.

CLI contract (all validated and tested in `src/main_tests.rs`):

- Broker: `warden --broker --broker-socket PATH --broker-core-uid UID
  --broker-core-gid GID [--broker-socket-mode 0600|0660]
  [--broker-socket-gid GID]`. It reads no config file and refuses
  `--config`, `--check`, `--doctor`, `--health`, `--json`, `--strict`,
  `--version`, `--explain`, `--socket-snapshot`, `--replay-quarantine` and
  config-engine modes.
- Core: `warden [--config PATH] --broker-socket PATH [--broker-uid UID]
  [--broker-gid GID]`. The peer defaults to `0:0`; broker-only flags are
  refused without `--broker`, and core-side peer flags require `--broker-socket`.

Still required before Phase 1b is complete:

- Activating the `systemd/warden-bpf.service` and core drop-in split in
  packaging and passing live qualification on the full kernel matrix; the
  default `warden.service` stays on local attach until then. The units are
  shipped as opt-in files with numeric UID/GID values supplied by an
  installer-generated `/etc/warden/broker-ids.env` (resolved from the
  `warden` account at install time); no unit is enabled by default.
- Planned unit boundary (shipped as opt-in files, not active by default):
  `warden-bpf.service` runs `warden --broker --broker-socket
  /run/warden-bpf/bpf.sock --broker-core-uid UID --broker-core-gid GID
  --broker-socket-mode 0660 --broker-socket-gid GID` as root with only
  `CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_NET_ADMIN`,
  `RestrictAddressFamilies=AF_UNIX`, `NoNewPrivileges=true`, strict filesystem
  protection and no network/TCP; the core drop-in
  (`warden-broker.conf.example`) adds `--broker-socket
  /run/warden-bpf/bpf.sock`, `BindsTo=` and `After=warden-bpf.service`, and
  relies on the default broker peer `0:0`. Because the broker CLI
  authenticates exact numeric UID/GID values, packaging resolves the `warden`
  account IDs into `/etc/warden/broker-ids.env`; installing the broker unit
  without that file makes the broker fail loudly at argument parsing.
- Real root/VM attach and negative tests (unprivileged core cannot call `bpf`,
  `perf_event_open`, `mount`, `ptrace` root, write tracefs or open
  `/proc/kcore`; non-peer uid rejected; broker death triggers explicit
  degraded/fail-closed enforcement status).
- Expose broker loss to `--health`/status without violating its cap-less
  `/proc`-only contract (the sealed finding covers platform telemetry; the
  local command still cannot see the in-memory latch), and confirm the
  `CAP_BPF`-for-reconciliation vs. broker-only RPC split.
- Map authority review (item 8) and tracefs packaging evaluation.
- Remaining loader seam extraction: `src/loader.rs` is reduced from 5,280 to
  829 lines, with `src/loader/attach.rs` (1,446), `src/loader/broker_attach.rs`
  (354), `src/loader/inspection.rs` (928), `src/loader/control.rs` (854),
  `src/loader/guard_sync.rs` (471), `src/loader/cgroup.rs` (194),
  `src/loader/broker_fds.rs` (170), `src/loader/perf_gate.rs` (98) and
  `src/loader/object.rs` (38) extracted.
  The broker backend, metadata reconstruction and map handoff are now in
  separate files; remaining seams are the map/status accessors, stash-map
  reaper and stale-guard retention helper in `src/loader.rs`.

### 3.5 Phase 1c — scoped responder broker

After Phase 1b the core still holds `CAP_SYS_PTRACE` and `CAP_KILL`. Move them
to `warden-priv` behind:

- `SignalTarget { pidfd, sig ∈ {SIGKILL, SIGSTOP, SIGCONT} }`: broker verifies
  the pidfd refers to a live process whose recorded identity (starttime/boot id)
  matches a kernel-derived finding token issued by the broker/core handshake,
  then calls `pidfd_send_signal`. No raw PID signal verb.
- `ReadProcIdentity { pid }`: returns only the fields enrichment needs
  (exe, cgroup, uid, comm, cmdline bounds), encoded with length limits; no
  arbitrary `/proc/<pid>/mem`, environ, or fd access.
- No network, no config parsing, no shell.

#### 3.5.1 Implemented responder-broker foundation and opt-in wiring (working tree, unqualified)

| Piece | Location | Behaviour |
| --- | --- | --- |
| Protocol and codec | `src/priv_broker.rs` (`WDNPRV01`) | Separate protocol magic from the attach broker, 24-byte header, 16 KiB payload cap, `SOCK_SEQPACKET` + `SCM_RIGHTS` (at most one descriptor), message kinds `SignalTarget`, `ReadProcIdentity`, `Shutdown`, `Response`. Wire signals are exactly `Kill=1`, `Stop=2`, `Continue=3`; raw Linux signal numbers, unknown kinds, bad magic/version, reserved flags, length mismatch, trailing bytes, descriptor-count violations and oversized payloads are rejected. `ProcessToken` is `(pid, starttime, boot_id)`; identity records carry bounded `comm` (256 B), `exe` (512 B), `cgroup` (512 B) and `cmdline` (4 KiB) fields with bounded counts and UTF-8 validation |
| Real backend | `src/priv_broker.rs` (`RealPrivBackend`) | Refuses PID ≤ 1, broker self and kernel threads; resolves the received pidfd via `/proc/self/fd/<fd>` and `fdinfo` `Pid:`; re-reads live `/proc/<pid>/stat` starttime and boot id, rechecks the pidfd target, and only then calls `pidfd_send_signal`. `ReadProcIdentity` rechecks stat identity before returning bounded fields; no mem/environ/fd verb exists |
| Listener and client | `src/priv_broker.rs` | Listener restricts socket modes to `0600`/`0660` (world modes refused), authenticates `SO_PEERCRED` uid/gid, keeps accepting after rejecting an unauthorized peer, serves short-lived authenticated sessions across repeated core requests, and exits on an explicit `Shutdown` frame. `PrivBrokerClient` authenticates the broker peer uid/gid (default `0:0`) and sends one stateless request per call. Added to the release-security `unsafe` allowlist for descriptor-passing/pidfd syscalls only |
| Responder path | `src/respond.rs` | `Responder` holds `Option<PrivBrokerClient>`; with a broker configured, `act_with_protect` routes `SIGKILL`/`SIGSTOP` through `SignalTarget` with a live kernel identity token. No local `kill(2)`/pidfd fallback: missing live starttime/boot id or broker refusal returns `Action::Failed`/`NotApplied`. SIGHUP reload and posture rebuild preserve the client |
| Remote-control/containment path | `src/remote_control.rs`, `src/main.rs` | `execute_kill_process` and `sever_interactive_sessions` accept the optional `PrivBrokerClient` and use the same fail-closed broker-routed signal path; local `signal_pid_anchored` remains only for the no-broker default. Unsupported signals (e.g. `SIGTERM`) fail closed through the broker |
| Process metadata boundary | `src/proc_reader.rs`, `src/detect.rs`, `src/procscan.rs`, `src/respond.rs`, `src/remote_control.rs`, `src/main.rs` | `ProcReader` selects direct `/proc` (local default) or bounded `ReadProcIdentity` requests through `warden-priv`, validating record pid and current boot id. Detector enrichment (`resolve_event_start`, `read_actor`, `enrich_metadata`, `resolve_process_for_pid`, `target_is_protected`), protection resolution (`resolve_protected_with`), live protection checks and freeze verification use the reader. Brokered reads never fall back to direct `/proc`; broker failure yields the distinct `ProcIdentity::Unavailable` (never `Gone`/exited) and an `unavailable` metadata flag. Live protection checks treat an unavailable broker as protected/unknown (fail closed). Paths the broker does not expose (`fd`, `environ`, `ns`) degrade to their existing honest unavailable outcomes instead of ptrace |
| Capability reduction | `src/privilege.rs` | `drop_capabilities_for_priv_broker()` drops setup-only capabilities plus `CAP_KILL` and `CAP_SYS_PTRACE` when `--priv-socket` is configured, clears ambient and verifies via `capget(2)` that forbidden bits are gone; only `CAP_BPF` remains in effective/permitted |
| CLI | `src/main.rs`, `src/main_tests.rs` | Server: `warden --priv-broker --priv-socket PATH --priv-core-uid UID --priv-core-gid GID [--priv-socket-mode 0600|0660] [--priv-socket-gid GID]`. Core: `--priv-socket PATH [--priv-uid UID] [--priv-gid GID]`. Same standalone-daemon rules as `--broker` (no config, no print/config-engine/`--strict`/`--json`); core-side and broker-side flags are separated; `--priv-broker` cannot combine with `--broker` and a core may configure both broker sockets |
| Packaging | `systemd/warden-priv.service`, `systemd/warden-priv.conf.example`, `scripts/install_wizard.sh` | Opt-in unit installed (not enabled) as `User=warden Group=warden` with only `CAP_KILL CAP_SYS_PTRACE`, `RestrictAddressFamilies=AF_UNIX`, `SystemCallFilter=@system-service pidfd_open pidfd_send_signal`, strict filesystem/tmp/device hardening, `EnvironmentFile=/etc/warden/broker-ids.env`, socket mode `0600` and `RuntimeDirectory=warden-priv`. Drop-in adds `--priv-socket` and `BindsTo=`/`Wants=`/`After=warden-priv.service` with core peer IDs from the env file. Installer installs the unit without enabling it and uninstall removes it |

Unit coverage in the working tree: `src/priv_broker/tests.rs` has 17 tests
(framing negatives, raw signal rejection, boot-id/token capture, pid reuse and
boot mismatch, identity bounds/UTF-8, hostile `/proc/<pid>/stat`, real
`Stop`/`Continue`/`Kill` via pidfd, pidfd resolution, malformed/extra-descriptor
sessions, full session roundtrip, listener roundtrip with repeated connections,
world-mode refusal, and client FD-passing kill through the listener); responder
tests route a real enforce kill through the broker and prove missing-broker and
peer-mismatch cases fail closed without a local kill; remote-control tests do
the same for `execute_kill_process`; `src/proc_reader.rs` adds 4 tests for
local/brokered reads, unavailable-without-fallback and record validation;
`src/procscan.rs` adds 3 brokered identity/resolution/live-protection tests;
`src/detect/tests.rs` adds a brokered-enrichment and no-fallback test; CLI
parser tests cover positive and negative `--priv-*` combinations;
`tests/rc9_broker_units.rs` has 7 tests including priv unit
caps/syscalls/socket mode and installer opt-in checks. Source-scan allowlists
include `src/priv_broker.rs` for descriptor/pidfd syscalls only.

Still required before Phase 1c is complete:

- Live qualification on the final artifact: privileged VM/systemd row with
  `warden-priv.service` + drop-in active, negative tests showing a compromised
  core cannot signal an arbitrary root PID outside the broker token checks or
  read `/proc/<pid>/mem`/environ/fd tables, broker-unavailable fail-closed
  behavior, repeated pidfd reuse/starttime race cases, and PASS kill-responder
  live and edge matrices. Combined `warden-bpf` + `warden-priv` deployment
  needs a single combined core drop-in because each example clears `ExecStart`.
- rc.9 artifact rebuild, SBOM/evidence regeneration and full qualification;
  rc.8 remains frozen and `NOT QUALIFIED`.

## 4. Cryptography and OpenSSL boundary

### 4.1 Rejected alternative: bespoke crypto

Implementing a custom TLS record layer or signature primitive is rejected.
Reviewers correctly treat hand-written cryptography as a vulnerability, not a
hardening feature, and the maintenance burden of CVE response is unbounded.
"Independent of OpenSSL" must mean *independent implementation built from
audited, pinned sources or moved out of the privileged process*, not
home-grown primitives.

### 4.2 Implemented in the working tree (Phase 2b)

1. All cryptographic calls stay behind two modules:
   - `src/crypto.rs` — Ed25519 verification (`verify_ed25519_hex`) via
     `ring::signature::ED25519`; no `unsafe`, no FFI. The module was extracted
     from `src/cloud_sync.rs`, and both are now outside the release-security
     `unsafe` allowlist.
   - `src/tls.rs` — optional direct mTLS transport via `rustls` 0.23.46 with
     the `ring` provider: client certificate/key from explicit files, custom
     root store populated only from the configured CA file, TLS 1.3/1.2, and
     per-connection destination verification through the rustls `ServerName`
     (DNS SANs plus SNI for names, iPAddress SANs with no SNI for literals).
     The validated private-key PEM bytes are zeroized after parsing; the single
     allowlisted `unsafe` in `src/tls.rs` is the volatile zeroization loop.
2. Pinned dependencies: direct
   `ring = "=0.17.14"` and
   `rustls = { version = "=0.23.46", default-features = false, features = ["ring", "std", "tls12"] }`.
   `Cargo.lock` pins the transitive graph, including `rustls-pki-types 1.15.1`,
   `rustls-webpki 0.103.16`, `zeroize 1.9.0`, `cc 1.4.7`,
   `find-msvc-tools 0.1.13`, `shlex 2.0.1`, `subtle 2.6.1`,
   `untrusted 0.9.0` and `getrandom 0.2.17`. `ed25519-dalek` was not present in
   the available registry/source cache; `ring` supplies both Ed25519
   verification and the TLS provider, so one audited crypto library covers
   both call sites instead of adding a second backend. The crates were fetched
   into the local Cargo registry cache; vendoring their sources into the
   repository remains an open supply-chain decision (§8).
3. The previously preferred Phase 2a split (move TLS termination out of the
   daemon into a local proxy) is no longer required for removing OpenSSL
   linkage, because direct mTLS now runs in-process through `rustls`. It
   remains a deployment option, not an rc.9 dependency.
4. Verification on the working tree: `cargo test --lib tls::` (15 tests:
   trusted CA with matching DNS/IPv4/IPv6 SANs, wrong DNS SAN, mismatched IP
   SAN, untrusted CA, expired certificate, wrong client key, world-readable
   key, missing material, failed handshake with no cleartext downgrade, clean
   EOF, and concurrent connection isolation) and `cargo test --lib cloud_sync::`
   (29 tests, including the RFC 8032 Ed25519 vector) pass. `ldd` and
   `readelf -d` on the rebuilt debug binary show only `libgcc_s.so.1`,
   `libm.so.6`, `libc.so.6` and the dynamic loader — no `libssl`/`libcrypto`
   entries. The OpenSSL CLI is still used by tests to generate certificates
   and keys and as the test TLS server; it is not linked into the daemon.
5. Acceptance for "OpenSSL removed from the privileged daemon" is satisfied
   only on the final rc.9 artifact: `ldd`/`readelf -d` show no
   `libssl`/`libcrypto`; all signature/TLS negative suites pass; the SBOM and
   evidence manifest are regenerated for the new dependency graph and the
   binary, and the release-security and SBOM identity gates pass. The current
   `docs/release/warden_beta2.spdx.json` includes the pinned `rustls`/`ring`
   Cargo.lock graph and records the unpublished, unqualified rc.9 candidate
   binary (`target/release/warden`, 11,158,400 bytes, SHA-256
   `93456cbe186aa904cb8e4177ff5f2efae9b4fe73c9e1dc51ba9feeee27ed46b4`, max `GLIBC_2.34`, no `libssl`/`libcrypto` linkage) plus its two
   native libraries (`libc.so.6`, `libm.so.6`) — 97 packages, 96
   relationships; `check_sbom_identity.py --scope source` and full-scope
   artifact mapping pass. This describes an unpublished, unqualified source
   candidate and does not create a release or qualification claim.

## 5. Modularization

### 5.1 Completed in this change (behaviour-preserving)

| File | Before | After | Notes |
| --- | --- | --- | --- |
| `src/detect.rs` | 14,207 lines | 4,085 lines | tests → `src/detect/tests.rs` (5,557 lines, `#![cfg(test)]`); cohesive judge families → `src/detect/{coverage,exec,connect,creds,file,services,bpf,mount,access}.rs` |
| `src/cloud_sync.rs` | 6,732 lines | 4,918 lines | tests → `src/cloud_sync/tests.rs`; Ed25519 FFI → `src/crypto.rs` |
| `src/config.rs` | 6,319 lines | 4,217 lines | tests → `src/config/tests.rs` |
| `src/tls.rs` | 1,485 lines | 291 lines | tests → `src/tls/tests.rs` (717 lines); OpenSSL FFI replaced by `rustls` in rc.9 working tree |
| `src/crypto.rs` | (inside `cloud_sync.rs`) | 61 lines | Ed25519 verification extracted, then moved from OpenSSL FFI to `ring`; no `unsafe` |
| `src/main.rs` | 6,818 lines | 6,485 lines | tests → `src/main_tests.rs`; rc.9 broker CLI/attach wiring added later |
| `src/loader.rs` | 5,280 lines | 829 lines | `src/loader/{attach.rs,broker_attach.rs,broker_fds.rs,inspection.rs,cgroup.rs,control.rs,guard_sync.rs,perf_gate.rs,object.rs}` extracted; tests → `src/loader/tests.rs` (937 lines) |

rc.9 broker work also added `src/broker.rs` (1,164 lines, protocol and
listener), `src/broker/session.rs` (530 lines), `src/broker/metadata.rs` (530
lines) and `src/broker/tests.rs` (1,367 lines, test-only).

rc.9 Phase 1c added `src/priv_broker.rs` (1,713 lines, protocol, real backend,
listener and client), `src/priv_broker/tests.rs` (912 lines, test-only),
`src/proc_reader.rs` (299 lines, local/brokered process metadata boundary),
`systemd/warden-priv.service` (86 lines) and
`systemd/warden-priv.conf.example` (52 lines). `src/privilege.rs` grew from
its Phase 1a shape to 467 lines with the priv-broker capability-drop variant
and mask tests (only `CAP_BPF` retained in priv-broker mode).

`src/loader.rs` remaining children: `attach.rs` 1,446, `inspection.rs` 928,
`control.rs` 854, `guard_sync.rs` 471, `broker_attach.rs` 354, `cgroup.rs` 194,
`broker_fds.rs` 170, `perf_gate.rs` 98, `object.rs` 38; root drops from 5,280
to 829 lines. The rc.9 crypto rewrite is the only intentional
dependency/implementation change here; the protocol and TLS behavioural
contract is unchanged.

The file and test moves are mechanical: no logic, wire format, config key, or
public CLI change. Methods moved to child modules are called from the parent
via `pub(super) fn`; child modules use `use super::*;` and remain private to
the `detect` module except for the unchanged public API. The release security
gate now treats files beginning with `#![cfg(test)]` as test-only; the `unsafe`
allowlist drops `src/cloud_sync.rs` and `src/crypto.rs`, keeps `src/tls.rs`
for volatile zeroization only, and adds `src/privilege.rs`,
`src/loader/cgroup.rs`, `src/loader/inspection.rs`,
`src/loader/broker_fds.rs` and `src/priv_broker.rs` for the moved/broker code
(the loader file carries the descriptor-duplication `fcntl` wrapper; the priv
broker carries descriptor passing and pidfd syscalls).

### 5.2 Next seams

- `src/cloud_sync.rs`: split protocol/HTTP framing, signed-envelope
  verification, key rotation state, control-plane receiver, and spool/ACK.
- `src/loader.rs`: the attach method group, broker FD handoff constants and
  helpers, object/manifest constants, perf gate, cgroup identity,
  reconciliation snapshot, runtime control setters and guard-map sync are
  extracted; remaining seams are the map/status accessors, stash-map reaper
  and stale-guard retention helper. This keeps the broker path reviewable in
  isolation rather than inside a 2,700-line file.
- `src/main.rs`: extract CLI/args parsing, startup preflight, event loop,
  SIGHUP reload, and shutdown paths from the monolithic `run()`.
- `src/config.rs`: schema types vs validation vs migration vs profile
  generation.
- `src/detect.rs`: remaining judge groups (`judge_module`, `judge_signal`,
  credential state helpers) after the first extraction; keep `judge()` as a
  thin dispatcher.

Rules: one move per logical commit/PR; `cargo test` count and names unchanged
except intentional additions; no visibility widening beyond `pub(super)` unless
a module boundary requires a documented API; no behaviour change mixed with a
move.

## 6. Phased delivery and acceptance gates

| Phase | Deliverable | Primary acceptance evidence |
| --- | --- | --- |
| 0 | This ADR and threat model | Document reviewed; rc.8 freeze notice present |
| 1a | Post-attach capability drop | Unit tests in `src/privilege.rs`; privileged VM run shows startup log `privilege: dropped setup-only capabilities [CAP_NET_ADMIN, CAP_SYS_ADMIN, CAP_PERFMON]...` and `/proc/<pid>/status` for the running daemon has `CapEff/CapPrm/CapAmb` without those bits; SIGHUP reload still works; restart re-attaches |
| 1b | `warden-bpf` broker + unit | Negative tests: a test harness in the core UID cannot call `bpf`, `perf_event_open`, `mount`, `ptrace` root, write tracefs or open `/proc/kcore`; broker rejects unknown verbs/paths/program names, non-peer uid, oversized frames; killing broker yields explicit degraded state, no false "fully protected" claim; full guest kernel matrix attach still PASS; clean-host systemd row PASS |
| 1c | `warden-priv` responder broker | Compromised core cannot signal arbitrary root PID or read root `/proc/<pid>/mem`; repeated identity-race tests (pidfd reuse, starttime mismatch) fail closed; kill-responder live and edge matrices PASS on final artifact |
| 2a/2b | TLS out of daemon / audited crypto backend | Working tree implemented via `rustls`/`ring`: `ldd`/`readelf -d` show no `libssl`/`libcrypto` on the rebuilt binary; TLS (15) and cloud-sync (29) suites pass incl. RFC 8032 vector and negative matrix. Remaining before acceptance: rebuild final rc.9 artifact, regenerate SBOM/evidence manifest/CI digest, pass release-security and SBOM identity gates, no custom primitive in diff |
| 3 | Remaining file seams | Each extraction compiles with unchanged test count; review diff shows moves only |
| 4 | Full rc.9 qualification | Rebuild on final tree; object hashes recorded; five-guest matrix, standalone egress and kill matrices, containment, remote actions, Phase 2, cloud (if authorized), E-09, clean-host installer/operator, bare-host row, 24 h soak; ledger/evidence/SBOM/version gates green; production qualified only by recorded evidence |

## 7. Qualification and release consequences

- rc.8 evidence stays frozen to the rc.8 artifact/object. This ADR and Phase 1a
  do not retroactively change rc.8 status; rc.8 remains `NOT QUALIFIED` with the
  recorded `NOT_RUN` rows, while its five guest-kernel rows passed (253/0/0
  each) on the frozen artifact `034c7517…` / historical object `de280808…` only.
- Any rc.9 build changes artifact identity and therefore resets every
  qualification row. The version string is `0.1.0-rc.9` consistently across
  Cargo metadata, docs, ledger, SBOM and CI checks; the unpublished, unqualified
  candidate binary `93456cbe186aa9…` (`target/release/warden`, 11,158,400 bytes,
  max `GLIBC_2.34`) is recorded, but the candidate remains unqualified until all
  qualification rows are executed successfully on that exact artifact/object.
  On this exact rc.9 artifact/object the five guest-kernel rows were separately
  executed from scratch and all passed 253 PASS / 0 FAIL / 0 BLOCKED each (1,265 PASS total)
  with all 30 BPF-LSM hooks attached; the standalone egress (96/96) and
  kill-responder (49/49) matrices `PASS` on one Debian 12 guest; the rebuilt
  object's `warden_egress_pkt` passed a kernel-7.0 verifier-load diagnostic
  (`LOAD OK: warden_egress_pkt`, `processed 42774 insns`; not a qualification
  row); the bare-host qualification row `PASS`ed 57 PASS / 0 FAIL / 0 BLOCKED /
  0 SKIPPED with host config unchanged on host kernel `7.0.0-15-generic`; the
  clean-host installer/operator row `FAIL`ed its pre-reboot phase 57 PASS / 4
  FAIL / 0 BLOCKED / 0 SKIPPED on four `systemctl reload` checks with
  post-reboot `NOT_RUN` because the armed self-cgroup guard denies systemd's
  reload helper cgroup attach (`status=219/CGROUP`);
  `evidence/rc9-kernel-matrix-v3/TOTALS.txt` records `pass=1524 fail=4
  blocked=0`; earlier rc.9 v2 bare-host attempts on the superseded rc.9
  artifact/object are historical only (see `PRQ_05` §0.5); containment, deep
  remote actions, Phase 2 posture, live WARDEN Cloud/SENTINEL delivery, E-09
  forced insert refusal and 24 h soak remain `NOT_RUN`, so the candidate is not
  qualified as a whole.
- SBOM and evidence manifest regeneration is mandatory after code/dependency
  changes (`scripts/sync_provenance.py --binary ...`), followed by
  `check_sbom_identity.py`, `check_release_security.py --binary ...`,
  `check_doc_consistency.py`, `check_version_consistency.py` and
  `check_release_ledger.py`.
- The five-guest kernel matrix remains the compatibility baseline; the broker
  and crypto phases must be exercised on 5.14, 6.1, 6.8, 6.12 and the lab
  kernel, including `perf_event_paranoid` 3/4 and LSM-active guests.

## 8. Open decisions and risks

- **Vendoring audited crates offline.** Phase 2b uses `Cargo.lock`-pinned
  crates fetched from crates.io (`rustls` 0.23.46, `ring` 0.17.14,
  `rustls-webpki` 0.103.16, `rustls-pki-types` 1.15.1 and their transitive
  build/runtime deps) rather than in-repo vendored sources. Release packaging
  must decide whether to vendor them with checksums (`cargo vendor`) or
  document registry provenance, and must regenerate the SBOM. `ed25519-dalek`
  was absent from the available registry/cache, so `ring` covers both Ed25519
  verification and the TLS provider. No custom crypto will be accepted as a
  workaround.
- **Broker-map authority review.** Phase 1b must confirm every map the core can
  write is data-only with respect to privileged helpers; if a map can steer a
  helper (e.g. arbitrary file path write), that map becomes a broker-owned
  validated operation or is redesigned.
- **Tracefs access.** Moving tracefs reads/writes into the broker may let the
  existing `warden-tracefs.service` group grant be retired for the core; that
  is a packaging simplification to evaluate in Phase 1b, not assumed now.
- **Legacy kernels (< 5.8) without `CAP_BPF`/`CAP_PERFMON`.** The shipped unit
  already documents commenting capability lines; the broker keeps the same
  compatibility switch.
