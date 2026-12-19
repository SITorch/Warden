# WARDEN Public Release Candidate 8 — sanitized live-validation runbook

This runbook is the public-facing replacement for excluded raw validation logs
(`scripts/LIVE_VALIDATION.md`) and superseded operator guides. It describes how
to reproduce only the read-only checks and the narrowly scoped, disposable-VM
checks whose sanitized results are summarized in the PRQ reports below. It does
not contain a raw host log, credential, hostname, account, PID, or private IP.

> **Status boundary:** WARDEN `v0.1.0-rc.8` is an unpublished, experimental
> candidate and not a production-qualified EDR/XDR replacement. Its rebuilt
> embedded eBPF object is 2,469,968 bytes, SHA-256
> `1885a842365abf2dbcbcd2d0ce63d628fdaa98a31ab68db6428a002c931d3bcf`,
> FNV-1a `d12ae3a702f080f5` (82 program sections / 88 program symbols: 73
> logical programs including 32 observational sensors, 6 `fexit` counters and
> twenty-eight BPF-LSM hooks such as the optional `lsm/inode_link`,
> `lsm/inode_getattr`, `lsm/bpf_map`, `lsm/task_alloc`, `lsm/sb_pivotroot`,
> `lsm/task_kill`, `lsm/bpf`, `lsm/inode_setxattr`, `lsm/inode_removexattr`,
> `lsm/file_ioctl` and mount guards, plus 6 cross-kernel ABI variants and 9
> `fentry` trampolines). Its `bpf/.built-from` source digest is `bc74aeb7…`.
> There is no published rc.8 artifact, tag or release, and no release binary is
> built for this rebuilt object (the prior Wave-4 local binary `99fcaf4e…` is
> superseded and not paired with it).
>
> This object also includes the Wave-4, Wave-5, Wave-6, Wave-7 and Wave-8
> post-audit hardening fixes across BPF, containment, delivery, detection,
> self-defense and process enforcement; those source changes do not qualify the
> object.
>
> **No privileged qualification has been run against the current object.**
> Every qualification row is `NOT_RUN` on Release Candidate 8: the five
> guest-kernel rows, bare-host row, armed egress and per-hook twenty-eight-hook
> BPF-LSM matrices, exhaustive egress matrix, kill-responder edge matrix, real
> host containment, deep remote actions, live WARDEN Cloud/SENTINEL delivery,
> E-09 forced insert refusal, clean-host install/service/reload/deadman row and
> 24 h soak. `NOT_RUN`, `SKIP` and `BLOCKED` are never reported as `PASS`.
>
> Historical Release Candidate 7 evidence (artifact `a5c297e8…` / object
> `5cec550c…`, 2,063,088 bytes, 64 entries) was itself unqualified and all rows
> were `NOT_RUN`.
>
> Historical Release Candidate 6 evidence (artifact `80828fb0…` / object
> `241dd44b…`, 1,744,440 bytes, 63 entries) describes that prior object only:
> five guest-kernel rows (655 PASS / 0 FAIL / 0 BLOCKED, 131 per guest,
> including a 14/14 armed egress matrix and a 74/74 eight-hook per-hook matrix
> on 5.14, 5.15, 6.1, 6.8 and 6.12), the bare-host row on Ubuntu 26.04.1
> (`7.0.0-15-generic`; 57 PASS / 0 FAIL / 0 BLOCKED with host config isolated;
> the raw host-config attempt was 57 PASS / 1 FAIL, `selftest.exit` on the
> host's pre-existing invalid `/etc/warden/warden.toml`, preserved and not
> counted as PASS; the eight-hook matrix was not run on the bare host), real
> host containment 168 PASS / 0 FAIL / 0 BLOCKED on one Debian 13 disposable VM
> (`6.12.121+deb13-amd64`) via `scripts/qualification/containment_live.py`,
> standalone exhaustive egress 96/96 per guest, standalone kill-responder edge
> matrix 49/49 per guest, and the clean-host install/service/reload/deadman row
> on a fresh Debian 13.8 VM with the reversible scoped tracefs group grant
> (`PRQ_08` §9–§11). The rc.6 24 h soak was `NOT_RUN`; the rc.5 artifact could
> not attach a cgroup egress hook at all (`bpf_link_create` `EINVAL`), so its
> armed egress row was a failure; the rc.3 6 h short soak failed
> `soak.ring_drops` (329 startup events lost); and the rc.2 24 h soak failed
> `soak.cpu` (mean 18.45 %, p95 20.18 %, against a 15 % bound). All historical
> evidence is retained for its own object and must not be carried forward as
> qualification of the current Release Candidate 8 object.
>
> Repeat the full matrix and a 24 h soak against the exact current object before
> claiming live host-wide enforcement. Host containment and deep remote actions
> have unit, in-process and live control-plane tests on the historical rc.6
> object; on rc.8 they are `NOT_RUN`. Do not enable `allow_remote_commands` on a
> host you cannot recover through an out-of-band console.

## 15. Preflight and kernel compatibility

1. Record the exact commit, distribution, kernel release (`uname -r`),
   architecture, and whether `/sys/kernel/btf/vmlinux` and a `bpf` entry in
   `/sys/kernel/security/lsm` are present.
2. Build with `make check` and `make` on a non-production machine. The shipped
   eBPF object is prebuilt; `make bpf` is only needed after changing BPF C
   source.
3. Verify the object and embedded bytes with:
   `cargo test --locked --offline --test embedded_object_is_the_shipped_object --test capability_matrix`.
4. Treat every kernel other than the representative lab kernel as unqualified
   until the verifier accepts, the programs attach, and the counters move. See
   `PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md` and `PRQ_FINAL_KERNEL_COMPATIBILITY.md`.

## 16. Connect-outcome probes

The `__inet_stream_connect` pair is a kernel-internal probe pair. On a
disposable VM, use a loopback-only TCP client to generate both successful and
refused dials, then confirm that a terminal return produces a connect-result
journal line and that an in-flight `-EINPROGRESS` dial produces none. Do not
infer a connection verdict from a missing line. The measured sample and its
limits are in `PRQ_FINAL_ENFORCEMENT_PROOF.md`.

## 17. Optional cgroup egress qualification

Run only inside an isolated cgroup on a disposable VM. Keep `arm = false` for
shadow counting first; only then set `arm = true` with an exact
`(family, protocol, address, port)` rule. Confirm a matching operation is
refused with `-EPERM`, a non-matching operation is allowed, and the cgroup
`egress_stats` counter moves. This is not a full-host firewall and is disabled
by default. See `PRQ_06_ENFORCEMENT_QUALIFICATION.md` and
`docs/security/warden_phase7_egress_enforcement.md`.

The standalone exhaustive matrix `scripts/qualification/egress_matrix_live.py`
passed 96 PASS / 0 FAIL / 0 BLOCKED on each of the five guest kernels. To
reproduce it as root on a disposable guest with the exact rc.6 binary staged:
`python3 /root/qual/egress_matrix_live.py /root/qual/egress-evidence --warden-bin /root/qual/warden`
(exit 0 PASS, 1 FAIL, 2 BLOCKED). It uses only a throwaway loopback-only network
namespace, three throwaway cgroup v2 leaves and one throwaway daemon, and
removes them at teardown; it does not touch the guest's primary interface. Its
covered scope and boundaries are listed in `PRQ_05` §1.4: `pkt_arm` remained
false, one `cgroup_path` change/restart cycle ran, and E-09 `map_full` forced
insert is still `NOT_RUN`.

### 17.1 Optional live kill-responder edge matrix

`scripts/qualification/kill_responder_matrix_live.py` passed 49 PASS / 0 FAIL /
0 BLOCKED on each of the five guest kernels (245 PASS total). To reproduce it as
root on a disposable guest with the exact rc.6 binary staged:
`python3 /root/qual/kill_responder_matrix_live.py /root/qual/kill-evidence --warden-bin /root/qual/warden`
(exit 0 PASS, 1 FAIL, 2 BLOCKED). It creates one throwaway cgroup v2 leaf, one
throwaway root-owned work directory (`0711`), throwaway victim/protected-sender/
privilege-raise binaries, a `127.0.0.1`-only listener and one throwaway daemon;
the uid-65534 sender polls a trigger file in `/tmp` because `/root` is not
traversable by that uid. Teardown removes the agent, cgroup, listener, trigger
file and work processes; verify that no such process or cgroup survives. The
PID-reuse, self/init and unproven/unverifiable identity branches are unit-test
only, and this matrix is not a soak or a real-environment false-positive
measurement.

## 18. Inbound-flow probes

Use a loopback-only listener and client. Confirm the accept pair records a
record only when `accept(2)` returns `0`; an `-EAGAIN` call took nothing. Verify
the local port and network-namespace fields against `ss`/`/proc/net` where
readable. The namespace field is important because container netnamespaces are
not visible to a host-only pull path. See `docs/security/warden_coverage_matrix.md`.

## 22. Baseline and listener measurements

Capture a quiet-window baseline before injecting test traffic. Record listener
counts, accepted connections, and measurement windows without copying private
host details. Findings are analytic leads; egress detection does not block
traffic. The sanitized historical measurements are in
`PRQ_02_DOCUMENTATION_CONTRADICTIONS.md` and `PRQ_07_TEST_AND_PERFORMANCE_REPORT.md`.

## 23. Network-volume probes

For each protocol family under test, transfer a known byte count over
loopback, then confirm the corresponding `net_volume` map row and periodic
journal line move. UDP counts are per `sendmsg`/`recvmsg` payload operation,
not packets or wire bytes. IPv6 volume accounting is socket-path accounting,
not all IPv6 wire traffic. See `PRQ_FINAL_ENFORCEMENT_PROOF.md` and
`WARDEN_FINAL_KNOWN_LIMITATIONS.md`.

## 24. Read-only diagnostics

Use `warden --health`, `warden --doctor --check`, and `warden --explain KIND`
to observe what the current process can actually see. These commands do not
attach BPF programs and report `cannot see/…` for attach state, ring-buffer
counters, and the daemon's in-memory policy. See `DESIGN.md` and
`WARDEN_FINAL_OPERATOR_HANDOFF.md`.

## Outage, spool, and recovery checks

Stop the agent before using `--replay-quarantine`. The dead-letter file is
0600 and is archived with a `.replayed.<timestamp>` suffix; it is never
truncated in place. A spool rewrite failure rolls back and preserves surviving
findings. For installation, uninstall, configuration rollback, and health
checks after rollback, use `WARDEN_FINAL_OPERATOR_HANDOFF.md`.

## Remote control, containment and posture checks (historical rc.6 evidence; rc.8 NOT_RUN; real containment effects PASS 168/168 on a Debian 13 disposable VM)

On the Debian 13 guest, signed `kill_process`, `freeze_cgroup`/`thaw_cgroup`,
`quarantine_file` and `fetch_forensics` commands completed WardenCloud
round-trips in the automated live tests (`PRQ_05` §1.3). Real host containment
was exercised by `scripts/qualification/containment_live.py` on one Debian 13
disposable VM (`6.12.121+deb13-amd64`): **168 PASS / 0 FAIL / 0 BLOCKED**
(real daemon, real cgroup v2 egress hooks, native XDP on a throwaway veth
pair, real WardenCloud over loopback mTLS/SSE). It was not run on the bare
host and is not a soak or production proof. Run these only on a disposable VM
with serial/console access and a known lifeline address:

1. Enable `[cloud_control]` with a pinned key and confirm the outbound
   `GET /api/v1/agent/stream` connection, plus poll fallback when the server
   returns `404`.
2. Test `contain_host` with `lifeline_cidrs` containing your management path
   and with `auto_lift_secs` set; verify egress denial, session severing, ack
   delivery, `lift_containment` restoration, and recovery after a daemon restart.
3. To reproduce the containment row on a fresh disposable VM as root, stage
   the exact rc.6 `warden` binary, the `warden-cloud` binary and
   `scripts/qualification/containment_live.py`, then run
   `python3 /root/qual/containment_live.py /root/qual/containment-evidence --warden-bin /root/qual/warden --cloud-bin /root/qual/warden-cloud`
   (exit 0 PASS, 1 FAIL, 2 BLOCKED). The harness lifts containment through the
   control plane before stopping the daemon, deletes its throwaway netns,
   veth and cgroup, and never touches the primary interface. Note that after a
   local `auto_lift_secs` deadline the agent restores kernel state and traffic
   but does not ACK a cloud lift, so WardenCloud still reports the node
   `contained=true` until an operator sends `lift_containment`.
4. Test `kill_process`, `freeze_cgroup`/`thaw_cgroup`, `quarantine_file` and
   `fetch_forensics` against throwaway targets and confirm that `pid <= 1`, a
   recycled pid, a symlink target, and a path outside the quarantine policy are
   refused.
5. Confirm `POST /api/v1/agent/posture` uploads deltas and a full baseline, and
   that `set_posture` and `scan_posture` are acknowledged.
6. Measure CPU, memory and event-drop behavior with the stream and posture
   loops enabled during the soak; none of this has been measured yet.

## Evidence references

- `PRQ_00_REPOSITORY_BASELINE.md`
- `PRQ_02_DOCUMENTATION_CONTRADICTIONS.md`
- `PRQ_06_ENFORCEMENT_QUALIFICATION.md`
- `PRQ_FINAL_ENFORCEMENT_PROOF.md`
- `PRQ_FINAL_PERFORMANCE_AND_SOAK.md`
- `PRQ_FINAL_SECRET_AND_HISTORY_AUDIT.md`
- `WARDEN_FINAL_KNOWN_LIMITATIONS.md`
- `WARDEN_FINAL_OPERATOR_HANDOFF.md`

## Systemd Hardening, Sysusers & XDP Configuration (`0.1.0-rc.3`)

- **Dedicated Service Account (`systemd/warden.sysusers`):** Install `systemd/warden.sysusers` into `/usr/lib/sysusers.d/warden.conf` and run `systemd-sysusers` so the `warden:warden` system account and group exist before starting the service.
- **Tracefs Read Grant (`systemd/warden-tracefs.service`):** Install this oneshot and its helper `/usr/local/libexec/warden/warden-tracefs-grant` alongside `warden.service`. It remounts `/sys/kernel/tracing` with `gid=warden,mode=0750` so the unprivileged service account can list tracefs and read tracepoint `id` files, which the BPF loader needs before attaching the first sensor. `warden.service` pulls it in with `Wants=`/`After=` (not `Requires=`), so a failed grant still lets the guardian start and fail loudly. It replaces `CAP_DAC_READ_SEARCH`; do **not** add that capability, and do not move the options onto `sys-kernel-tracing.mount` (that mount runs before `systemd-sysusers.service`, and the kernel rejects `gid=<name>` for a group that does not exist yet). Verify with `systemctl status warden-tracefs` and `stat -c '%a %U:%G' /sys/kernel/tracing`, which should read `750 root:warden` after the grant.
- **Grant Lifecycle and Restore:** The helper records the pre-grant tracefs owner/mode once in `/run/warden-tracefs-grant.state` and `ExecStop` restores it, so `systemctl stop warden` and uninstall return tracefs to its original mode instead of leaving `gid=warden` until reboot. `PartOf=warden.service` re-applies the grant on `systemctl restart warden`, and `warden.service` runs `warden-tracefs-grant check` as `warden` before its config pre-check; if an operator or another tool ran `mount -o remount`, that check exits non-zero with `tracefs grant is not active: root gid is … expected …`, and `systemctl restart warden-tracefs.service` (or `systemctl restart warden`) repairs it. Inspect with `systemctl status warden-tracefs` and `/usr/local/libexec/warden/warden-tracefs-grant check`. While the grant is active, every member of the `warden` group can read kernel trace data, which can expose kernel internals useful for a KASLR bypass: keep group membership limited to the service account. See `PRQ_08` §11.
- **Configuration Permissions (`0640 root:warden`):** Keep `/etc/warden/warden.toml` owned by `root:warden` with mode `0640` (preserved automatically during post-rollback safety restores).
- **Deadman Alert Unit (`systemd/warden-deadman@.service`):** `systemd/warden.service` declares `OnFailure=warden-deadman@%n.service`; install the deadman template alongside `warden.service` so unexpected daemon exits trigger out-of-band alerting.
- **XDP Drop-In (`systemd/warden-xdp.conf.example`):** When enabling `[xdp]`, review and install the optional drop-in override from `systemd/warden-xdp.conf.example` for interface-bound XDP capability scoping.
