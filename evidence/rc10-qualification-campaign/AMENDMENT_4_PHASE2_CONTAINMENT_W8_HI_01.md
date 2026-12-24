# Amendment 4 — Phase 2 containment harness W8-HI-01 correction

Date (UTC): 2026-12-24
Affected artifact/object: **none** — `target/release/warden` remains
SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`;
BPF object `bpf/warden.bpf.o` remains
SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`
(FNV-1a `c05189a4cf75ef6d`). WardenCloud fixture binary remains
SHA-256 `cc63412976aa85c5b631a8e2985fd79e08a220ef94787a0e98b7780476a1a516`.
This is a qualification-harness-only amendment; no product code or evidence
from the original run was removed or rewritten.

## 1. Original pre-registered execution (retained)

The original Phase 2 containment run on the unchanged rc.10 artifact is
preserved verbatim under
`evidence/rc10-qualification-campaign/phase2-containment/`. On Debian 13
kernel `6.12.122+deb13-amd64` it produced **156 PASS / 0 FAIL / 4 BLOCKED**
(`PARTIAL`; cleanup PASS) in
`phase2-containment/containment/summary.json`.

The four blocked rows were all environmental `bpftool` reads:

- `contained.bpftool_map_show` — `bpftool map show rc=255`
- `contained.maps` — no Warden maps readable through `bpftool`
- `lifted.bpftool_map_show` — `bpftool map show rc=255`
- `lifted.maps` — no Warden maps readable through `bpftool`

The cause was diagnosed as intended product behavior, not a defect: the
`warden_owned_maps` protection and `lsm/bpf_map` program deny non-Warden
processes read/write access to Warden-owned BPF map file descriptors, so
`bpftool -j map show` marks the protected map id with
`Operation not permitted`. That denial is a PASS condition of W8-HI-01.

## 2. Harness change

File: `scripts/qualification/containment_live.py`

- Before (HEAD `a488c8b`): SHA-256
  `2d289aa5fb2def569ecdf59c326320ab50e24dff7ecd7c5ca8543ffeeda71d28`
- After: SHA-256
  `da95f090913a19fb9ac189538da5500370f7588c49b32aa8c333961cf53fe25b`

Changes:

1. `bpftool_maps()` now preserves stderr in
   `maps/<label>-map-show.stderr.txt` and distinguishes:
   - expected W8-HI-01 denial (`rc != 0` with
     `can't get map by id` / `cannot get map` and `Operation not permitted`)
     → recorded as a PASS with the error snippet;
   - an unexpected environmental failure → still recorded as BLOCKED.
2. `map_checks()` treats the expected-denial `None` result as PASS, stating
   that map contents are unreadable by `bpftool` by design and that
   containment/lift state is instead verified through the real kernel traffic
   probes, persisted state file, daemon logs and `collect_diagnostics`.
3. Containment diagnostics ACK now requires the exact live summary
   `containment=contained(reason=rc8_live_lifeline, auto_lift=manual)` and a
   matching primary-daemon log line (`contain.daemon_contained_log`).
4. Lift diagnostics ACK now requires `containment=normal` and a matching
   primary-daemon log line (`lift.daemon_lifted_log`).

Count reconciliation: the four previously BLOCKED rows become PASS (+4) and
three positive checks are added (`contain.daemon_contained_log`,
`lift.diagnostics_ack`, `lift.daemon_lifted_log`), giving 156 + 4 + 3 = 163
checks.

## 3. Attempts (all raw outputs retained)

The harness was iterated inside the same disposable Debian 13 VM
(`w-rc10-closeout-deb13`) without touching host configuration or the frozen
artifact. Every intermediate attempt is archived, not discarded:

| Attempt | Location | Result | Notes |
| --- | --- | --- | --- |
| Original pre-amendment | `phase2-containment/` (untouched) | 156 PASS / 0 FAIL / 4 BLOCKED | Also copied as `phase2-containment-closeout/attempts/attempt2-pre-amendment-156-0-4/` for side-by-side comparison |
| Attempt 1 | `phase2-containment-closeout/attempts/attempt1-vsock-interrupted/` | 40 PASS / 1 FAIL / 0 BLOCKED (interrupted) | Launched through `incus exec`; armed containment blocked AF_VSOCK, closing the control channel mid-run. Not a product defect; subsequent runs were launched detached with `systemd-run`. |
| Attempt 2 | `phase2-containment-closeout/attempts/attempt2-pre-amendment-156-0-4/` | 156 PASS / 0 FAIL / 4 BLOCKED | First detached rerun after fixing launch method; confirmed the four W8-HI-01 rows. |
| Attempt 3 | `phase2-containment-closeout/attempts/attempt3-intermediate-163-0-0/` | 163 PASS / 0 FAIL / 0 BLOCKED | Intermediate harness revision; PASS details for the two `bpftool_map_show` rows lacked the error text snippet. |
| Attempt 4 (final) | `phase2-containment-closeout/containment4/` and `phase2-containment-closeout/containment-run.log` / `.rc` | **163 PASS / 0 FAIL / 0 BLOCKED (`PASS`)** | Final script SHA-256 `da95f090…`; `containment-run.rc = 0`; cleanup PASS |

## 4. Final execution result

- VM: disposable Debian 13, kernel `6.12.122+deb13-amd64`
- Command exit code: `0` (`containment-run.rc`)
- Summary: `pass=163 fail=0 blocked=0 notes=1`
- Raw W8-HI-01 map evidence:
  `containment4/maps/contained-map-show.json` and
  `containment4/maps/lifted-map-show.json` both contain the protected-map
  denial `"error":"can't get map by id (267): Operation not permitted"`, with
  empty corresponding `*.stderr.txt`.
- Containment state verified independently of map reads: cgroup egress
  non-lifeline traffic `EPERM`, IPv4/IPv6 ingress blocked, lifeline traffic
  preserved, containment state file present/removed as expected, diagnostics
  and daemon logs match, restart re-hydration, SIGHUP re-application,
  auto-lift deadline, emergency disarm, no-hooks refusal and cleanup all PASS.
- Existing observation retained in `notes=1`: after a local deadline auto-lift
  the local kernel state and traffic are restored, but WardenCloud still
  reports `contained=true` until an operator sends `lift_containment`, because
  a deadline-driven lift has no remote command to ACK. This is recorded as a
  note, not hidden.

## 5. Effect on qualification status

The Phase 2 containment live row on the frozen rc.10 artifact/object is now
`PASS` (163/0/0) in `evidence/rc10-qualification-campaign/phase2-containment-closeout/`.
Evidence is bounded to one disposable Debian 13 VM guest (not the bare host and
not other kernels); no artifact/object change was made or implied.
