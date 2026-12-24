# Amendment 7 — Wave-5 OS-hardening profile and tracefs grant live validation

Date (UTC): 2026-12-24
Affected artifact/object: **none** — `target/release/warden` remains
SHA-256 `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`;
BPF object `bpf/warden.bpf.o` remains
SHA-256 `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`
(FNV-1a `c05189a4cf75ef6d`). No product code, artifact, object, or shipped
script was modified. The driver is a new qualification harness.

## 1. What was validated

### Live OS-hardening posture on the disposable UEFI VM

Disposable Debian 13 VM `w-rc10-closeout-deb13` (kernel
`6.12.122+deb13-amd64`) is UEFI-booted with real firmware variables:

- `SecureBoot` efivar raw `0600000001` (5 bytes, value 1) and `SetupMode`
  efivar raw `0600000000` (value 0) → `secure_boot=enabled`.
- `/sys/kernel/security/lockdown` reads
  `none [integrity] confidentiality` → active mode `integrity`.
- IMA active with readable measurement files, `count=81`, `violations=0`,
  `evidence_complete=true`, `hash_algorithm=sha1` (weak-hash medium issue).
- dm-verity unsupported on this VM (`module_present=false`, no verifier
  mapping), reported `unsupported` and never promoted to active.

Rows on the frozen rc.10 binary:

| Row | Result | Evidence |
| --- | --- | --- |
| `live.verify_os_hardening` (`scripts/hardening/verify_os_hardening.sh`, real `/sys`) | PASS — `secure_boot=enabled`, `lockdown_status=observed`, `lockdown_active_mode=integrity`, `result=PROFILE_MET`, rc 0 | `run/live-verify.out` / `.rc` |
| `live.warden_check_strict` (`--check --strict` shipped profile) | PASS — rc 0, `warden: config OK (mode=Observe)` | `run/live-check-strict.out` / `.rc` |
| `live.warden_doctor_profile` (`--doctor` shipped profile) | PASS — `tier=baseline`; secure-boot `enabled`; lockdown observed `integrity` meets minimum; IMA active/complete count 81 violations 0 hash `sha1` with `ima_weak_hash_algorithm(medium)`; dm-verity `unsupported`; explicit "loaded nothing, attached nothing" statement | `run/live-doctor.out` / `.rc` |
| `live.warden_doctor_lockdown_below_minimum` (`minimum_lockdown = "confidentiality"` negative policy) | PASS — `tier=standard`, `meets_minimum=Some(false)`, `lockdown_below_minimum(high)` | `run/live-doctor-confidentiality.out` / `.rc` |

### `verify_os_hardening.sh` fixtures (15)

Run via `WARDEN_SYS_ROOT` against ordinary fixture sysroots:

- PASS (2): `met_integrity` and `met_confidentiality` → `PROFILE_MET` rc 0.
- PASS (6): `sb_disabled`, `setup_mode`, `lockdown_none`,
  `no_efivars` (`unsupported`), `lockdown_unsupported`,
  `security_dir_missing` → `PROFILE_NOT_MET` rc 1.
- PASS (7): `empty_efivars`, `malformed_sb_short`,
  `malformed_lockdown_two_brackets`, `lockdown_adjacent_text`,
  `lockdown_symlink`, `efivars_symlink`, `setup_var_missing` →
  `UNKNOWN` rc 2 with empty stderr.

### Tracefs grant lifecycle (`scripts/warden-tracefs-grant.sh`, SHA-256 `a98ffdad…`)

The shipped helper was copied unchanged to its production path
`/usr/local/libexec/warden/warden-tracefs-grant` in the disposable VM. A
temporary `warden` group and `wardentest` user simulated the service account;
the VM's real tracefs mount was exercised and restored.

| Row | Result |
| --- | --- |
| `tracefs.pre_grant_denied` | PASS — tracefs `0700 root:root`; service user denied reading `events/sched/sched_switch/id` |
| `tracefs.apply_grants_scoped_access` | PASS — rc 0; state records `uid=0 gid=0 mode=700`; tracefs becomes `0750 root:warden` |
| `tracefs.check_service_account` | PASS — root and `wardentest` checks succeed (`gid=<warden> mode=750`); service user reads the tracepoint id (`310`) |
| `tracefs.reset_detected_by_check` | PASS — external `mount -o remount,mode=0700,gid=0` resets tracefs; service-user `check` fails with the actionable "run 'systemctl restart warden-tracefs.service'" diagnostic |
| `tracefs.reapply_recovers` | PASS — re-apply restores `0750 root:warden`, does not overwrite recorded state, service-user check passes |
| `tracefs.restore_returns_pre_grant` | PASS — rc 0; tracefs restored `0700 root:root`; state file removed; service user denied again |
| `tracefs.restore_idempotent` | PASS — no state → "nothing to restore", rc 0, unchanged |
| `tracefs.missing_group_refused` | PASS — nonexistent group refused before state creation or mount change |

### Cleanup

`run/cleanup.json` PASS: tracefs restored `0700 root:root`; grant state file
absent; helper removed; temporary `wardentest` user and `warden` group
removed; temporary work directory removed.

## 2. Driver and command

File: `evidence/rc10-qualification-campaign/drivers/wave5_hardening_live.py`
SHA-256 `42993c443b2e45a186c56e67da56dc0acb5b015ff51798ebc931e6507bf5b00f`.

(An initial draft had a Python assignment-expression syntax error caught by
host `py_compile` before it was ever copied to or run in the VM; no
qualification attempt or evidence was produced by that draft. The hash above
is the executed driver.)

Run detached as root in the disposable VM:

```text
wave5_hardening_live.py /root/qual/closeout/wave5-standalone \
  --warden-bin /root/qual/warden \
  --verify-script /root/qual/verify_os_hardening.sh \
  --tracefs-script /root/qual/warden-tracefs-grant.sh \
  --profile /root/qual/warden-os-hardening-profile.toml
```

Result: `rc=0`, `total=27 pass=27 cleanup=PASS overall=PASS`, raw evidence under
`evidence/rc10-qualification-campaign/wave5-os-hardening-tracefs-closeout/`
(`run/results.json`, `run/run.log`, `run/live-*.out`, `run/fixtures/*`,
`run/tracefs-*.out`, `run/live-host-snapshot.json`, `run/cleanup.json`, plus
top-level `wave5-run.log/.rc/.err`).

Related shipped-script hashes recorded during the run:
`verify_os_hardening.sh` `45485279b9691525331a79e7332656d24fee0e533d2326d19873720a07409290`;
`warden-tracefs-grant.sh` `a98ffdadff0870ee2b9cf7ebfb82c3986c41fb7cf6c054150d5fcdde44e4f140`;
`warden-os-hardening-profile.toml` `76f2b08331e417c8406723a846c1acae38b47fa360eac293cefa55e514aff1bb`.

## 3. Boundary

Evidence is from one disposable UEFI Debian 13 VM guest (no physical
hardware, no bare-host reinstall, no production endpoint). IMA is active with
a weak SHA-1 hash algorithm (reported as a medium issue; Hardened tier is not
claimed); dm-verity is unsupported on this VM and was not tested live. The
tracefs grant remains deliberately soft: an external remount can reset it
while running, and the next check/start detects it. The temporary service
account/helper were removed after restoring the mount. This row does not
change the overall `NOT QUALIFIED` verdict or constitute official Phase 4
TP/FN/TN/FP evidence.
