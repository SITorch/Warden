# WARDEN OS Hardening Profile — Secure Boot + lockdown=integrity

This document is the deployment hardening profile for WARDEN `0.1.0-rc.10`.
Warden **monitors and attests** host hardening posture. It does not inject
Secure Boot, kernel Lockdown, IMA, or dm-verity policy into the kernel, and it
does not modify bootloaders, enroll or rotate platform keys, edit kernel command
lines, write IMA policy, or alter device-mapper tables.

The primary profile requires:

- **UEFI Secure Boot enabled** with Setup Mode off (`SecureBoot=1` and
  `SetupMode=0` in efivarfs).
- **Kernel Lockdown at `integrity` or stronger** (`integrity` or
  `confidentiality` reported by `/sys/kernel/security/lockdown`).

IMA and dm-verity are monitored and reported independently. They are optional
profile requirements (`require_ima`, `require_dm_verity`) and are disabled by
default for this profile. IMA `Hardened` requires complete runtime measurement
evidence (measurement count greater than the single `boot_aggregate` entry) and
a SHA-256-or-stronger hash. `require_dm_verity = true` requires a verified
`verity` target in valid (`V`) state, the `dm_verity` module, and a read-only
`/` or `/usr` mount backed by that device; absent, unsupported, unmounted, or
inconclusive evidence fails closed. These requirements are intended for
appliance/immutable-image hosts.

## Warden configuration

The shipped profile file is
[`scripts/hardening/warden-os-hardening-profile.toml`](../../scripts/hardening/warden-os-hardening-profile.toml).
It is a complete observe-only configuration you can validate directly:

```bash
warden --check --strict --config scripts/hardening/warden-os-hardening-profile.toml
```

To add the profile to an existing `/etc/warden/warden.toml`, merge this table:

```toml
[os_hardening]
enabled = true
minimum_lockdown = "integrity"
require_secure_boot = true
require_ima = false
require_dm_verity = false
```

`enabled` gates runtime emission of `endpoint:os_posture` findings. `--doctor`,
CIS checks, and cloud posture payloads still probe read-only when `enabled` is
false. Warden never acts on these findings with a kill or kernel change; every
finding has `wants_kill = false` and `detail.reason = "os_hardening_posture"`.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Emit runtime posture findings for newly active issue keys. |
| `minimum_lockdown` | `"integrity"` | Minimum accepted lockdown mode (`none`, `integrity`, `confidentiality`); also the configured threshold for `CIS-BOOT-2`, which always enforces at least `integrity`. |
| `require_secure_boot` | `true` | Missing/disabled/setup-mode Secure Boot raises issues. |
| `require_ima` | `false` | Require active IMA with complete evidence: runtime measurement count > 1, zero violations, readable measurements, and a hash algorithm. Violations and boot-aggregate-only logs are always reported when observed; severity/status rises when required. |
| `require_dm_verity` | `false` | Require a verified dm-verity mapping: `dm_verity` module present, a non-empty active table whose every target is literally `verity` in status `V`, and the effective (last) `/` or `/usr` mount record read-only and backed by the device. Any `verity` target in status `C` is always a High issue; absent/unsupported/unmounted is a required failure, and unknown evidence leaves the tier `Unknown`. |

### Evidence integrity

Every probe opens its kernel file with `O_NOFOLLOW` and checks the opened
descriptor with `fstatfs`. Secure Boot evidence must reside on efivarfs,
lockdown/IMA evidence on securityfs, dm-verity metadata and module evidence on
sysfs, and `/proc/cmdline` and `/proc/self/mountinfo` on procfs. A regular file
on another filesystem (for example a tmpfs or ext4 file bind-mounted over
`/sys/kernel/security`) does not match and is reported `unknown`, never
`enabled`/`active`. The lockdown probe also verifies that
`/sys/kernel/security` itself is a securityfs directory before reading
`lockdown`, so an unmounted securityfs is `unknown`, not `unsupported`.

The dm-verity table check uses the read-only `DM_TABLE_STATUS` ioctl on
`/dev/mapper/control` (`src/guard.rs::dm_table_status`), which never mutates
device-mapper state; an inaccessible control node fails closed to `unknown`.
The shipped `systemd/warden.service` keeps `PrivateDevices=true`, grants no DAC
capability and carries no device-access or `BindReadOnlyPaths` directive for
`/dev/mapper/control`: that node is `0600 root:root`, so the unprivileged
`User=warden` service cannot open it and dm-verity reports `Unknown`, not a
fabricated `PASS`. Operators who require live dm-verity status must grant
access outside the shipped unit and accept that change to the security posture.
When the kernel sets `DM_BUFFER_FULL_FLAG` (the 16 KiB data buffer was too
small), Warden retries once with a 64 KiB buffer and fails closed to `unknown`
if it is still full, so an incomplete response is never mistaken for an empty
or absent table.

The kernel integrity monitor (`KernelIntegrityMonitor`) uses the same
verified no-follow reads for `/proc/modules`, `/sys/kernel/security/lsm`,
`/proc/sys/kernel/tainted`, `/sys/kernel/security/lockdown`, and the four
hardening sysctls (`modules_disabled`, `kexec_load_disabled`,
`unprivileged_bpf_disabled`, `ftrace_enabled`), so bind-mounted substitutes
cannot suppress tamper drift events. It also verifies `/sys/module` is a real
sysfs directory before the DKOM hidden-module cross-view and verifies
`/sys/kernel/tracing/enabled_functions` against tracefs or debugfs filesystem
magic before parsing ftrace hooks, closing the same bind-mount spoofing gap on
those two paths.

## Host preparation (operator-managed)

Warden does not perform these steps. Follow your distribution and firmware
vendor documentation; test changes on a disposable VM or with console access
before applying them to a production host.

### 1. UEFI Secure Boot

1. Enroll the distribution shim/keys or your organisation's Platform Key and
   Key Exchange Key through firmware Setup Mode or a vendor-supported signing
   workflow (for example `sbctl` or `mokutil`, depending on distribution).
2. Enable Secure Boot in firmware and leave Setup Mode.
3. Confirm the variable layout Warden reads:

```bash
od -An -tu1 -N5 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
# expected final byte 1
od -An -tu1 -N5 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c
# expected final byte 0
```

A host without efivarfs is reported `unsupported`; a missing, unreadable, or
malformed variable is reported `unknown` and is never treated as `enabled`.
If `SetupMode=1`, the state is reported `setup_mode` regardless of the
`SecureBoot` byte.

### 2. Kernel Lockdown (`lockdown=integrity`)

1. Ensure the kernel has the Lockdown LSM enabled (`CONFIG_SECURITY_LOCKDOWN_LSM=y`
   and the relevant integrity/confidentiality options for your kernel).
2. Add `lockdown=integrity` to the kernel command line in the bootloader, for
   example through your distribution's bootloader tooling (GRUB, systemd-boot,
   or `grubby`). Some distributions also require `lsm=lockdown,...` or use a
   firmware/EFI secure-boot-triggered default; follow that distribution's
   documented mechanism. Keep a known-good entry and console access.
3. Reboot and verify the active mode in brackets:

```bash
cat /sys/kernel/security/lockdown
# expected active token, e.g.: none [integrity] confidentiality
```

The parser requires exactly one valid bracketed token; malformed input such as
`[integrity] [none]` is `unknown`. If the interface is absent, Warden reports
`unsupported` (an issue when a minimum above `none` is configured). If it is
unreadable, unmounted, or unparseable, Warden reports `unknown`. Neither state
counts as meeting the profile. Displayed active modes render an unobserved mode
as `unknown` or `unsupported`; `none` is shown only for an observed `[none]`.
`minimum_lockdown` sets the threshold for `CIS-BOOT-2`, with a floor of
`integrity`: even if `minimum_lockdown = "none"`, an unlocked host fails
`CIS-BOOT-2`, and a host configured with `"confidentiality"` fails CIS when
only `integrity` is active.

### 3. Apply and verify

```bash
warden --check --strict --config /etc/warden/warden.toml
warden --doctor --config /etc/warden/warden.toml
scripts/hardening/verify_os_hardening.sh
```

`verify_os_hardening.sh` is read-only and reports `PROFILE_MET`,
`PROFILE_NOT_MET`, or `UNKNOWN` (exit 0/1/2 respectively). For fixture or image
inspection it accepts `WARDEN_SYS_ROOT=/path/to/sys`. A host without an efivars
directory is `unsupported` (`PROFILE_NOT_MET`); an existing efivars directory
whose `SecureBoot`/`SetupMode` variables are missing, unreadable, or malformed
is `unknown` (exit 2), matching the daemon. On a live host (`/sys`), the
script verifies the efivarfs (`de5e81e4`) and securityfs (`73636673`) filesystem
magic with `stat -f -c '%t'` before reading each efivar and the lockdown file;
fixture roots supplied via `WARDEN_SYS_ROOT` are exempt because they live on
ordinary test filesystems. The script splits lockdown content into
whitespace-separated tokens and requires exactly one fully bracketed valid token
(so adjacent text such as `foo[integrity]bar` is rejected), and never invokes
bootloader, key, IMA, or device-mapper tools.

`warden --doctor` prints the posture tier, per-component statuses, IMA evidence
detail, dm-verity status and mount/table evidence, and active issue keys.
Warden's hardening tiers are:

- **Hardened** — Secure Boot enabled, lockdown at least `max(minimum_lockdown,
  integrity)`, IMA active with complete evidence (runtime measurement count
  > 1, zero violations, readable measurements, and a SHA-256/384/512 hash), plus
  verified active dm-verity when `require_dm_verity = true`.
- **Baseline** — the configured Secure Boot and lockdown minimums are met
  (when `require_ima = true`, IMA evidence must be complete with count > 1;
  when `require_dm_verity = true`, dm-verity must be verified active).
- **Standard** — a known required control failure was observed (Secure Boot
  disabled/setup-mode/unsupported while required; lockdown below minimum or
  unsupported while required; IMA violations; required IMA boot-aggregate-only
  or unsupported; corrupted dm-verity status; or required dm-verity
  absent/unmounted/unsupported).
- **Unknown** — evidence is missing, unreadable, or inconclusive; never
  promoted to Baseline or Hardened. This includes incomplete evidence for a
  required IMA control and required dm-verity evidence that is `unknown`.

IMA violations are always reported as High when observed, even though
`require_ima` defaults to false. Corrupted dm-verity status is likewise always
reported as High.

## Optional: IMA posture

Warden reads `/sys/kernel/security/ima` through securityfs and reports per-file
status as `readable`, `permission_denied`, `missing`, or `unreadable`.

- A missing securityfs mount is `unknown`; securityfs without an `ima` entry is
  `unsupported`.
- Only kernel-provided in-directory algorithm symlinks for the measurement
  files are followed; unexpected, escaping, or cyclic symlinks are refused.
- `ascii_runtime_measurements` and `binary_runtime_measurements` are
  append-only kernel streams that routinely exceed 512 KiB on production
  hosts. Warden reads a bounded 16 KiB leading prefix instead of rejecting
  large files, and discovers the hash algorithm from that prefix. Parsing
  decodes through the last complete newline and falls back to lossy UTF-8, so a
  multi-byte filename split at the 16 KiB boundary never hides the hash
  algorithm. A multi-MiB measurement log therefore remains `readable`.
- `runtime_measurements_count` and `violations` unreadable or malformed remain
  `None`, never fabricated as zero.
- `evidence_complete` requires IMA active, `runtime_measurements_count > 1`
  (the kernel always records a single `boot_aggregate` entry even with no IMA
  policy; that alone is not complete evidence), concrete zero violations,
  readable ASCII measurements, and a discovered hash algorithm. The write-only
  `policy` file is reported but not required.
- A host with IMA active but `measurement_count <= 1` emits
  `ima_no_runtime_measurements` (`Medium` when `require_ima = false`, `High`
  when `require_ima = true`) and `CIS-IMA-1` is `Warn` (or `Fail` when
  required), never `Pass`.
- A weak hash algorithm (`sha1` or `md5`) emits `ima_weak_hash_algorithm`
  (`Medium`) and blocks `Hardened`, which requires `sha256`, `sha384`, or
  `sha512`.
- `ima_policy=` and `ima_appraise=` from `/proc/cmdline` are reported as
  boot-time arguments only; they are not runtime proof of enforcement.

Typical hosts expose the measurement files root-only (`0440 root:root`). An
unprivileged Warden service therefore reports permission-denied evidence as
incomplete/unknown rather than passing. Grant read access only through a
site-approved, least-privilege mechanism; Warden does not change permissions or
IMA policy. To require IMA, set `require_ima = true` after validating that the
service account can read complete evidence on a test host.

## Optional: dm-verity (appliance/immutable hosts)

Warden inspects `/sys/block/dm-*` metadata and queries the kernel read-only.
`dm/uuid` is an arbitrary user-supplied label accepted by `DM_DEV_CREATE`; it is
read for metadata completeness only and never proves dm-verity. A mapping is
verified only when:

- the `dm_verity` kernel module is present,
- the active table returned via `DM_TABLE_STATUS` is non-empty and **every**
  target is literally `"verity"` with status character `V` (valid); a mixed
  table (for example `verity` beside `linear` or `zero`) is never accepted as
  verity, any `verity` target with status `C` anywhere in the table marks the
  device `Corrupted`, emits a High `dm_verity_corrupted` issue, and makes
  `CIS-VERITY-1` `Fail` (it is never `Active`), and any unknown/invalid status
  on a `verity` target leaves that table incomplete (`unknown`).

`verity_devices` lists verified mappings, `verity_mounts` records verified
devices as `"<dm-name>:<mount-point>"`, and `corrupted_devices` lists corrupted
mappings. Mount binding is cross-checked against `/proc/self/mountinfo` (on
procfs) by matching each verified device's `dev` major:minor to the
**effective (last) record** for `/` or `/usr`; an earlier read-only verity
record shadowed by a later writable overmount on the same mount point does not
count. `system_mount_verified` is true only when the effective `/` or `/usr`
mount is read-only and backed by a verified device. `table_status_verified` is
true only when target type and status were read completely for every examined
device.

Missing or unreadable dm metadata, or an inaccessible `/dev/mapper/control`,
with no verified target is reported `unknown`, never `active` or `absent`. A
non-verity target (including one carrying a `CRYPT-VERITY-*` UUID) is `absent`.
No dm devices with the module loaded is `absent`; no dm devices without the
module is `unsupported`; the `dm/name` value never proves verity even with a
`verity*` prefix.

With `require_dm_verity = true`, a genuine verity mapping that backs no
read-only `/` or `/usr` mount is reported `Unmounted` with a High
`dm_verity_unmounted_required` issue; missing mountinfo is `Unknown`. With the
default `false`, the posture is still reported but does not gate the tier except
for a corrupted target, which is always a known failure. dm-verity is built
into the image and device-mapper tables by the image pipeline; Warden does not
create or alter them. Set `require_dm_verity = true` only for fleets whose
images guarantee a verity system mount and after testing the service account's
read access (the control node is typically `0600 root:root`, so an unprivileged
daemon reports `Unknown`).

## Where posture appears

- **Runtime findings:** `endpoint:os_posture` (report-only), deduplicated by
  active issue key; a resolved key can re-emit if it regresses. The IMA
  violation counter is tracked separately: if `violation_count` increases
  while `ima_violations` is still active, the issue is re-emitted so a
  growing violation stream is not hidden by deduplication. `reset()` clears
  both active keys and the tracked counter.
- **`warden --doctor`:** tier, policy, Secure Boot, lockdown, IMA evidence,
  dm-verity status/mount/table evidence, and active issues.
- **CIS audit:** `CIS-BOOT-1`, `CIS-BOOT-2`, `CIS-IMA-1`, `CIS-VERITY-1`
  (18 checks total). CIS evaluates the configured `[os_hardening]` policy;
  `CIS-BOOT-2` reports against `max(minimum_lockdown, integrity)` and never
  passes a host configured with `minimum_lockdown = "none"` while unlocked.
  `CIS-IMA-1` passes only with count > 1 and complete evidence (`Warn`/`Fail`
  for boot-aggregate-only). `CIS-VERITY-1` is `Fail` for corrupted status.
  Missing/unreadable evidence is `Unknown`, never `Pass`.
- **Config reload and posture worker:** SIGHUP reload propagates the reloaded
  `[os_hardening]` policy into the cloud posture worker context; periodic
  posture uploads use the current detector configuration rather than a
  startup snapshot.
- **Cloud posture:** optional `os_hardening` object on
  `POST /api/v1/agent/posture`; older peers that omit it remain compatible.
  dm-verity now includes `verity_mounts`, `corrupted_devices`,
  `system_mount_verified`, and `table_status_verified`.
- **Baseline/drift:** `os_secure_boot`, `os_lockdown`, `os_ima`, and
  `os_dm_verity` host capabilities; only verified evidence is `Verified`.
  Active IMA integrity violations map to `Unavailable` (not `Unknown`), and
  corrupted/unmounted/absent dm-verity maps to `Unavailable`.

## Explicit non-claims

- This profile is deployment guidance and attestation, **not enforcement**.
  Warden cannot make a host boot with Secure Boot or lockdown enabled.
- No automatic bootloader, kernel command line, Secure Boot key, IMA policy, or
  dm-verity table changes are performed or supported by Warden.
- A posture tier or CIS score is not a security certification and does not
  change the existing `0.1.0-rc.10` qualification boundary. On the rc.10
  artifact/object five guest-kernel rows passed from scratch (253 PASS / 0
  FAIL / 0 BLOCKED each; 1,265 PASS total) with all 30 BPF-LSM hooks attached
  (one explicit `NOT_RUN` containment-armed `lsm/socket_create` check per
  guest is not counted as PASS); the standalone egress matrix `PASS`ed 96/96
  and the standalone kill-responder edge matrix `PASS`ed 49/49 on one Debian
  13 guest; the bare-host row `PASS`ed 57/0/0/0 with host config unchanged on
  Debian 13 kernel `6.12.122+deb13-amd64`; the clean-host installer/operator
  row `PASS`ed 84/0/0 across reboot on a fresh disposable Debian 13 VM;
  `evidence/rc10-kernel-matrix/TOTALS.txt` records `pass=1551 fail=0
  blocked=0`; and qualification campaign Phases 1–4 were closed out under
  `evidence/rc10-qualification-campaign/` with harness-only amendments 4–7
  and no artifact/object byte change: Phase 1 E2E 3/3 rc=0; Phase 2
  containment original `PARTIAL` 156/0/4 retained and final `PASS` 163/0/0,
  cleanup PASS, 1 retained note; Phase 3 remote actions original `PARTIAL`
  50/1 retained and final `PASS` 51/51, cleanup PASS; focused posture/CIS
  failed attempt 1 preserved and final `PASS` 5/5, cleanup PASS; Wave-5 OS
  hardening and tracefs `PASS` 27/27, cleanup PASS on one disposable UEFI
  Debian 13 VM; Phase 4 FPFN 141/141 units as bounded harness execution
  evidence only, not official Phase 4 TP/FN/TN/FP evidence. The 24 h synthetic
  soak completed **`FAIL`** on this exact rc.10 artifact/object, solely on
  `soak.memory` (+27.4% vs the unchanged ≤25% bound: baseline 56,484 KB →
  final 71,964 KB, max 73,184 KB, tail slope 478.28 KB/h; other 14 criteria
  `PASS`, 1,441 samples, actual 86,499 s; pre-registered unchanged in
  `docs/release/RC10_SOAK_PLAN.md`; raw evidence under
  `evidence/rc10-qualification-campaign/rc10-soak-24h/result/`; raw
  `RESULT.txt` retains the shared analyzer's stale legacy `=== RC.2 SOAK RESULT
  ===` header; no threshold changed; rc.10 frozen/unqualified). Frozen rc.9 evidence
  (`93456cbe…` / `c050b2e6…`) applies only to that historical artifact/object
  and does not transfer. The current rebuilt working-tree object is 2,249,120
  bytes, SHA-256
  `c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6`, FNV-1a
  `c05189a4cf75ef6d` (84 program sections / 90 symbols / 75 logical programs /
  thirty BPF-LSM hooks; `bpf/.built-from` source digest
  `2b64f01cdfd2cd7fd4df3e569d9b9a827b455c0dd144a35455354819714f4be3`) and has
  **not been requalified as a whole**: live production WardenCloud/SENTINEL
  delivery, E-09 forced insert refusal, official Phase 4 TP/FN/TN/FP
  adjudication and 24 h real-environment false-positive/availability
  measurement remain `NOT_RUN` on the current Release Candidate 10 object, and
  the closeout `PASS` rows are bounded to their recorded disposable VM(s),
  local WardenCloud loopback fixture and one-kernel conditions; production
  remains `NOT QUALIFIED`. No rc.10 tag, package, published artifact or
  qualification record is claimed. An unpublished, unqualified portable candidate binary
  (`target/release/warden`, 11,155,672 bytes, SHA-256
  `9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`, max
  `GLIBC_2.34`) embeds the rc.10 object and is not a qualification artifact.
- IMA hash strength is reported and gated for the `Hardened` tier (`sha1`/`md5`
  warn and cannot reach `Hardened`), but Warden does not enforce IMA policy or
  validate the cryptographic implementation of the kernel's hash algorithms.
