# WARDEN OS Hardening Profile — Secure Boot + lockdown=integrity

This document is the deployment hardening profile for WARDEN `0.1.0-rc.8`.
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
default for this profile. When `require_dm_verity = true`, an absent or
unsupported dm-verity mapping is a known failure (`Standard`) and inconclusive
verity evidence leaves the tier `Unknown`; with the default `false` it is
reported without gating the tier. It is intended for appliance/immutable-image
hosts.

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
| `minimum_lockdown` | `"integrity"` | Minimum accepted lockdown mode (`none`, `integrity`, `confidentiality`); also the threshold used by `CIS-BOOT-2`. |
| `require_secure_boot` | `true` | Missing/disabled/setup-mode Secure Boot raises issues. |
| `require_ima` | `false` | Require active IMA with evidence; violations are always reported when observed. |
| `require_dm_verity` | `false` | Require an active dm-verity mapping (module present and `CRYPT-VERITY-`/`VERITY-` UUID); absent/unsupported gates `Hardened`/`Baseline`, unknown leaves the tier `Unknown`. |

### Evidence integrity

Every probe opens its kernel file with `O_NOFOLLOW` and checks the opened
descriptor with `fstatfs`. Secure Boot evidence must reside on efivarfs,
lockdown/IMA evidence on securityfs, dm-verity metadata and module evidence on
sysfs, and `/proc/cmdline` on procfs. A regular file on another filesystem
(for example a tmpfs or ext4 file bind-mounted over `/sys/kernel/security`)
does not match and is reported `unknown`, never `enabled`/`active`.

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

If the interface is absent, Warden reports `unsupported` (an issue when a
minimum above `none` is configured). If it is unreadable or unparseable,
Warden reports `unknown`. Neither state counts as meeting the profile.
`minimum_lockdown` also sets the threshold for `CIS-BOOT-2`, so a host
configured with `"confidentiality"` fails CIS when only `integrity` is active.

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
is `unknown` (exit 2), matching the daemon. The script reads only efivarfs and
securityfs and never invokes bootloader, key, IMA, or device-mapper tools.

`warden --doctor` prints the posture tier, per-component statuses, IMA evidence
detail, dm-verity status, and active issue keys. Warden's hardening tiers are:

- **Hardened** — Secure Boot enabled, lockdown at least `integrity`, IMA
  active with readable evidence, zero violations, and a known hash algorithm,
  plus active dm-verity when `require_dm_verity = true`.
- **Baseline** — the configured Secure Boot and lockdown minimums are met
  (and IMA meets policy if `require_ima = true`, and dm-verity is active if
  `require_dm_verity = true`).
- **Standard** — a known required control failure was observed (Secure Boot
  disabled/setup-mode/unsupported while required, lockdown below minimum or
  unsupported while required, IMA violations, required IMA unsupported, or
  required dm-verity absent/unsupported).
- **Unknown** — evidence is missing, unreadable, or inconclusive; never
  promoted to Baseline or Hardened. This includes required dm-verity evidence
  that is `unknown`.

IMA violations are always reported as High when observed, even though
`require_ima` defaults to false.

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
  large files, and discovers the hash algorithm from that prefix; a multi-MiB
  measurement log therefore remains `readable`.
- `runtime_measurements_count` and `violations` unreadable or malformed remain
  `None`, never fabricated as zero.
- `evidence_complete` requires IMA active, a concrete measurement count,
  concrete zero violations, readable ASCII measurements, and a discovered hash
  algorithm. The write-only `policy` file is reported but not required.
- `ima_policy=` and `ima_appraise=` from `/proc/cmdline` are reported as
  boot-time arguments only; they are not runtime proof of enforcement.

Typical hosts expose the measurement files root-only (`0440 root:root`). An
unprivileged Warden service therefore reports permission-denied evidence as
incomplete/unknown rather than passing. Grant read access only through a
site-approved, least-privilege mechanism; Warden does not change permissions or
IMA policy. To require IMA, set `require_ima = true` after validating that the
service account can read complete evidence on a test host.

## Optional: dm-verity (appliance/immutable hosts)

Warden inspects `/sys/block/dm-*` metadata read-only. A mapping is active only
when the `dm_verity` kernel module is present **and** its `dm/uuid` starts with
`CRYPT-VERITY-` or `VERITY-`. The mapping name (`dm/name`) is read to assess
metadata completeness only; a name that merely starts with `verity` never
proves dm-verity. Missing or unreadable dm metadata with no verified mapping is
reported `unknown`, never `absent`; no dm devices with the module loaded is
`absent`, and no dm devices without the module is `unsupported`. dm-verity is
built into the image and device-mapper tables by the image pipeline; Warden
does not create or alter them. Set `require_dm_verity = true` only for fleets
whose images guarantee a verity mapping and after testing the service
account's read access; the requirement then gates the tier as described above.

## Where posture appears

- **Runtime findings:** `endpoint:os_posture` (report-only), deduplicated by
  active issue key; a resolved key can re-emit if it regresses. The IMA
  violation counter is tracked separately: if `violation_count` increases
  while `ima_violations` is still active, the issue is re-emitted so a
  growing violation stream is not hidden by deduplication. `reset()` clears
  both active keys and the tracked counter.
- **`warden --doctor`:** tier, policy, Secure Boot, lockdown, IMA evidence,
  dm-verity, and active issues.
- **CIS audit:** `CIS-BOOT-1`, `CIS-BOOT-2`, `CIS-IMA-1`, `CIS-VERITY-1`
  (18 checks total). CIS evaluates the configured `[os_hardening]` policy;
  `CIS-BOOT-2` reports against the configured `minimum_lockdown` (not a
  hardcoded `integrity`). Missing/unreadable evidence is `Unknown`, never
  `Pass`.
- **Config reload and posture worker:** SIGHUP reload propagates the reloaded
  `[os_hardening]` policy into the cloud posture worker context; periodic
  posture uploads use the current detector configuration rather than a
  startup snapshot.
- **Cloud posture:** optional `os_hardening` object on
  `POST /api/v1/agent/posture`; older peers that omit it remain compatible.
- **Baseline/drift:** `os_secure_boot`, `os_lockdown`, `os_ima`, and
  `os_dm_verity` host capabilities; only verified evidence is `Verified`.

## Explicit non-claims

- This profile is deployment guidance and attestation, **not enforcement**.
  Warden cannot make a host boot with Secure Boot or lockdown enabled.
- No automatic bootloader, kernel command line, Secure Boot key, IMA policy, or
  dm-verity table changes are performed or supported by Warden.
- A posture tier or CIS score is not a security certification and does not
  change the existing `0.1.0-rc.8` qualification boundary: privileged
  compatibility, armed enforcement, containment, live delivery, and soak rows
  remain `NOT_RUN` on the current built object.
- IMA hash algorithm discovery is informational (for example `sha1` is surfaced
  as observed); Warden does not claim a minimum digest strength.
