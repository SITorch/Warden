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
default for this profile. dm-verity never gates the hardening tier; it is
intended for appliance/immutable-image hosts.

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
| `minimum_lockdown` | `"integrity"` | Minimum accepted lockdown mode (`none`, `integrity`, `confidentiality`). |
| `require_secure_boot` | `true` | Missing/disabled/setup-mode Secure Boot raises issues. |
| `require_ima` | `false` | Require active IMA with evidence; violations are always reported when observed. |
| `require_dm_verity` | `false` | Require an active dm-verity mapping; observed status is always reported. |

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

### 3. Apply and verify

```bash
warden --check --strict --config /etc/warden/warden.toml
warden --doctor --config /etc/warden/warden.toml
scripts/hardening/verify_os_hardening.sh
```

`verify_os_hardening.sh` is read-only and reports `PROFILE_MET`,
`PROFILE_NOT_MET`, or `UNKNOWN` (exit 0/1/2 respectively). For fixture or image
inspection it accepts `WARDEN_SYS_ROOT=/path/to/sys`.

`warden --doctor` prints the posture tier, per-component statuses, IMA evidence
detail, dm-verity status, and active issue keys. Warden's hardening tiers are:

- **Hardened** — Secure Boot enabled, lockdown at least `integrity`, and IMA
  active with readable evidence, zero violations, and a known hash algorithm.
- **Baseline** — the configured Secure Boot and lockdown minimums are met
  (and IMA meets policy if `require_ima = true`).
- **Standard** — a known required control failure was observed (Secure Boot
  disabled/setup-mode/unsupported while required, lockdown below minimum or
  unsupported while required, IMA violations, or required IMA unsupported).
- **Unknown** — evidence is missing, unreadable, or inconclusive; never
  promoted to Baseline or Hardened.

IMA violations are always reported as High when observed, even though
`require_ima` defaults to false.

## Optional: IMA posture

Warden reads `/sys/kernel/security/ima` through securityfs and reports per-file
status as `readable`, `permission_denied`, `missing`, or `unreadable`.

- A missing securityfs mount is `unknown`; securityfs without an `ima` entry is
  `unsupported`.
- Only kernel-provided in-directory algorithm symlinks for the measurement
  files are followed; unexpected, escaping, or cyclic symlinks are refused.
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

Warden inspects `/sys/block/dm-*` metadata read-only. A mapping is active when
its UUID starts with `CRYPT-VERITY-`/`VERITY-` or its name starts with `verity`
(case-insensitive). Missing or unreadable dm metadata with no verified mapping
is reported `unknown`, never `absent`. dm-verity is built into the image and
device-mapper tables by the image pipeline; Warden does not create or alter
them, and dm-verity status does not gate the hardening tier. Set
`require_dm_verity = true` only for fleets whose images guarantee a verity
mapping and after testing the service account's read access.

## Where posture appears

- **Runtime findings:** `endpoint:os_posture` (report-only), deduplicated by
  active issue key; a resolved key can re-emit if it regresses.
- **`warden --doctor`:** tier, policy, Secure Boot, lockdown, IMA evidence,
  dm-verity, and active issues.
- **CIS audit:** `CIS-BOOT-1`, `CIS-BOOT-2`, `CIS-IMA-1`, `CIS-VERITY-1`
  (18 checks total). Missing/unreadable evidence is `Unknown`, never `Pass`.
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
