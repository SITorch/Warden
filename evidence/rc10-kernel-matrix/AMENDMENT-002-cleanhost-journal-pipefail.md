# rc.10 kernel-matrix harness amendment 002 — clean-host journal check

Date (UTC): 2026-12-23
Affected artifact/object: **none** — `target/release/warden` remains SHA-256
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`; object
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` unchanged.
This is a qualification-harness-only change.

## What happened

Clean-host qualification is an installer/operator row split across a real VM
reboot. Three raw attempts are preserved (none involved a product defect):

1. `clean-host-rc10-attempt1-staging-path/` — the host staging command placed
   the candidate at `/root/qual/target/release/warden` instead of
   `/root/qual/warden`. The driver blocked at its artifact precondition before
   installing anything (`39 PASS / 0 FAIL / 0 BLOCKED` in the bare-host row was
   already complete; clean-host itself stopped at `BLOCKED` before install).
2. `clean-host-rc10-attempt2-postboot-pipefail/` — the complete pre-reboot row
   passed `61/0/0`, the VM rebooted with a changed boot id, and the post-reboot
   row scored `22 PASS / 1 FAIL / 0 BLOCKED`. The only failure was
   `cleanhost.postboot.armed`. The raw post-reboot journal captured in the same
   run contains the real line at `17:32:53.274`:
   `enforce: staged 6 guarded inode(s) ... (ARMED — denials return -EPERM)`
   and the guard-denial, authorized-uid, content-unchanged, no-deadman and
   `Result=success` checks all passed. The failure was a shell-pipeline bug:
   `journalctl ... | grep -q 'ARMED'` ran under `set -o pipefail`; `grep -q`
   exited at the first match, `journalctl` received SIGPIPE on the large
   post-reboot journal, and the pipeline returned failure although the pattern
   matched. The same `journalctl | grep -q` pattern existed latency-prone in
   `cleanhost-rc10-run.sh`'s `journal_has()` helper.
3. `clean-host-rc10-attempt3-staging-dir-perms/` — a tar staging shortcut copied
   the host staging directory's `.` entry into `/root/qual`, making that trusted
   ancestor owned by uid/gid 1000 with mode 0775. Warden correctly refused
   `/root/qual/custom-armed.toml` and `custom-shadow.toml` with
   `intermediate ancestor directory mode 0775 is group writable`. All other
   pre-reboot checks passed (`59 PASS / 2 FAIL`). The artifact was correct; the
   staging step was fixed to keep `/root/qual` root:root 0755.

All failed attempts preserved their raw logs, environment, and the verbatim
driver copies used at failure. No artifact, object, policy, or production code
changed between attempts.

## Change

Harness only:

- `evidence/rc10-kernel-matrix/clean-host-rc10/drivers/cleanhost-rc10-run.sh`:
  `journal_has()` now consumes the full `journalctl` output through `grep -E`
  without `-q`, avoiding SIGPIPE under `pipefail`.
- `evidence/rc10-kernel-matrix/clean-host-rc10/drivers/cleanhost-rc10-postboot.sh`:
  added `journal_has_armed()` with the same full-stream read and a bounded 30 s
  wait (`wait_until 30 journal_has_armed`) before asserting the current-boot
  `ARMED` startup line.

Post-amendment driver hashes:

```
1af0526de07ee0cec941d032dd643ea7ec0632a80b2707d496d5d7612f8d57bc  cleanhost-rc10-run.sh
fb920d77633b88c038554cff9bfa0f2ffc70d75baaecf02cc1ebb991f96fc080  cleanhost-rc10-postboot.sh
```

## Successful rerun

A fresh disposable Debian 13 VM (`w-rc10v1-clean`, image fingerprint
`66057419f2a4ca7c7a36e1c01e2f9010b7a0dcf6ac169b4901547f581ee15aff`) was used on
the unchanged artifact/object:

- pre-reboot: `61 PASS / 0 FAIL / 0 BLOCKED`, including armed guarded-file
  denial, SIGHUP disarm/re-arm, invalid-reload refusal, invalid-restart
  deadman, and recovery;
- real reboot: boot id changed from `0dc68e70-7e1f-416e-9c09-45f1a9ece01a` to
  `2f773b37-1ff8-435b-b74f-51d449238642`;
- post-reboot: `23 PASS / 0 FAIL / 0 BLOCKED`, including persisted tracefs
  grant, armed denial, unchanged guarded content, clean journal, and the
  shipped uninstaller with tracefs restore;
- combined row: `84 PASS / 0 FAIL / 0 BLOCKED`, verdict PASS;
- evidence: `evidence/rc10-kernel-matrix/clean-host-rc10/`.

The VM was deleted after evidence capture.
