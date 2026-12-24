# rc.10 kernel-matrix excluded attempts and reconciled totals

Date (UTC): 2026-12-23

`TOTALS.txt` is reconciled to the final passing qualification rows only:

```
pass=1551 fail=0 blocked=0
```

Breakdown: five guest-kernel rows × 253 = 1,265; standalone egress matrix 96;
standalone kill-responder edge matrix 49; bare-host row 57; clean-host
installer/operator row 84 (preboot 61 + postboot 23). Total = 1,551 PASS /
0 FAIL / 0 BLOCKED on the exact rc.10 artifact `9a08ad49…` / object
`c050b2e6…`.

Preserved raw failed intermediate attempts are **excluded** from the reconciled
PASS totals and are never counted as PASS:

| Preserved attempt | Raw result | Cause / disposition |
| :--- | :--- | :--- |
| `w-rc10v1-ubu22-attempt1-harness-timeout/` | 250 PASS / 3 FAIL / 0 BLOCKED (`verdict=FAIL`) | Fresh guest booted with only CPU0 online; fixed 10–12 s harness waits expired before the ~16 s rc.10 event-loop tick flushed counters/findings. Harness-only bounded polling amendments in `AMENDMENT-001-harness-log-waits.md`; rerun on a fresh 2-vCPU guest passed 253/0/0. |
| `bare-host-rc10-attempt1-missing-mountpoint/` | 39 PASS / 0 FAIL / 0 BLOCKED, `row_rc=32`, `verdict=FAIL` | Wrapper masked `/etc/warden` on a fresh VM that lacked the directory; harness-only mountpoint creation and `PRETTY_NAME` extraction fix (`run_bare_host_rc10.sh` `e89e8767…`); rerun passed 57/0/0/0 with host config unchanged. |
| `clean-host-rc10-attempt1-staging-path/` | BLOCKED before install | Harness staging path precondition; corrected staging path. |
| `clean-host-rc10-attempt2-postboot-pipefail/` | preboot 61 PASS / 0 FAIL / 0 BLOCKED; postboot 22 PASS / 1 FAIL / 0 BLOCKED | `journalctl ... \| grep -q` under `pipefail` produced a SIGPIPE false failure though the journal recorded `ARMED`; harness-only journal read fix in `AMENDMENT-002-cleanhost-journal-pipefail.md`; rerun on a fresh VM passed 84/0/0. |
| `clean-host-rc10-attempt3-staging-dir-perms/` | preboot 59 PASS / 2 FAIL / 0 BLOCKED | `tar ... .` copied staging-directory mode 0775 onto `/root/qual`; Warden correctly refused the group-writable trusted-config ancestor. Harness-only staging metadata correction; rerun on a fresh VM passed 84/0/0. |

None of these attempts changed the rc.10 artifact/object. All amendments were
qualification-harness-only and are recorded before the successful reruns.
