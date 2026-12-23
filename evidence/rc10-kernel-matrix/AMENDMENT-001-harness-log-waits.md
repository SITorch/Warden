# rc.10 kernel-matrix harness amendment 001 — log-wait bounds

Date (UTC): 2026-12-23
Affected artifact/object: **none** — `target/release/warden` remains SHA-256
`9a08ad491601a9ef9000f371316d7ceef47e1136a985f54b502a8607fe561596`; object
`c050b2e61ce9b66f0e5545956398e2cd04d8f245cee4fb4df3adb1da842d4db6` unchanged.
This is a qualification-harness-only change.

## What happened

The first Ubuntu 22.04 row (`w-rc10v1-ubu22`) produced
`250 PASS / 3 FAIL / 0 BLOCKED`. The failed checks were only log/counter waits:

- `guard.shadow_record` — looked for `medium endpoint:access_denied` for 10 s;
- `counter.shadow_hit` — read `$WORK/shadow.log` after a fixed `sleep 12`;
- `counter.armed_denial` — read the agent logs after a fixed `sleep 12`.

The VM came up with only CPU0 online (`smpboot: do_boot_cpu failed(-1) to
wakeup CPU#1`, `nproc=1`, `/sys/devices/system/cpu/online=0`) even though
`limits.cpu="2"`. On that single vCPU the daemon's event-loop tick took about
16 s (its 10 s protected-set tick plus the per-tick inventory pass), so the
fixed wait expired before the first tick flushed the counters/findings. The raw
daemon logs preserved under
`evidence/rc10-kernel-matrix/w-rc10v1-ubu22-attempt1-harness-timeout/raw/`
show the expected lines were emitted seconds after the harness failed:

- `raw/egress-shadow.log`: `egress: allow_hit=0 shadow_deny=1 armed_denied=0 ...`
  and later `armed_denied=3 ... (VERIFIED DENIAL(S) ...)`;
- `raw/warden-final.log`: `medium endpoint:access_denied` (shadow read) and
  `high endpoint:access_denied` (armed refusals).

All enforcement checks passed in that attempt; the three failures are classified
as harness timing bounds, not product defects. The raw failed attempt directory
is preserved untouched alongside this amendment.

## Change

Two harnesses now poll for the same asserted condition with a bounded 60 s
wait instead of fixed 10 s/12 s waits:

- `scripts/qualification/inode_guard_live.sh`:
  `wait_for 10` for the medium and high `endpoint:access_denied` records became
  `wait_for 60` (same patterns, same pass/fail conditions).
- `scripts/phase6_privileged_validation.sh`:
  the two `sleep 12` + `grep` blocks became bounded 60 × 1 s polls for
  `shadow_deny=[1-9]` and `armed_denied=[1-9]` (same patterns, same
  pass/fail conditions and messages).

No check was removed or weakened; the property asserted is identical and the
bounded timeout is still finite. The harness hashes after this amendment:

```
49478fa66ee1ccf1aed913c94d673085cfba7cd67b9a4a04c773ae492928fada  scripts/qualification/inode_guard_live.sh
cd12606dfa7a1d0c4504fc5e2b8ebfd66c9f3110ef51df055774424bf85a53ea  scripts/phase6_privileged_validation.sh
```

`scripts/qualification/guest_row.sh` and `scripts/qualification/run_guest_matrix.sh`
were not changed by this amendment.

## Rerun

A fresh Ubuntu 22.04 VM was launched from the same image fingerprint
`ec48986f85a2e1b8e62fa402bf22f4b7b464891b111e928e123d7f0dc1531565`; it came up
with both configured vCPUs online (`nproc=2`, `online=0-1`). The complete guest
row was rerun from scratch on the unchanged artifact and object:

- result: `253 PASS / 0 FAIL / 0 BLOCKED` (all five harnesses rc=0);
- evidence: `evidence/rc10-kernel-matrix/w-rc10v1-ubu22/`.

The earlier Debian 12, Debian 13 and Rocky Linux 9 rows remain valid on the same
unchanged artifact/object; they ran with the pre-amendment fixed waits and all
passed, and the amended checks assert the same conditions with a longer bound.
