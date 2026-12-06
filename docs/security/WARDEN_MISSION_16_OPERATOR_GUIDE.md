# WARDEN MISSION 16 — Operator Guide

Scope: the current `Warden/` tree after Mission 16. Every command below is a
real command against this repository. Commands that need root are marked; all
kernel-loading and traffic commands must be run only in a disposable VM or
equivalent isolated harness, never on a host you need.

Status words are deliberate: `PASS`, `FAIL`, `BLOCKED`, `UNKNOWN`, `NOT_RUN`,
`NOT_APPLICABLE` and `PARTIAL`. A planner that did not call `bpf()` must never be
called a live attach; a capability that was not measured is `UNKNOWN`, not a
pass.

---

## 1. What did Mission 16 change, and what did it deliberately not change?

M16 added one configuration engine, a preview-first installer, schema anchoring,
and CLI operations around the **same** `Config` the daemon already loads. It did
not add a second health system, a second telemetry path, a new SENTINEL protocol,
or a new BPF object. The M15 object remains 1,243,776 bytes with SHA-256
`5e0508c09746ff3e96234fca65a5cc658efc3c8c266e1006ef0c720bbf0e7e4a`.
The M15 clock lineage and whole-batch rejection contract remain in force.

```sh
cd /path/to/Warden
sha256sum bpf/warden.bpf.o
cargo test --offline
make test-cli
```

## 2. Which profile should I choose, and what does each one enable?

| Profile | Use when | Enabled | Deliberately disabled |
|---|---|---|---|
| `essential` | first deployment / unfamiliar host | core exec, file, module, mount, persistence and protected-pid detection; journal | C2, socket snapshot, volume counters, all enforcement |
| `balanced` | ordinary server or workstation | essential + bounded C2 cadence + bounded `/proc` socket snapshot; volume only if all measured prerequisites are `VERIFIED` | BPF-LSM arm, cgroup egress, kill responders |
| `advanced` | you will tune thresholds and allowlists by hand | balanced + all expert rule knobs serialized; shorter snapshot cadence | same enforcement as above |
| `hardened` | high-value host, but arming is a later decision | advanced + BPF-LSM readiness reporting when active | no invented guard path/uid, no arm, no kill responder |
| `custom` | reviewing a hand-tuned file | validates existing file in place | no automatic policy substitution |

All generated profiles write `schema_version = 1`, `mode = "observe"`, responders
off, `enforce.arm = false`, `egress.enabled = false`, `egress.arm = false`.

```sh
./target/release/warden --profile-list
./target/release/warden --profile-list --config-json
```

## 3. How do I generate a configuration without overwriting anything?

Generation prints a complete TOML document to stdout. Redirect it to a new file,
inspect it, and set safe permissions before using it.

```sh
./target/release/warden --profile balanced > /tmp/warden-balanced.toml
chmod 0640 /tmp/warden-balanced.toml
./target/release/warden --config-validate --strict --config /tmp/warden-balanced.toml
```

An unprivileged planner may leave `net_volume.enabled = false` because
`perf_gate=UNAVAILABLE` for its uid. That is a truthful `UNKNOWN`/unavailable
result, not a bug and not proof about the root daemon. The same document
validated as root may legitimately report `perf_gate=VERIFIED`.

## 4. How do I validate a configuration and understand the diagnostics?

```sh
./target/release/warden --config-validate --strict --config /etc/warden/warden.toml
./target/release/warden --config-validate --strict --config /etc/warden/warden.toml --config-json
make config-check        # repository sample, no kernel action
```

Each diagnostic names the field, the security consequence and the correction.
Examples that are intentionally fatal or warning-worthy:

- group/world-writable config (`0664`, `0666`) — writable by unprivileged users;
- unread keys with `--strict` — Warden would run its default, not your value;
- `net_volume.enabled = true` when BTF, cgroup v2, perf gate or a hook prototype
  is not verified for this process;
- `enforce.arm = true` while `bpf` is absent from the active LSM list;
- empty `app.cgroup_contains` while app-only egress/listen judgement is on.

To make the repository sample clean for a local check only, copy it and use
`chmod 0640`; do not change the tracked file's historical mode.

## 5. How do I dry-run a change without touching the kernel or service?

```sh
./target/release/warden --config-plan --config /etc/warden/warden.toml
./target/release/warden --config-plan --config /etc/warden/warden.toml --config-json
```

The output is explicitly `SIMULATION ONLY`. It lists enabled/disabled sensors,
required privileges and capabilities, operational risks and service actions. It
makes no `bpf()` call, sends no signal, starts/stops no service and contacts no
SENTINEL endpoint. For event-level dry runs use the existing
`warden --explain KIND --event K=V`, not `--config-plan`.

## 6. How do I migrate a legacy config safely?

A file without `schema_version` is treated as legacy version 0 and still loads.
Migration writes a timestamped backup, validates before and after, preserves
mode, and is idempotent once at version 1.

```sh
sudo cp -a /etc/warden /etc/warden.m16.backup.$(date -u +%Y%m%dT%H%M%SZ)
sudo /usr/local/sbin/warden --config-migrate --target-version 1 --config /etc/warden/warden.toml
sudo /usr/local/sbin/warden --config-validate --strict --config /etc/warden/warden.toml
```

A later target version, an ambiguous version, or a pre-migration validation
failure is refused; no write is attempted.

## 7. How do I detect configuration and host drift?

```sh
sudo /usr/local/sbin/warden --config-baseline /var/lib/warden/baseline.json \
  --config /etc/warden/warden.toml
sudo /usr/local/sbin/warden --config-drift /var/lib/warden/baseline.json --config-json
```

The baseline stores a non-cryptographic content fingerprint, mode, schema
version, kernel, measured capabilities and service state — no credential or
config body. Drift reports `PASS`, `DRIFT` or `UNKNOWN` per row and lists
in-memory policy, ring counters, spool and bridge delivery as `NOT MEASURED`.
Keep the baseline file operator-writable only.

## 8. How do I roll back safely?

```sh
sudo /usr/local/sbin/warden --config-rollback \
  --config /etc/warden/warden.toml \
  --from /etc/warden/warden.toml.pre-migration.<pid>.<timestamp>
```

Rollback validates the source before replacing anything, refuses a backup that
arms kill responders, LSM denial or egress denial, and writes a new safety
backup of the current file. It then runs `warden --check --strict` against the
restored path. If that check fails, restore the named safety backup manually;
do not force the unsafe backup into place.

## 9. How do I run the installation self-test?

```sh
make self-test
/usr/local/sbin/warden --self-test --config /etc/warden/warden.toml
/usr/local/sbin/warden --self-test --config /etc/warden/warden.toml --config-json
```

Read every status:

- `PASS` — the read-only check succeeded;
- `FAIL` — a real failure (for example writable config or wrong artifact digest);
- `UNKNOWN` — the fact could not be measured;
- `NOT_RUN` — deliberately not attempted (kernel sensor load, runtime startup,
  local event pipeline);
- `NOT_APPLICABLE` — no bridge configured, no installed systemd unit.

`--self-test` never loads BPF, starts/stops a service or contacts SENTINEL.

## 10. How do I install, reinstall or uninstall with the guided wizard?

```sh
make install-wizard PROFILE=balanced                  # preview only
sudo ./scripts/install_wizard.sh --unattended --profile balanced --self-test
sudo ./scripts/install_wizard.sh --unattended --profile hardened  # keeps existing config
sudo ./scripts/install_wizard.sh --unattended --uninstall
```

Default is a read-only preview; applying requires typing `INSTALL`, `--yes` or
`--unattended`. Existing configuration is preserved on reinstall and uninstall;
the uninstaller removes only Warden's binary, unit and docs. `systemctl` is
called only if you explicitly add `--enable-service`. For CI, use
`--test-mode` with **all** targets under `/tmp`; it refuses to enable services.
The initial unprivileged refusal and the `/tmp` test pass are both retained in
`Warden/evidence/m16/`.

## 11. How do I check the host, the running agent and the doctor claims?

```sh
/usr/local/sbin/warden --check --strict --config /etc/warden/warden.toml
/usr/local/sbin/warden --doctor
/usr/local/sbin/warden --health
/usr/local/sbin/warden --health --json
systemctl status warden
journalctl -u warden -n 100
```

`--check` reads policy only. `--doctor` reads procfs/sysfs/raw BTF only and
reports BTF, cgroup v2, perf gate, signal delivery and hook prototype presence;
it does not prove attach. `--health` reads `/proc` of the running agent and
prints `cannot see/…` lines where a map read or journal access would be needed.
Keep these boundaries distinct.

## 12. How do I validate six-hook eBPF and network volume in the lab?

Use the disposable VM only. The full commands and raw outputs are in
`scripts/LIVE_VALIDATION.md` §24 and `Warden/evidence/m16/M16_06`–`M16_10`.
The essential shape is:

```sh
virsh snapshot-list debian13
ssh <lab-user>@<lab-vm-ip> 'uname -r; systemctl show warden -p MainPID -p NRestarts --no-pager'
ssh <lab-user>@<lab-vm-ip> \
  'cd <lab-home>/m15/build && PATH="$HOME/.cargo/bin:$PATH" \
   CARGO_TARGET_DIR=<lab-home>/m15/target cargo build --release --offline'
ssh <lab-user>@<lab-vm-ip> \
  'sudo <lab-home>/m15/target/release/warden --config-validate --strict \
   --config <lab-home>/m16/live/warden.toml'
ssh <lab-user>@<lab-vm-ip> \
  'sudo -n nohup <lab-home>/m15/target/release/warden \
   --config <lab-home>/m16/live/warden.toml --debug > <lab-home>/m16/live/agent.log 2>&1 &'
ssh <lab-user>@<lab-vm-ip> 'sudo -n bpftool prog show | grep warden_vol_'
ssh <lab-user>@<lab-vm-ip> 'sudo -n kill <exact-throwaway-pid>; sudo -n rmdir /sys/fs/cgroup/m16traffic'
```

Assert after cleanup that the installed service is active with unchanged
`MainPID`/`NRestarts`, four volume programs, two volume maps, and unchanged
binary/config/object hashes. Recovery path if the VM is damaged:
`virsh snapshot-revert debian13 m15_baseline` (not used in M16).

## 13. How do I check the SENTINEL boundary without claiming live delivery?

```sh
python3 scripts/live_bridge_check.py selftest
cargo test --offline bridge
cd ../Backend && ../.venv/bin/python -m pytest sentinel/tests/test_host_ingest.py -q
```

The first command exercises the local collector contract (MAC, replay, refusal,
duplicate and heartbeat sequence) with synthetic requests. The backend tests
validate clock lineage and whole-batch refusal through stored records. None of
these is a live platform delivery test. Live SENTINEL connectivity remains
`BLOCKED` because no real tenant, key or endpoint was authorised; `--self-test`
reports it as `NOT_RUN`/`NOT_APPLICABLE`, never `PASS`.

## 14. How do I measure performance safely, and what do the numbers mean?

M16 measured a 60 s observe-only workload in the VM's isolated cgroup with the
generated `essential` profile. The raw evidence is
`Warden/evidence/m16/M16_11_vm_performance_measurement.txt` and
`M16_12_vm_performance_ring_metrics.txt`. To inspect the same counters after a
repeat run:

```sh
sudo -n bpftool map dump id <new-ringbuf-events-map-id>
sudo -n bpftool map dump id <new-ringbuf-drops-map-id>
sudo -n bpftool map dump id <new-net-volume-map-id>
journalctl -u warden -n 200 | grep -E 'ringbuf|net_volume'
```

The M16 observation was 32,797 submitted ring records, 0 drops for that
workload, 3.400 s agent CPU over a 71.861 s measurement window and +732 KiB
RSS. It includes a co-resident installed agent and is **not** a throughput
limit, universal threshold, production SLO or long-duration soak. Long-duration
soak remains `UNKNOWN`.

## 15. What is still not validated, and what is the final verdict?

| Area | Status | Boundary |
|---|---|---|
| Config engine, profiles, CLI, installer regressions | `PASS` | unit + shell + CI gate evidence |
| Six-hook attach and volume deltas on Debian 13 `6.12.107+deb13-amd64` | `PASS` | disposable VM only, installed service untouched |
| Additional kernels/distributions | `BLOCKED` | no second authorised kernel environment |
| Live SENTINEL platform delivery | `BLOCKED` | no real tenant/key/endpoint; fixture and stored-event evidence only |
| Long-duration soak | `UNKNOWN` | 60 s measurement only; no universal threshold |
| Armed kill / LSM denial / egress denial in M16 | `NOT_RUN` | no unsafe enforcement on an active host; historical evidence retained |

Final verdict: `COMPLETED_WITH_LIMITATIONS`. Readiness classification:
`LAB_VALIDATED`. This is not a production-ready claim; consult
`docs/security/WARDEN_MISSION_16_FINAL_REPORT.md` for the complete evidence
ledger and final gate.
