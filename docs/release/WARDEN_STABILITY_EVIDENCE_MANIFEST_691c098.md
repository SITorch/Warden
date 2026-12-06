# WARDEN — Stability Evidence Manifest for `691c098`

This manifest records the provenance of the live evidence used by
`WARDEN_STABILITY_QUALIFICATION_691c098.md`. It is an evidence index, not a
release authorization.

## 1. Qualified build

| Item | Value |
|---|---|
| Code commit | `691c0987e8412d50e52d32eed03913e1fea38bd3` |
| Commit subject | `Warden: observe anonymous RWX mmap via security_mmap_file` |
| Branch / remote | `main` / `origin/main` at `691c098` during testing |
| Test host | Debian 13, kernel `6.12.107+deb13-amd64` |
| Active LSMs | `lockdown,capability,landlock,yama,apparmor,bpf,ima,evm` |
| Rust release binary | 6,261,816 bytes, SHA-256 `3d28a64795e8c5393f996ea4d3b7105835eceaadd71a41d2223a7b7fd93dedb3` |
| Embedded eBPF object | 1,272,024 bytes, SHA-256 `43940bc967b6f621d8746faf526ce02c385e07cfefc6c605ad161bbc68f300ba`, fnv-1a `6610d0bf5a612d93` |
| Live config | `/etc/warden/warden.toml`, SHA-256 `a1a4ed5558beaf7a3d8f5392b4400e7aebd86f677cc95a3c20a670ffbfe8eec8`, mode `0640` |

The release binary was built locally from the exact commit and copied to the
VM. The installed file, `target/release/warden`, and `/proc/<pid>/exe` all
resolved to the same SHA-256.

## 2. Source and contract hashes

| File | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `bpf/warden.bpf.c` | 104,881 | `f1519c49690c23a50adb5f005787728bee0cf5a738d9c1e7b0c6ddc6c92db4b3` |
| `src/loader.rs` | 149,548 | `ff417b352a1bb14f2a52b25ef75b9fda72bba17fbe8c3dbac7592e5231cbdb0b` |
| `tests/capability_matrix.rs` | — | `fb0406db2320e2f66c2ee59a439496e6b5bf8c3d6e648a9c3a6a0c2aa3a71436` |

`bpf/warden.bpf.o` is the shipped object listed in §1. The object disassembly
used during review showed `warden_on_mmap` testing `file != 0` and
`prot & 6 == 6`, while the LSM `mmap_file` program starts with the file-backed
path and contains no anonymous branch.

## 3. Gate commands

Run from a clean `691c098` checkout:

```sh
make bpf
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

Recorded results:

- `make bpf`: exit 0.
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets --all-features --locked -- -D warnings`: exit 0.
- `cargo test --locked`: **980 passed, 0 failed, 2 ignored**.
- `cargo build --release --locked`: exit 0.

## 4. Live evidence index

All files are under `Warden/evidence/691c098-beta/`. A complete file-by-file
hash list is in `SHA256SUMS` (110 files; SHA-256 of the list itself
`8429aab298d9ff3040397ffbbbe8114da372705d8639b3a97e895d38647ccbc8`).

| Evidence | File | Size (bytes) | SHA-256 |
| :--- | :--- | ---: | :--- |
| Probe 3 console | `probe3/console.txt` | 6,614 | `645c1a5fe26eb8c1a27c05b0151923bb385a0eeaf04adf641860db3035ded048` |
| Probe 3 target findings | `probe3/memory-findings.jsonl` | 5,622 | `757d978f894a5927ea54aa87e9d912761aaf4f3e8d5448bf214e1e519c4e1a43` |
| LSM console | `lsm/console.txt` | 5,394 | `b826560eb77a1714c38f8d56f4827a68151b46ce1bce0e23ca9301368d5d2c2a` |
| Matrix console | `matrix/console.txt` | 22,497 | `f7c4d264f28be95512c9b3577386c3a01ba63c455762b18681b152736df4d266` |
| Matrix generated config, essential | `matrix/configs/essential.toml` | 5,999 | `5b39d8173e26099c17d135b1aa222bc607306a7e99b790f8984d38b6d03c341a` |
| Matrix generated config, balanced | `matrix/configs/balanced.toml` | 5,995 | `82fed2e79f5496c764224cd943db526398238f3f5899f99662f302e3b5f7b989` |
| Matrix generated config, advanced | `matrix/configs/advanced.toml` | 5,995 | `5efd384f29b14c3744531a3c63b27e630069b89e9256cfc13cadab805f95aca6` |
| Matrix generated config, hardened | `matrix/configs/hardened.toml` | 6,091 | `d7475a15f1ae5f0b2fd356517fe6a7062c27a53bdde50643cf99736e4c51432a` |
| Targeted storm console | `targeted/console.txt` | 2,565 | `a5c41e6c48f88275dda135e5a4ebe9b7d5b282e0791a66ce05df3d8e78a458f7` |
| Egress console | `egress/console.txt` | 1,938 | `cf4748be01ec0f5ab19d91918d0c01f179f7d7fe475b90f1d710a45a8f584662` |
| Kill console | `kill/console.txt` | 3,387 | `f99d201bcfa35952ebd7fc9b38d3119acad09b6c69f0e14c3a564d0095873e32` |
| Kill summary | `kill/summary.txt` | 120 | `8c4033586712ca09f0c0d14f5bfd13ec2aadf6b4979da9a8e5116b30f8cc83f7` |
| Soak console | `soak/console.txt` | 6,569 | `1979153b530888297b712f6ad30a543113b1d90b5135544ed7dcb7da6d3de947` |
| Soak samples | `soak/samples.tsv` | 11,286 | `b69127c4e45058cdb01d9acd0eda59c6beba0e182d6d7bc52fd2749d7b561328` |
| Soak summary | `soak/summary.txt` | 108 | `a977800740feff7daa53e617a0d6a48d157c8a339ad8eaa3112fb726f427d5ff` |

The bundle also contains the full agent logs, spools, generated configs,
harness scripts, restore proofs and per-profile matrix outputs listed in
`SHA256SUMS`.

## 5. Isolation and restoration

- Every privileged harness stopped `warden.service`, checked that no `warden`
  process remained, ran in a throwaway root-owned directory, and restored the
  service from an `EXIT` trap.
- The egress and kill tests used a throwaway cgroup-v2 leaf and, for egress, a
  throwaway network namespace. The soak used a throwaway cgroup with its own
  bridge spool.
- The live `/etc/warden/warden.toml` was never modified; its hash is identical
  before and after the campaign.
- Final service state: `active`, `MainPID=39476`, `NRestarts=0`,
  `ExecMainStatus=0`.
- Final VM clone: `/home/debian/Project` at `691c098`, clean worktree.
- No leftover test cgroups or network namespaces; test directories under
  `/root/warden-*` were removed after the evidence was copied.

## 6. Provenance notes

- The first egress attempt used a work directory whose parent was owned by uid
  1000; Warden correctly refused the config for `wrong_parent_owner`. That run
  is a harness defect, not product evidence. The successful rerun used a
  root-owned work directory and is the evidence recorded here.
- The soak bridge points at `127.0.0.1:9` on purpose. It proves local spool and
  recovery, not real Sentinel delivery.
- The `ringbuf_events=MAP_MISSING` / `ringbuf_drops=MAP_MISSING` lines at the
  end of the probe3 and targeted consoles are printed by cleanup after the
  manual agent has exited. The in-run counter lines above them are the
  evidence.
- `load_errors=6` in each matrix profile is the known missing `set*id` probe
  warning count, not six load failures. The same condition is reported as
  `credential_detection: set*id attempt coverage DEGRADED (0/6 probes
  attached)`.
- The map inventory warning `maps DRIFT (1 missing)` is recorded as `PARTIAL`;
  it is not treated as an attach failure because all 32 expected programs and
  links matched and the maps used by the tests worked.

## 7. Reproduce

The exact harness scripts are in `evidence/691c098-beta/scripts/`:

| Script | Purpose |
| :--- | :--- |
| `warden-probe3-691c098.sh` | Anonymous RWX `mmap` / `mprotect` proof |
| `warden-lsm-691c098.sh` | Guarded-file shadow/armed proof |
| `warden-matrix-691c098.sh` | Four-profile live matrix |
| `warden-targeted-691c098.sh` | Fork/exec/exit storm |
| `warden-egress-691c098.sh` | Root-owned wrapper around `phase6_patched.sh` |
| `warden-kill-691c098.sh` | Isolated kill responder |
| `warden-soak-691c098.sh` | 300 s + 60 s bounded soak |

Run them only on a disposable VM with a verified recovery path. They stop the
production service, load privileged eBPF programs, and must restore the service
afterward.
