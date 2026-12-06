# M15.0 — Repository baseline and initial evidence audit

Date: 2026-11-23
Operator environment: unprivileged developer workstation (`EUID=1000`, `CapEff=0x0`), kernel `7.0.0-15-generic`, Ubuntu 26.04.1, x86_64, BTF readable, cgroup v2, `bpftool` present but full feature probe refuses without capabilities.
Privileged laboratory: libvirt VM `debian13`, `debian@192.168.122.3`, kernel `6.12.107+deb13-amd64`, sudo without password, cgroup v2, BTF present. A shutoff snapshot `m15_baseline` was created before starting the VM; recovery path is `virsh snapshot-revert debian13 m15_baseline`.

## Git state

| Item | Value |
|---|---|
| HEAD | `8c813d5910c4c705ea4131baa8aeb922bd1d3e85` |
| Branch | `main` |
| Working tree | 190 modified/untracked paths at start (Warden and unrelated Backend/Frontend/wallet work) |
| Warden modified files | 25 tracked files + 2 untracked docs + `Warden/warden.zip` |
| Git operations | No reset, clean, checkout, commit, or push performed. |

## Source and artifact fingerprints (start of mission)

| Path | SHA-256 |
|---|---|
| `Warden/bpf/warden.bpf.o` | `5197148340929656b967e861de63e53e8cefe758e3d64d0a2f2f33b65ee06fc5` |
| `Warden/bpf/warden.bpf.c` | `988c704ab3b1035494f3bacef6dd700c3890f939d43e474271674eee21898c61` |
| `Warden/bpf/warden.h` | `cd704aa96aa7b4bdfe799e43defcb377af0e1b9b90946b445199e71fb5fdb1df` |
| `Warden/src/net_vol.rs` | `ba020095b3cc7f0501388b13df8d546d6e65d6d8ee00b10114065ac63e4a098d` |
| `Warden/src/bridge.rs` | `805601f292c40c331d84b1047ab3aff569448ada984d96f8ec401982f8232b59` |
| `Warden/src/c2.rs` | `90e72d23ba7c5d4f639680b2827b0a7e031ac556a8f70acfc15aa7544e841d9c` |
| `Warden/src/loader.rs` | `5205229c36cb05eff401f1e7386ad6790b91887e4fe648c13d4e0634383917be` |
| `Warden/src/doctor.rs` | `2e9e96cd8183b27e6e5a4dc3bb443ba1f69c45ced1e590fc0324140203c2a090` |
| `Warden/src/health.rs` | `e87e7dbc40868cfaab59a19b3a5de1c6ba903cc3af755d46b82fd5cdaf29d28c` |

BPF object: `1_241_040` bytes; FNV-1a `0xe00e94a69a5b44da`; six `warden_vol_*` functions in BTF; six `fexit/*` sections in `readelf -S`.

## Six-hook source-to-runtime map (baseline)

| Hook | Program | Function | Measurement |
|---|---|---|---|
| 1 | `warden_vol_tcp_out` | `tcp_sendmsg` | `ret > 0 ? ret : 0` added to `bytes_out`, one `ops_out` per fexit |
| 2 | `warden_vol_tcp_in` | `tcp_cleanup_rbuf` | `copied > 0 ? copied : 0` added to `bytes_in`, one `ops_in` per fexit |
| 3 | `warden_vol_udp_out` | `udp_sendmsg` | `ret > 0 ? ret : 0` added to `bytes_out`, one `ops_out` per fexit |
| 4 | `warden_vol_udp_in` | `udp_recvmsg` | `ret > 0 ? ret : 0` added to `bytes_in`, one `ops_in` per fexit |
| 5 | `warden_vol_udp6_out` | `udpv6_sendmsg` | same as #3 |
| 6 | `warden_vol_udp6_in` | `udpv6_recvmsg` | same as #4 |

All six call one `net_volume_bump(egress, bytes)`, keyed by `bpf_get_current_cgroup_id()`; a runtime array gate can disable counting; map-full and bump counters are kept in a per-CPU array. Loader attempts all six independently and records successful attachments in `VolumeHooks`; a failure is warned and does not stop the agent. Doctor/coverage reports names of attached targets but does not yet have per-hook invocation evidence.

## Target BTF prototypes (VM, 6.12.107+deb13-amd64)

From `bpftool btf dump file /sys/kernel/btf/vmlinux format raw` on the VM:

- recvmsg prototype `FUNC_PROTO 86927`, `ret_type_id=21`, `vlen=5`: `sk:1471`, `msg:3307`, `len:77`, `flags:21`, `addr_len:257`. Used by both `udp_recvmsg` and `udpv6_recvmsg`.
- sendmsg prototype `FUNC_PROTO 86946`, `ret_type_id=21`, `vlen=3`: `sk:1471`, `msg:3307`, `len:77`. Used by both `udp_sendmsg` and `udpv6_sendmsg`.
- `tcp_cleanup_rbuf` uses `FUNC_PROTO 47886`, `vlen=2`, second arg `copied`.
- `tcp_sendmsg` uses `FUNC_PROTO 104761`, `vlen=3`.

The BPF programs' argument shapes match these target prototypes. The historical "upstream `udp.h` has a different prototype" concern is not reproducible as a runtime problem on the target BTF; upstream source research is recorded separately.

## Historical evidence

`Warden/scratch/p14_stage14_live_out.txt` is retained as evidence for the earlier four-hook implementation on `6.12.107+deb13-amd64`. It is **not** evidence for the two IPv6 hooks added later. No historical artifact is overwritten by M15.
