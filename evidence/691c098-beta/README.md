# WARDEN `691c098` live-evidence bundle

This directory contains the exact-commit live evidence behind
`docs/release/WARDEN_STABILITY_QUALIFICATION_691c098.md`.

- **Code commit:** `691c0987e8412d50e52d32eed03913e1fea38bd3`
- **Test host:** Debian 13, kernel `6.12.107+deb13-amd64`
- **Binary:** `/usr/local/sbin/warden`, 6,261,816 bytes,
  SHA-256 `3d28a64795e8c5393f996ea4d3b7105835eceaadd71a41d2223a7b7fd93dedb3`
- **eBPF object:** 1,272,024 bytes,
  SHA-256 `43940bc967b6f621d8746faf526ce02c385e07cfefc6c605ad161bbc68f300ba`,
  fnv-1a `6610d0bf5a612d93`
- **Live config preserved:** `/etc/warden/warden.toml`,
  SHA-256 `a1a4ed5558beaf7a3d8f5392b4400e7aebd86f677cc95a3c20a670ffbfe8eec8`
  (unchanged)

## Layout

| Path | Test |
|---|---|
| `probe3/` | Anonymous RWX `mmap` via `kprobe/security_mmap_file`, `mprotect(RWX)` regression, non-RWX control |
| `lsm/` | BPF-LSM guarded-file shadow/armed denial, including file-backed `mmap` |
| `matrix/` | Four generated profiles: check, plan, health, self-test, SIGCONT, SIGHUP, SIGTERM, restart |
| `targeted/` | Fork/exec/exit storm; lifecycle counters, ring drops, agent survival |
| `egress/` | Isolated cgroup egress shadow/armed denial (TCP4, UDP4, TCP6) and controls |
| `kill/` | Isolated kill responder positive case and unprotected control |
| `soak/` | 300 s loaded + 60 s post-restart soak with dead bridge, spool recovery and reloads |
| `scripts/` | Exact harness scripts used for this commit |
| `SHA256SUMS` | File-by-file hashes for this bundle |

## Status summary

- Lab stability: `PASS_WITH_LIMITATIONS`
- Beta candidate: `v0.1.0-beta.1` (private, observe-first lab evaluation)
- Production qualification: `NOT_QUALIFIED`
- Public publication: `RELEASE_BLOCKED`
- Official `scripts/test-privileged.sh`: `NOT_RUN` (no Rust toolchain on the VM)
- Real Sentinel delivery: `NOT_RUN` / `BLOCKED`
- Full enforcement matrix: `PARTIAL`
- Multi-kernel and 24-hour soak: `UNKNOWN`

## Notes

- The production `warden` service was stopped only for each privileged test and
  restored by a cleanup trap. Final state was verified `active` with
  `NRestarts=0` and `ExecMainStatus=0`.
- Test configs and processes lived in root-owned throwaway directories,
  cgroup-v2 leaves and a throwaway network namespace; the live config was never
  edited.
- Console lines such as `ringbuf_events=MAP_MISSING` in `probe3/` and
  `targeted/` are printed by cleanup after the manual agent has stopped, when
  its maps are already gone. They are not test failures; the in-run counter
  lines immediately above them are the evidence.
- The soak bridge points at `127.0.0.1:9` on purpose. It proves local spooling
  and recovery, not real Sentinel delivery.
- Raw evidence is for the private repository. Do not publish it as part of a
  public release without the sanitization review.
