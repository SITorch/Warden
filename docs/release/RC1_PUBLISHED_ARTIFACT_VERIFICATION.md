# RC1 — Published Artifact Verification (`v0.1.0-rc.1`)

Post-publication check of the **shipped** bytes, not a rebuild. The binary was
downloaded from the GitHub pre-release, its SHA-256 verified, and only read-only
commands were run as an unprivileged user (euid 1000). No kernel object was
loaded, no service was started, and no host file outside a private temporary
directory was written.

| Field | Value |
| :--- | :--- |
| Date | 2026-12-09 |
| Release | `v0.1.0-rc.1` (GitHub pre-release) |
| Artifact | `d2dde3fd418b4f4fe220f2904215034b8151ce496f9056575c4893caa1c83865`, 7,715,776 bytes |
| eBPF object | `253dc6f1e2e0bc7e96454a0ca299352737d3566e2a6117a68a666aff2b06f8a5`, 1,534,688 bytes, FNV-1a `2ee7d3726011fb4f` |
| Host | Ubuntu 26.04.1 LTS, kernel `7.0.0-15-generic`, x86_64, `perf_event_paranoid=4` |
| Privilege | unprivileged user (euid 1000); no `CAP_BPF` |

## 1. Download and integrity

The three release assets were re-downloaded from the release, not reused from
the build tree, and checked with the published `SHA256SUMS`:

```
warden-0.1.0-rc.1-linux-x86_64: OK
warden-0.1.0-rc.1.spdx.json:     OK
```

The executed binary reports the expected identity:

```
warden 0.1.0-rc.1 — eBPF object 1534688 bytes (fnv-1a 2ee7d3726011fb4f)
```

## 2. Read-only command results

The sample config shipped at the tag was used, placed in a private temporary
directory and set to mode `0640` before the valid runs.

| Command | Exit | Result |
| :--- | ---: | :--- |
| `--version` | 0 | Version and embedded-object FNV-1a match the release record |
| `--check --config <sample>` | 0 | `config OK (mode=Observe)`, embedded object present, 256 KiB ring |
| `--doctor --config <sample>` | 0 | Kernel, BTF, cgroup v2 and all six volume-hook targets reported |
| `--config-validate --config <sample>` | 0 | `PASS_WITH_WARNINGS` (empty app cgroup, app-scoped credential audit) |
| `--config-plan --config <sample>` | 0 | `PASS_WITH_WARNINGS`; prints `SIMULATION ONLY`, makes no `bpf()` call |
| `--self-test --config <sample>` | 0 | 8 `PASS`, 3 `NOT_RUN`, 1 `NOT_APPLICABLE`, **0 `FAIL`** |
| `--health --json` | 0 | 8,513-byte `warden.health.v1` document, `/proc`-only claims |
| `--socket-snapshot --config <sample>` | 0 | One `/proc/net` snapshot, per-policy attribution, 15 ms tick |
| `--profile-list --config-json` | 0 | 5 profile contracts (`essential`…`custom`) as JSON |

The `NOT_RUN` rows are the by-design ones: kernel sensor load, runtime startup,
and the live event pipeline; all require a privileged disposable VM. Sentinel
connectivity is `NOT_APPLICABLE` because no bridge is configured.

## 3. Negative check — bad config permissions are refused

An identical sample config at mode `0664` was refused by every command that
loads policy:

| Command | Exit | Message |
| :--- | ---: | :--- |
| `--check` | 1 | `configuration mode 0664 is group/world writable; refusing to trust it` |
| `--doctor` | 1 | same refusal |
| `--config-plan` | 1 | same refusal |
| `--config-validate` | 0 | reports the same finding as a `WARNING` with a `chmod 0640` correction |

That asymmetry is intended: validation inspects an untrusted file to describe
it, while policy loading refuses it.

## 4. Installer — preview, test-mode install, uninstall

`scripts/install_wizard.sh` from the tagged tree, with the released binary:

| Step | Exit | Observed |
| :--- | ---: | :--- |
| Preview without `--yes`, non-interactive stdin | 1 | Printed the full plan, then refused: authorization not given; nothing changed |
| `--test-mode --yes` into a private prefix | 0 | Installed `usr/sbin/warden` (0755), policy (0640), unit (0644), README (0644); service not touched |
| Installed binary `--check --strict` | 0 | `config OK (mode=Observe)` |
| Installed binary `--self-test` | 0 | 8 `PASS`, 0 `FAIL` (same `NOT_RUN` set) |
| `--test-mode --yes --uninstall` | 0 | Removed binary, unit and docs; kept the policy file |

The installed payload was byte-identical to the release artifact:
`sha256(usr/sbin/warden) = d2dde3fd…c83865`.

## 5. What this does **not** prove

- No kernel object was loaded, so this is **not** attach, enforcement or live
  event evidence. Those remain the privileged VM harness rows in
  `PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`.
- The `systemd_unit` self-test line checks the default `/etc/systemd/system`
  path. A pre-existing unit from an earlier host install was present, so that
  single `PASS` does not validate the temporary test-mode unit directory.
- No SENTINEL/cloud delivery was exercised, and no soak run was performed.
- Production remains `NOT QUALIFIED`.

## 6. Artefacts reviewed

- `docs/release/PRQ_05_KERNEL_COMPATIBILITY_MATRIX.md`
- `docs/release/RELEASE_LEDGER.md`
- `docs/release/WARDEN_ALPHA_RELEASE_NOTES.md`
