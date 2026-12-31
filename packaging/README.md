# Warden packaging (release-candidate)

These scripts turn the **already-built Release Candidate 14 candidate
artifact** into candidate installable packages:

| Format | Name |
|---|---|
| Debian/Ubuntu | `warden_0.1.0~rc.14-1_amd64.deb` |
| RHEL/Rocky/Fedora | `warden-0.1.0~rc.14-1.x86_64.rpm` |
| Portable | `warden-0.1.0-rc.14-linux-x86_64.tar.gz` |

GitHub rewrites `~` to `.` in release asset names. A file built here as
`warden_0.1.0~rc.14-1_amd64.deb` is published as
`warden_0.1.0.rc.14-1_amd64.deb` (same for the RPM); the archive bytes and the
package metadata are unchanged, and the release `SHA256SUMS` uses the download
names so `sha256sum -c SHA256SUMS` works after downloading.

They are **candidate** packages. Nothing here tags, publishes, or announces a
release, and none of it changes the production status: `v0.1.0-rc.14` is an
unpublished source candidate that has **not been requalified**. On the current
11,553,976-byte artifact / `78e64fe5…` object the 2026-12-31 campaign recorded
five-kernel guest matrix `PASS` 5/5 (Debian 12, Debian 13, Rocky Linux 9.9,
Ubuntu 22.04, Ubuntu 24.04; 252 PASS / 0 FAIL / 0 BLOCKED each; 1,260 PASS / 0
FAIL / 0 BLOCKED total; `evidence/rc14-kernel-matrix-71248152/`), standalone
exhaustive egress `PASS` 96/0/0, standalone kill-responder edge matrix `PASS`
49/0/0, bare-host `PASS` 57/0/0/0, clean-host `PASS` 84/0/0/0 across reboot
and pre-registered synthetic 24 h soak `PASS` 15/15 criteria
(`evidence/rc14-soak-24h-rebuilt/`). **Phase 2 containment is a genuine
product `FAIL`** (164 PASS / 2 FAIL / 0 BLOCKED; `contain.egress.tcp4_lifeline`
and `contain.egress.tcp6_lifeline` failed on operator extra `lifeline_cidrs`
egress blocked while armed; `evidence/rc14-qualification-campaign/`). Live
production WardenCloud/SENTINEL delivery, E-09 forced insert refusal, official
Phase 4 adjudication, 24 h real-environment measurement and the explicit
per-guest containment-armed check remain `NOT_RUN` on the current Release
Candidate 14 object; production remains `NOT QUALIFIED`.
The candidate rebuilds the eBPF object with verifier-compatible guard programs
for Linux 5.14/5.15 and 6.8, fixes the `privileged.xdp_cgroup` verifier budget
with a per-CPU `egress_pkt_scratch` map, adds the out-of-process plugin system
(`src/plugins/`) and installer
hardening, and keeps the rc.13 one-command installer (root `install.sh`), the
rc.12 `ProcessIdentityEngine` tombstone-compaction fix for the historical
rc.10 `soak.memory` growth, and the rc.12 Wave-19 fixes. Historical rc.13/rc.12/rc.11
candidate statements, rc.10 matrix evidence and the completed rc.10 24 h soak `FAIL`
(solely `soak.memory`, +27.4% vs the unchanged ≤25% bound) apply only to their
own historical artifact/object and do not transfer. Production remains
`NOT QUALIFIED`. The last published pre-release remains `v0.1.0-rc.2`; its
packages are historical and were built from the rc.2 artifact.

## What a package installs

```
/usr/sbin/warden                                   0755 root:root
/etc/warden/warden.toml                            0640 root:warden  (conffile)
/usr/lib/systemd/system/warden.service             0644
/usr/lib/systemd/system/warden-tracefs.service     0644
/usr/lib/systemd/system/warden-deadman@.service    0644
/usr/lib/systemd/system/warden-bpf.service         0644
/usr/lib/systemd/system/warden-bpf.socket          0644
/usr/lib/systemd/system/warden-priv.service        0644
/usr/lib/systemd/system/warden-priv.socket         0644
/usr/lib/sysusers.d/warden.conf                    0644
/usr/share/doc/warden/                             README, CHANGELOG, LICENSE,
                                                   notices, security docs,
                                                   examples/warden.toml
```

The `warden` system user/group is created by the package scripts. The service
is **never enabled or started** by installation: a security daemon that starts
before an operator has reviewed the policy is worse than one that is visibly
off.

`/etc/warden/warden.toml` ships with `mode = "observe"` and
`[enforce] arm = false`. It is a conffile on Debian and `%config(noreplace)` on
RPM, so local edits survive upgrades. `/var/lib/warden` (bridge spool, audit
state) is preserved on removal.

The units in `systemd/` are written for `make install` and use `/usr/local`.
Package builds rewrite those paths to `/usr` in a staging copy; the repository
files are not modified.

## Integrity

`packaging/artifact.env` pins the Release Candidate 14 candidate artifact:

```
version 0.1.0-rc.14
sha256  71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2
bytes   11553976
object  78e64fe579828bec8d1f9cd5fbe283073fd2b867591a6361247da8975a8a4f90
fnv-1a  7cc7028511f5bce3
```

The binary is a portable candidate (`target/release/warden`, built with Zig
0.14.1 targeting glibc 2.34; dynamically linked only to `libc` and `libm`; no
`libgcc_s`, `libssl`/`libcrypto`; highest required symbol `GLIBC_2.34`). It has
not been requalified; pinning its hash is
an integrity check, not a qualification claim. Every build script hashes its
input binary and refuses to continue on a mismatch. The RPM spec also disables
strip/build-id and re-checks the staged payload in `%check`, so the installed
binary is byte-identical to the pinned candidate artifact. For a deliberately
unqualified development build set `WARDEN_ALLOW_UNVERIFIED=1`; the build prints
a warning and must not be published.

## Build

```sh
./packaging/build-all.sh dist
```

* `.deb` needs only `dpkg-deb`.
* `.rpm` needs `rpmbuild` (`rpm-build` on RHEL-family, `rpm` on Debian).
  `build-all.sh` skips it with a message when it is absent.
* The tarball is reproducible: sorted members, `root:root`, fixed mtime from
  `SOURCE_DATE_EPOCH` (default `1798502400` = 2026-12-29T00:00:00Z, the rc.14
  candidate epoch), `gzip -9n`. Rebuilding on the same source tree must produce
  the same tarball SHA-256; the root `install.sh` pins that hash.

Build individual formats:

```sh
./packaging/build-deb.sh dist
./packaging/build-rpm.sh dist
./packaging/build-tarball.sh dist
```

Build the RPM on a host that has `rpmbuild`, using the same pinned binary:

```sh
WARDEN_BINARY=/path/to/warden ./packaging/build-rpm.sh dist
```

`build-all.sh` writes `dist/SHA256SUMS` and `dist/PROVENANCE.txt`.

## Test an install

Use a disposable machine or VM; these commands really install packages.

```sh
# Debian/Ubuntu
sudo dpkg -i warden_0.1.0~rc.14-1_amd64.deb
warden --version
systemctl is-enabled warden || echo "correctly not enabled"
systemctl is-active  warden || echo "correctly not started"
stat -c '%a %U:%G' /etc/warden /etc/warden/warden.toml
sudo dpkg -r warden
test -f /etc/warden/warden.toml && echo "policy preserved"

# RHEL/Rocky
sudo rpm -ivh warden-0.1.0~rc.14-1.x86_64.rpm
# same checks, then:
sudo rpm -e warden

# Tarball
tar xzf warden-0.1.0-rc.14-linux-x86_64.tar.gz
sudo ./warden-0.1.0-rc.14-linux-x86_64/install.sh --prefix /usr
sudo ./warden-0.1.0-rc.14-linux-x86_64/install.sh --uninstall

# Root easy installer (bootstrap) from a checkout or the published script
sudo ./install.sh --dry-run
sudo ./install.sh --non-interactive --tarball warden-0.1.0-rc.14-linux-x86_64.tar.gz
sudo ./install.sh --uninstall
```

## Root easy installer (`install.sh`)

The repository root `install.sh` is the one-command bootstrap. It is not packed
inside the tarball (that would be circular because the tarball SHA-256 is
pinned in the bootstrap). It:

- checks prerequisites: Linux/x86_64, glibc ≥ 2.34, kernel ≥ 5.14, BTF,
  cgroup v2, systemd, required tools, free disk, an existing installation, and
  warns on SELinux/AppArmor;
- verifies the pinned tarball SHA-256 before extracting it, then verifies the
  extracted payload (including the embedded binary hash) before installing;
- prompts on `/dev/tty` (never stdin, so `curl ... | bash` is safe) for profile
  (`balanced` default), mode (`observe` default), optional bridge/heartbeat,
  and service enablement (off by default), with non-interactive flags for
  automation (`--non-interactive`, `--profile`, `--mode`, `--config`,
  `--bridge-*`, `--heartbeat-*`, `--replace-config`, `--enable-service`);
- writes configuration atomically, keeps a verified backup before replacement,
  supports `--rollback-config FILE`, never prints secrets, and leaves an
  existing `/etc/warden/warden.toml` untouched unless `--replace-config` is
  given;
- never enables or starts the service unless explicitly requested;
- delegates the privileged FHS installation, config validation
  (`warden --config-validate --strict`), and uninstall to the verified
  `packaging/tarball/install.sh` (uninstall keeps policy and state).

The tarball build is reproducible with `SOURCE_DATE_EPOCH=1798502400` by
default; the root installer's `PINNED_TARBALL_SHA256` must match the tarball
built from the final doc/packaging tree, and `packaging/test.sh` asserts that
pin.

## Non-goals

* No repository metadata, signing keys, or upload. Signing and publication are
  separate, explicit decisions.
* No auto-start, no default bridge credentials, no generated policy per host.
  Use `scripts/install_wizard.sh` or `warden --profile ...` for that.
* No bundled BPF toolchain: the object is embedded in the binary.
* No shell completion/man pages yet; documentation lives under
  `/usr/share/doc/warden`.
