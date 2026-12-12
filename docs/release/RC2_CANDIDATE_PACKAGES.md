# WARDEN — RC.2 candidate packages

status=`CANDIDATE — built and smoke-tested; published only as the v0.1.0-rc.2 GitHub pre-release; NOT signed, NOT a production qualification`

The `0.1.0-rc.2` portable artifact was wrapped into three candidate installable
formats. They exist to exercise the packaging path and to give operators
something concrete to inspect; they do not change the release status. `PRQ_05`
stays `PARTIAL` (7 of 7 kernel rows executed; Rocky Linux 10.3 ran on a rented
AVX2 host), production stays **NOT QUALIFIED**, and the 24 h soak started on
2026-12-12 has no result yet. The release is a pre-release
(`--prerelease --latest=false`); it is never GitHub's "latest" and never a
production release.

## 1. Built artifacts

All three carry the same binary, SHA-256
`f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e`, with the
embedded object `1343ce72e4daee3cb9f9591ef324a23a44fa938309ec5bb47e1939a7fc57623e`.

| File | Size | SHA-256 |
|---|---|---|
| `warden_0.1.0~rc.2-1_amd64.deb` | 2,545,712 B | `03f6394f08762767a9066089ac5f60b42d538330489d637ed50b75ce02e5f449` |
| `warden-0.1.0~rc.2-1.x86_64.rpm` | 2,775,153 B | `cd51de73b8cf2fa005097a94e065bd0ea030f51c2eff73f835201b63d50ab725` |
| `warden-0.1.0-rc.2-linux-x86_64.tar.gz` | 3,424,342 B | `68ab6522079ce3b80672806e483327490533e657d8f4b569330fac4d36368960` |

These hashes are the as-built values. The `.deb` and `.rpm` embed build
timestamps, so a rebuild produces a different archive hash; the tarball is
byte-reproducible (see §5). GitHub rewrites `~` to `.` in release asset names,
so the published files are `warden_0.1.0.rc.2-1_amd64.deb` and
`warden-0.1.0.rc.2-1.x86_64.rpm`; their bytes, hashes and package metadata are
unchanged, and the release's `SHA256SUMS` lists those download names. The
packages are **unsigned**: no GPG signature, no repository metadata, no
attestation. `SHA256SUMS` in the release is the only digest source, so compare
it with the value published here.

Build sources: `packaging/` in the repository at commit `ab48c26`, with
`SOURCE_DATE_EPOCH=1797064601` (that commit's timestamp). The build scripts
refuse any input binary whose SHA-256 differs from the pinned artifact above.

## 1a. Installer integrity checks

The tarball's `install.sh` verifies the payload before it writes anything:

- `sha256sum -c --quiet --strict SHA256SUMS` must pass;
- the `warden` binary must equal the build-injected `EXPECTED_BINARY_SHA256`,
  which is `f170…` in the shipped installer. A copy that still carries the
  build placeholder `@WARDEN_BINARY_SHA256@` refuses to install, so the build
  fails closed if substitution is ever skipped;
- `install.sh --verify-only` runs both checks with no root and writes nothing.

This proves integrity, not authenticity: `SHA256SUMS` travels inside the same
unsigned tarball, so a tampered archive can carry a matching checksum. Compare
the archive hash with the release page first. `--uninstall` must be given the
same `--prefix` as the install (default `/usr/local`); it warns when no binary
is found at the computed path.

The Debian `postinst` and RPM `%pre` are fail-closed: a failed `groupadd`,
`useradd`, ownership or permission step aborts the transaction instead of
installing a unit that cannot start.

## 2. What a package installs

| Path | Mode / owner |
|---|---|
| `/usr/sbin/warden` | `0755 root:root` |
| `/etc/warden/warden.toml` | `0640 root:warden` |
| `/etc/warden/` | `0750 root:warden` |
| `/usr/lib/systemd/system/warden.service` | `0644 root:root` |
| `/usr/lib/systemd/system/warden-deadman@.service` | `0644 root:root` |
| `/usr/lib/sysusers.d/warden.conf` | `0644 root:root` |
| `/usr/share/doc/warden/` | README, CHANGELOG, LICENSE, notices, security docs, `examples/warden.toml` |

The `warden` system user/group is created idempotently by the package scripts.
The shipped policy is `mode = "observe"` with `[enforce] arm = false`.

**No package enables or starts the service.** Fresh installs stay `disabled` /
`inactive`; the only automatic action is `try-restart` on an upgrade, which
does nothing when the unit was not running.

## 3. Removal and upgrade behaviour

| Operation | Debian | RPM | Tarball `--uninstall` |
|---|---|---|---|
| Upgrade | conffile prompt/preserve; `try-restart` | `%config(noreplace)`; `try-restart` | not applicable |
| Remove | binary/units/docs removed; **config kept** | binary/units/docs removed; unmodified config removed, modified config saved as `.rpmsave` by rpm | binary/units/docs removed; **config kept** |
| `/var/lib/warden` | kept | kept | kept |
| `warden` account | kept | kept | kept |

The RPM difference is standard rpm semantics, not a choice made here: rpm
erases an unmodified `%config(noreplace)` file and keeps a modified one as
`.rpmsave`. Debian keeps conffiles on `remove` and deletes them on `purge`.
Both behaviours were observed on the VMs: `dpkg -r` kept
`/etc/warden/warden.toml`, and `rpm -e` preserved an edited copy as
`/etc/warden/warden.toml.rpmsave`.

The units in `systemd/` are written for `make install` and use `/usr/local`.
The package builds rewrite those paths to `/usr` in a staging copy; the
repository units are unchanged.

## 4. Install smoke tests

Performed in disposable Incus VMs, each from the exact archive above. These are
packaging smoke tests, not kernel qualification: they prove the files land with
the right identity and the service does not start itself.

| Platform | Command | Result |
|---|---|---|
| Debian 12 (bookworm), `6.1.0-58-amd64` | `dpkg -i` | PASS — install rc=0, no errors; `/usr/sbin/warden` hashes to `f170…`; unit uses `/usr/sbin/warden` and `/usr/share/doc/warden`; `/etc/warden` `750 root:warden`; config `640`; `/var/lib/warden` `700 warden:warden`; `is-enabled` rc=1; `is-active` rc=3; `--check` exit 0 |
| Debian 12 (same VM) | `dpkg -r` | PASS — binary and unit removed; `/etc/warden/warden.toml` and the `warden` account kept |
| Ubuntu 22.04.5, `5.15.0-208-generic` | tarball `install.sh --prefix /usr` (final `68ab6522…` build) | PASS — archive SHA-256 matched; `--verify-only` printed `payload verified: f170…`; installed binary hash, unit paths, `750 root:warden`, `640` config, `warden:x:999:999`, `is-enabled` rc=1, `is-active` rc=3, `--check` exit 0 |
| Ubuntu 22.04.5 (same VM) | `install.sh --prefix /usr --uninstall` | PASS — binary and units removed; config and state kept |
| Rocky Linux 9.9, `5.14.0-741.32.1.el9_9.x86_64` | `rpm -i` | PASS — rc=0; installed scriptlets printed "installed and NOT started"; `f170…` binary; `/etc/warden` `750 root:warden`; config `640`; `/var/lib/warden` `700 warden:warden`; `is-enabled` rc=1; `is-active` rc=3; `--check` exit 0 |
| Rocky Linux 9.9 (same VM) | `rpm -e` | PASS — binary and unit removed; unmodified config removed (rpm semantics); edited config preserved as `.rpmsave`; account kept |
| Build host (no root) | `packaging/test.sh` | PASS — deb/tarball layout and payload hash; `install.sh --verify-only` accepts the real payload and rejects a tampered copy; the installer placeholder is absent |

On Debian, Ubuntu and Rocky the installed `--check` printed the expected
observe-mode warnings (no uplink, bridge not configured) and exited 0.
ShellCheck 0.11.0 is clean on the touched packaging scripts.

## 5. Reproducibility

The tarball was rebuilt with `SOURCE_DATE_EPOCH=1797064601` after the final
help-text change and compared byte-for-byte with the earlier build of the same
tree: identical SHA-256 `68ab6522…`. Determinism comes from sorted member order,
`root:root` ownership, a fixed mtime from the HEAD commit time, and `gzip -n`.

The `.deb` and `.rpm` are not claimed byte-reproducible: both formats record
build timestamps. Their payload binary is verified identical instead.

## 6. Not done

| Item | Status |
|---|---|
| GPG signing / repository metadata / provenance attestation | `NOT_RUN` — the published pre-release assets are unsigned; signing is a separate, explicit decision |
| Install on every kernel-matrix row | `NOT_RUN` — smoke-tested on three of six executed rows |
| Upgrade from rc.1 packages | `NOT_RUN` — there were no rc.1 packages |
| SELinux/AppArmor policy modules | `NOT_RUN` — units run as `warden:warden` with a reduced capability set, but no MAC policy ships |
| Man pages / shell completion | `NOT_RUN` — docs are under `/usr/share/doc/warden` |
| Production qualification / soak | `NOT_RUN` — unchanged by packaging |

The RPM was built with rpmbuild 6.0.1 (Ubuntu 26.04 `rpm` package) because the
Rocky 9.9 lab VM had no outbound network for `dnf install rpm-build`. The
resulting package installed and verified with the target's rpm 4.16.1.3. Before
any production release, rebuild the RPM with `rpm-build` on the target
distribution and re-run the install test.

## 7. Rebuilding

```sh
./packaging/test.sh                 # layout + hash self-test, no root
./packaging/build-all.sh dist       # .deb + tarball, plus .rpm when rpmbuild exists
```

`packaging/build-rpm.sh` can be run on any host with `rpmbuild`, using the same
verified binary (`WARDEN_BINARY=/path/to/warden`). See `packaging/README.md`.
