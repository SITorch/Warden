# WARDEN — RC.2 candidate packages

status=`CANDIDATE — built and smoke-tested; NOT signed, NOT published, NOT a production qualification`

The `0.1.0-rc.2` portable artifact was wrapped into three candidate installable
formats. They exist to exercise the packaging path and to give operators
something concrete to inspect; they do not change the release status. `PRQ_05`
stays `PARTIAL` (6 of 7 kernel rows), production stays **NOT QUALIFIED**, and no
soak has been run.

## 1. Built artifacts

All three carry the same binary, SHA-256
`f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e`, with the
embedded object `1343ce72e4daee3cb9f9591ef324a23a44fa938309ec5bb47e1939a7fc57623e`.

| File | Size | SHA-256 |
|---|---|---|
| `warden_0.1.0~rc.2-1_amd64.deb` | 2,545,048 B | `2169d6940c1c602f4391359d1d912f801b63865500396eabda39b144fd3a165b` |
| `warden-0.1.0~rc.2-1.x86_64.rpm` | 2,774,812 B | `ffd776bf0d450587392244003b5bca1c875244dba95224fe02c6fcbb8885aa16` |
| `warden-0.1.0-rc.2-linux-x86_64.tar.gz` | 3,422,084 B | `1ec7db12ecdbf61c55ae6919050d02a42334d8252a2db006989aab8d944f0c75` |

These hashes are the as-built values. The `.deb` and `.rpm` embed build
timestamps, so a rebuild produces a different archive hash; the tarball is
byte-reproducible (see §5).

Build sources: `packaging/` in the repository. The build scripts refuse any
input binary whose SHA-256 differs from the pinned artifact above.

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

The units in `systemd/` are written for `make install` and use `/usr/local`.
The package builds rewrite those paths to `/usr` in a staging copy; the
repository units are unchanged.

## 4. Install smoke tests

Performed in disposable Incus VMs, each from the exact archive above. These are
packaging smoke tests, not kernel qualification: they prove the files land with
the right identity and the service does not start itself.

| Platform | Command | Result |
|---|---|---|
| Debian 12 (bookworm), `6.1.0-57-amd64` | `dpkg -i` | PASS — `--version` correct; `/etc/warden` `750 root:warden`; config `640`; `is-enabled` rc=1; `is-active` rc=3; `--check` exit 0; reinstall preserved an operator edit; `dpkg -r` kept config, state and account |
| Ubuntu 22.04.5, `5.15.0-208-generic` | tarball `install.sh --prefix /usr` | PASS — same identity/mode checks; `SHA256SUMS` verified inside the tarball; `--uninstall` removed binary and units, kept config and state |
| Rocky Linux 9.9, `5.14.0-741.29.1.el9_9` | `rpm -ivh` (rpm 4.16.1.3) | PASS — `rpm -V warden` clean; installed binary hash `f170751f…`; `is-enabled` rc=1; `is-active` rc=3; `rpm -e` removed binary and units, kept state and account |

On Debian the installed `--check` printed the expected observe-mode warnings
(no uplink, bridge not configured, egress policy empty) and exited 0.

## 5. Reproducibility

The tarball was rebuilt from the same input and compared byte-for-byte: identical
SHA-256 `1ec7db12…`. Determinism comes from sorted member order, `root:root`
ownership, a fixed mtime from the HEAD commit time, and `gzip -n`.

The `.deb` and `.rpm` are not claimed byte-reproducible: both formats record
build timestamps. Their payload binary is verified identical instead.

## 6. Not done

| Item | Status |
|---|---|
| GPG signing / repository metadata | `NOT_RUN` — publication was not requested and must be a separate, explicit decision |
| Install on every kernel-matrix row | `NOT_RUN` — smoke-tested on three of six executed rows |
| Upgrade from rc.1 packages | `NOT_RUN` — there were no rc.1 packages |
| SELinux/AppArmor policy modules | `NOT_RUN` — units run as `warden:warden` with a reduced capability set, but no MAC policy ships |
| Man pages / shell completion | `NOT_RUN` — docs are under `/usr/share/doc/warden` |
| Production qualification / soak | `NOT_RUN` — unchanged by packaging |

The RPM was built with rpmbuild 6.0.1 (Ubuntu 26.04 `rpm` package) because the
Rocky 9.9 lab VM had no outbound network for `dnf install rpm-build`. The
resulting package installed and verified with the target's rpm 4.16.1.3. Before
any publication, rebuild the RPM with `rpm-build` on the target distribution and
re-run the install test.

## 7. Rebuilding

```sh
./packaging/test.sh                 # layout + hash self-test, no root
./packaging/build-all.sh dist       # .deb + tarball, plus .rpm when rpmbuild exists
```

`packaging/build-rpm.sh` can be run on any host with `rpmbuild`, using the same
verified binary (`WARDEN_BINARY=/path/to/warden`). See `packaging/README.md`.
