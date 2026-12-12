# Warden packaging (release-candidate)

These scripts turn the **already-built, already-qualified** portable artifact
into candidate installable packages:

| Format | Name |
|---|---|
| Debian/Ubuntu | `warden_0.1.0~rc.2-1_amd64.deb` |
| RHEL/Rocky/Fedora | `warden-0.1.0~rc.2-1.x86_64.rpm` |
| Portable | `warden-0.1.0-rc.2-linux-x86_64.tar.gz` |

GitHub rewrites `~` to `.` in release asset names. A file built here as
`warden_0.1.0~rc.2-1_amd64.deb` is published as
`warden_0.1.0.rc.2-1_amd64.deb` (same for the RPM); the archive bytes and the
package metadata are unchanged, and the release `SHA256SUMS` uses the download
names so `sha256sum -c SHA256SUMS` works after downloading.

They are **candidate** packages. Nothing here tags, publishes, or announces a
release, and none of it changes the production status: `PRQ_05` is `PARTIAL`
(6 of 7 kernel rows; Rocky Linux 10 blocked) and no soak has been run.

## What a package installs

```
/usr/sbin/warden                                   0755 root:root
/etc/warden/warden.toml                            0640 root:warden  (conffile)
/usr/lib/systemd/system/warden.service             0644
/usr/lib/systemd/system/warden-deadman@.service    0644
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

`packaging/artifact.env` pins the RC.2 artifact:

```
sha256  f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e
object  1343ce72e4daee3cb9f9591ef324a23a44fa938309ec5bb47e1939a7fc57623e
```

Every build script hashes its input binary and refuses to continue on a
mismatch. The RPM spec also disables strip/build-id and re-checks the staged
payload in `%check`, so the installed binary is byte-identical to the qualified
artifact. For a deliberately unqualified development build set
`WARDEN_ALLOW_UNVERIFIED=1`; the build prints a warning and must not be
published.

## Build

```sh
./packaging/build-all.sh dist
```

* `.deb` needs only `dpkg-deb`.
* `.rpm` needs `rpmbuild` (`rpm-build` on RHEL-family, `rpm` on Debian).
  `build-all.sh` skips it with a message when it is absent.
* The tarball is reproducible: sorted members, `root:root`, fixed mtime from
  `SOURCE_DATE_EPOCH` (defaults to the HEAD commit time), `gzip -n`.

Build individual formats:

```sh
./packaging/build-deb.sh dist
./packaging/build-rpm.sh dist
./packaging/build-tarball.sh dist
```

Build the RPM on a host that has `rpmbuild`, using the same verified binary:

```sh
WARDEN_BINARY=/path/to/warden ./packaging/build-rpm.sh dist
```

`build-all.sh` writes `dist/SHA256SUMS` and `dist/PROVENANCE.txt`.

## Test an install

Use a disposable machine or VM; these commands really install packages.

```sh
# Debian/Ubuntu
sudo dpkg -i warden_0.1.0~rc.2-1_amd64.deb
warden --version
systemctl is-enabled warden || echo "correctly not enabled"
systemctl is-active  warden || echo "correctly not started"
stat -c '%a %U:%G' /etc/warden /etc/warden/warden.toml
sudo dpkg -r warden
test -f /etc/warden/warden.toml && echo "policy preserved"

# RHEL/Rocky
sudo rpm -ivh warden-0.1.0~rc.2-1.x86_64.rpm
# same checks, then:
sudo rpm -e warden

# Tarball
tar xzf warden-0.1.0-rc.2-linux-x86_64.tar.gz
sudo ./warden-0.1.0-rc.2-linux-x86_64/install.sh --prefix /usr
sudo ./warden-0.1.0-rc.2-linux-x86_64/install.sh --uninstall
```

## Non-goals

* No repository metadata, signing keys, or upload. Signing and publication are
  separate, explicit decisions.
* No auto-start, no default bridge credentials, no generated policy per host.
  Use `scripts/install_wizard.sh` or `warden --profile ...` for that.
* No bundled BPF toolchain: the object is embedded in the binary.
* No shell completion/man pages yet; documentation lives under
  `/usr/share/doc/warden`.
