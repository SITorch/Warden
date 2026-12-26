%global debug_package %{nil}
# Do not run brp-strip / build-id / man compression: the packaged binary must
# stay byte-identical to the qualified artifact. %check proves it.
%global __os_install_post %{nil}

Name:           warden
Version:        0.1.0~rc.11
Release:        1
Summary:        Host-level runtime security guardian (eBPF sensors + Rust agent)
License:        GPL-2.0-only
BuildArch:      x86_64
AutoReqProv:    no

Requires:       glibc >= 2.39
Requires:       libgcc
Requires:       systemd
Requires(pre):  shadow-utils

%description
Warden watches a Linux host from the kernel side: eBPF tracepoints,
cgroup hooks, XDP and BPF-LSM programs feed a single Rust agent that
correlates process, file, network and credential activity and reports
findings.

This is a release-candidate (0.1.0-rc.11) candidate package, not a public
release. It installs the daemon, systemd units, a default observe-mode
policy and documentation. The service is deliberately NOT enabled or
started by the package. Production status is NOT QUALIFIED: the rc.11
candidate has not been requalified and no rc.11 kernel matrix or soak has
been run (historical rc.10 soak evidence applies only to rc.10).

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a %{_sourcedir}/root/. %{buildroot}/

%check
echo "01e9799bd1fd277e1465a3c4bac21aa18ce447b19af579564675df56ce11269a  %{buildroot}/usr/sbin/warden" | sha256sum -c -

%pre
getent group warden >/dev/null 2>&1 || groupadd -r warden || {
    echo "warden: ERROR: could not create the warden group" >&2
    exit 1
}
getent passwd warden >/dev/null 2>&1 || \
    useradd -r -g warden -d /var/lib/warden -s /usr/sbin/nologin -M warden || {
    echo "warden: ERROR: could not create the warden user" >&2
    exit 1
}
getent passwd warden >/dev/null 2>&1 || {
    echo "warden: ERROR: the warden user is missing after account setup" >&2
    exit 1
}
exit 0

%post
if [ -x /usr/bin/systemd-sysusers ]; then
    /usr/bin/systemd-sysusers /usr/lib/sysusers.d/warden.conf >/dev/null 2>&1 || :
fi
install -d -m 0750 -o root -g warden /etc/warden 2>/dev/null || :
if [ -f /etc/warden/warden.toml ] && [ ! -L /etc/warden/warden.toml ]; then
    chown root:warden /etc/warden/warden.toml 2>/dev/null || :
    chmod 0640 /etc/warden/warden.toml
fi
install -d -m 0700 -o warden -g warden /var/lib/warden 2>/dev/null || :
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    # Upgrade only ($1 >= 2 in RPM; $1 == 1 is fresh install): a fresh install stays stopped and nothing calls `enable`.
    if [ "$1" -ge 2 ]; then
        systemctl try-restart warden.service >/dev/null 2>&1 || :
    fi
fi
echo "warden: installed and NOT started. Review /etc/warden/warden.toml, then:"
echo "warden:   systemctl enable --now warden"

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl stop warden.service >/dev/null 2>&1 || :
    systemctl stop warden-bpf.service >/dev/null 2>&1 || :
    systemctl stop warden-priv.service >/dev/null 2>&1 || :
    systemctl stop warden-bpf.socket >/dev/null 2>&1 || :
    systemctl stop warden-priv.socket >/dev/null 2>&1 || :
    systemctl stop warden-tracefs.service >/dev/null 2>&1 || :
fi
if [ "$1" -eq 0 ] && [ -x /usr/libexec/warden/warden-tracefs-grant ]; then
    /usr/libexec/warden/warden-tracefs-grant restore >/dev/null 2>&1 || :
fi
exit 0

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi
exit 0

%files
%attr(0755,root,root) /usr/sbin/warden
%attr(0755,root,root) /usr/libexec/warden/warden-tracefs-grant
%dir %attr(0750,root,warden) /etc/warden
%config(noreplace) %attr(0640,root,warden) /etc/warden/warden.toml
%attr(0644,root,root) /usr/lib/systemd/system/warden.service
%attr(0644,root,root) /usr/lib/systemd/system/warden-tracefs.service
%attr(0644,root,root) /usr/lib/systemd/system/warden-deadman@.service
%attr(0644,root,root) /usr/lib/systemd/system/warden-bpf.service
%attr(0644,root,root) /usr/lib/systemd/system/warden-bpf.socket
%attr(0644,root,root) /usr/lib/systemd/system/warden-priv.service
%attr(0644,root,root) /usr/lib/systemd/system/warden-priv.socket
%attr(0644,root,root) /usr/lib/sysusers.d/warden.conf
%dir %attr(0755,root,root) /usr/share/doc/warden
%dir %attr(0755,root,root) /usr/share/doc/warden/security
%dir %attr(0755,root,root) /usr/share/doc/warden/examples
%attr(0644,root,root) /usr/share/doc/warden/README.md
%attr(0644,root,root) /usr/share/doc/warden/CHANGELOG.md
%attr(0644,root,root) /usr/share/doc/warden/LICENSE
%attr(0644,root,root) /usr/share/doc/warden/THIRD_PARTY_NOTICES.md
%attr(0644,root,root) /usr/share/doc/warden/security/warden_coverage_matrix.md
%attr(0644,root,root) /usr/share/doc/warden/security/warden_phase7_egress_enforcement.md
%attr(0644,root,root) /usr/share/doc/warden/examples/warden.toml

%changelog
* Fri Dec 25 2026 Warden Release Engineering <release@warden.invalid> - 0.1.0~rc.11-1
- Release-candidate 11 candidate package (host-built GLIBC_2.39 binary
  SHA-256 01e9799bd1fd277e1465a3c4bac21aa18ce447b19af579564675df56ce11269a;
  pure-Rust TLS, broker/priv systemd socket units). Not requalified.
- Does not enable or start the service.

* Sat Dec 12 2026 Warden Release Engineering <release@warden.invalid> - 0.1.0~rc.2-1
- Release-candidate 2 candidate package built from the qualified portable
  artifact f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e.
- Does not enable or start the service.
