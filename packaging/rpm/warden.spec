%global debug_package %{nil}
# Do not run brp-strip / build-id / man compression: the packaged binary must
# stay byte-identical to the qualified artifact. %check proves it.
%global __os_install_post %{nil}

Name:           warden
Version:        0.1.0~rc.14
Release:        1
Summary:        Host-level runtime security guardian (eBPF sensors + Rust agent)
License:        GPL-2.0-only
BuildArch:      x86_64
AutoReqProv:    no

Requires:       glibc >= 2.34
Requires:       systemd
Requires(pre):  shadow-utils

%description
Warden watches a Linux host from the kernel side: eBPF tracepoints,
cgroup hooks, XDP and BPF-LSM programs feed a single Rust agent that
correlates process, file, network and credential activity and reports
findings.

This is a release-candidate (0.1.0-rc.14) candidate package, not a public
release. It installs the daemon, systemd units, a default observe-mode
policy and documentation. The service is deliberately NOT enabled or
started by the package. Production status is NOT QUALIFIED: the rc.14
candidate has not been requalified. On the current 11,553,976-byte artifact /
78e64fe5... object the 2026-12-31 campaign recorded five-kernel guest matrix
PASS 5/5 (252 PASS / 0 FAIL / 0 BLOCKED per guest; 1,260 PASS / 0 FAIL / 0
BLOCKED total), standalone egress PASS 96/0/0, kill-responder PASS 49/0/0,
bare-host PASS 57/0/0/0, clean-host PASS 84/0/0/0 across reboot and synthetic
24 h soak PASS 15/15. Phase 2 containment FAIL (164 PASS / 2 FAIL:
contain.egress.tcp4_lifeline and contain.egress.tcp6_lifeline). Live
production delivery, E-09 forced insert refusal, official Phase 4
adjudication and 24 h real-environment measurement remain NOT_RUN. Historical
rc.10 soak evidence applies only to rc.10.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a %{_sourcedir}/root/. %{buildroot}/

%check
echo "71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2  %{buildroot}/usr/sbin/warden" | sha256sum -c -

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
# H-01: dedicated account for the optional responder broker, distinct from
# `warden`; provision a fallback here as well as in warden.sysusers so a host
# without systemd-sysusers can still enable the opt-in broker units.
getent group warden-priv >/dev/null 2>&1 || groupadd -r warden-priv || {
    echo "warden: ERROR: could not create the warden-priv group" >&2
    exit 1
}
getent passwd warden-priv >/dev/null 2>&1 || \
    useradd -r -g warden-priv -d /var/lib/warden-priv -s /usr/sbin/nologin -M warden-priv || {
    echo "warden: ERROR: could not create the warden-priv user" >&2
    exit 1
}
getent passwd warden-priv >/dev/null 2>&1 || {
    echo "warden: ERROR: the warden-priv user is missing after account setup" >&2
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
# L5-05: resolve numeric account ids once for the opt-in broker units; write
# atomically (same-directory tempfile + rename) with root:warden 0640.
if getent passwd warden >/dev/null 2>&1 && getent passwd warden-priv >/dev/null 2>&1; then
    CORE_UID=$(id -u warden)
    CORE_GID=$(getent group warden | cut -d: -f3)
    PRIV_UID=$(id -u warden-priv)
    PRIV_GID=$(getent group warden-priv | cut -d: -f3)
    BROKER_IDS_TMP=$(mktemp /etc/warden/.broker-ids.env.XXXXXX) || :
    if [ -n "${BROKER_IDS_TMP:-}" ]; then
        printf 'WARDEN_BROKER_CORE_UID=%s\nWARDEN_BROKER_CORE_GID=%s\nWARDEN_PRIV_UID=%s\nWARDEN_PRIV_GID=%s\n' \
            "$CORE_UID" "$CORE_GID" "$PRIV_UID" "$PRIV_GID" >"$BROKER_IDS_TMP"
        chmod 0640 "$BROKER_IDS_TMP"
        chown root:warden "$BROKER_IDS_TMP"
        mv -f "$BROKER_IDS_TMP" /etc/warden/broker-ids.env || rm -f "$BROKER_IDS_TMP"
    fi
fi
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
    # L5-01: activation sockets stop before broker services in one transaction
    # so a queued connection cannot respawn a broker during removal.
    systemctl stop warden.service warden-bpf.socket warden-priv.socket \
        warden-bpf.service warden-priv.service warden-tracefs.service \
        >/dev/null 2>&1 || :
    # L5-02: disable all six units on full removal.
    systemctl disable warden.service warden-bpf.socket warden-priv.socket \
        warden-bpf.service warden-priv.service warden-tracefs.service \
        >/dev/null 2>&1 || :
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
* Thu Dec 31 2026 Warden Release Engineering <release@warden.invalid> - 0.1.0~rc.14-1
- Release-candidate 14 candidate package (portable Zig GLIBC_2.34 binary
  11,553,976 bytes, SHA-256
  71248152e05467579c01d4c3e5cc2135fff76986dd0f26e14de9cd20d2c92de2;
  rebuilt eBPF object 78e64fe5... for Linux 5.14/5.15 and 6.8 verifier
  compatibility and privileged.xdp_cgroup verifier budget, FNV-1a
  7cc7028511f5bce3; out-of-process plugin system and installer hardening).
  Not requalified; five-kernel guest matrix PASS 5/5 (1,260/0/0), standalone
  egress PASS 96/0/0, kill-responder PASS 49/0/0, bare-host 57/0/0/0,
  clean-host 84/0/0/0 across reboot and synthetic 24 h soak PASS 15/15;
  Phase 2 containment FAIL (164 PASS / 2 FAIL); live production delivery,
  E-09, official Phase 4 adjudication and real-environment measurement NOT_RUN.
- Does not enable or start the service.

* Mon Dec 28 2026 Warden Release Engineering <release@warden.invalid> - 0.1.0~rc.13-1
- Release-candidate 13 candidate package (portable Zig GLIBC_2.34 binary
  SHA-256 3e90970e4cba757ad8e485631a0cf9bac92d149d32f5f1fd57c31be29066945a;
  unchanged eBPF object; root easy-installer and hardened tarball installer).
  Not requalified.
- Does not enable or start the service.

* Mon Dec 28 2026 Warden Release Engineering <release@warden.invalid> - 0.1.0~rc.12-1
- Release-candidate 12 candidate package (portable Zig GLIBC_2.34 binary
  SHA-256 c71522d24f83b1ce35b9a5e0c965369655a8f3eb86093a65381994b5053c2e1b;
  unchanged eBPF object; ProcessIdentityEngine tombstone-compaction fix).
  Not requalified.
- Does not enable or start the service.

* Fri Dec 25 2026 Warden Release Engineering <release@warden.invalid> - 0.1.0~rc.11-1
- Release-candidate 11 candidate package (portable Zig GLIBC_2.34 binary
  SHA-256 aff6aafaadd3c04aa848724ff1bcf2eeb62b6a00b33bfb8265b1a6c1077a5ccb;
  pure-Rust TLS, broker/priv systemd socket units). Not requalified.
- Does not enable or start the service.

* Sat Dec 12 2026 Warden Release Engineering <release@warden.invalid> - 0.1.0~rc.2-1
- Release-candidate 2 candidate package built from the qualified portable
  artifact f170751f6c6b1f6312c6b17b9a6128228b2daefd977963b7641d93cc0e85f79e.
- Does not enable or start the service.
