# Warden Enterprise & High-Traffic Web Deployment Blueprint

This guide summarizes the enterprise hardening additions built into Warden V2 for large fleets (1,000+ Linux nodes), Kubernetes clusters, and high-traffic web tiers.

## 1. Alert-Storm & SRE Blast-Radius Protection (`src/enterprise_guard.rs`)
- **Per-Key + Priority-Isolated Global Token-Bucket Budget (`AlertBudgetController`):** Caps duplicate alerts per `(event_type, reason, pid)` at 8/min, and applies the global 300/min cap **separately** to Low/Medium and High/Critical findings, so a noisy low-severity flood can never starve security-critical alerts. The effective ceiling is therefore two independent 300/min windows, not one shared one.
- **Zero Blindness on Critical Escalations:** The first `Critical` alert for a key and any confirmed `kill_chain` escalation always bypass storm suppression. Collapsed counts are surfaced via `suppressed_prior` when the window rolls over.
- **Time-Bounded Exceptions (`ExceptionEngine`):** Maintenance/workload allowlists support `expires_epoch_secs` so temporary exceptions fail closed automatically after expiration.

## 2. High-Traffic Web Server Defense (`src/enterprise_guard.rs`)
- **Web-Shell Drops (`T1505.003`):** Immediately flags creation/modification of `.php`, `.phtml`, `.phar`, `.jsp`, `.jspx`, `.war`, `.aspx`, `.cgi` inside `/var/www/`, `/srv/www/`, `/usr/share/nginx/html/`, and Tomcat webapps.
- **Reverse-Proxy Config Tampering (`T1505.004`):** Flags web/app workers (`nginx`, `php-fpm`, `node`, `java`, `sh`, `bash`) modifying `/etc/nginx/`, `/etc/apache2/`, `/etc/haproxy/`, `/etc/envoy/`, or `/etc/caddy/`.

## 3. Kubernetes & Container Fleet Attribution (`src/fleet_context.rs`)
- Parses `container_runtime` (`containerd`, `docker`, `crio`, `podman`), 12-char `container_id`, and `k8s_pod_uid` directly from Linux cgroup v1/v2 paths with zero extra syscalls and attaches them as flat scalar fields (`container_runtime`, `container_id`, `k8s_pod_uid`) on every container-originated finding.

## 4. Enterprise SIEM & SRE Observability (`src/siem_export.rs`)
- **OCSF v1.1 (`to_ocsf_finding`):** Direct ingestion into AWS Security Lake, Splunk, Datadog, and Google SecOps.
- **Injection-Safe CEF (`to_cef_line`):** Strict header/extension escaping against CR/LF/pipe/equals log injection.
- **Prometheus OpenMetrics (`render_prometheus_metrics`):** Exposes `warden_findings_emitted_total`, `warden_alerts_suppressed_budget_total`, `warden_alerts_suppressed_exception_total`, `warden_quarantine_active`, `warden_audit_chain_seq`, and `warden_ring_loss_ratio`.

## 5. Recommended Phased Enterprise Rollout
1. **Canary (1% of fleet, 72h):** `mode = "observe"`, `QuarantineMode::Shadow`, monitor `warden_ring_loss_ratio` and `warden_alerts_suppressed_budget_total`.
2. **Staging (10% of fleet, 7d):** Tune time-bounded `ExceptionRule` entries for monitoring/backup daemons; verify OCSF/CEF ingestion and `audit_chain::verify_chain`.
3. **Production (100%):** Roll out `observe` + `Shadow` quarantine fleet-wide; opt into `QuarantineMode::Armed` only on isolated high-risk cgroups with WardenCloud/DNS IPs registered in `protected_ips`.

## Systemd Hardening, Sysusers & XDP Configuration (`0.1.0-rc.2`)

- **Dedicated Service Account (`systemd/warden.sysusers`):** Install `systemd/warden.sysusers` into `/usr/lib/sysusers.d/warden.conf` and run `systemd-sysusers` so the `warden:warden` system account and group exist before starting the service.
- **Configuration Permissions (`0640 root:warden`):** Keep `/etc/warden/warden.toml` owned by `root:warden` with mode `0640` (preserved automatically during post-rollback safety restores).
- **Deadman Alert Unit (`systemd/warden-deadman@.service`):** `systemd/warden.service` declares `OnFailure=warden-deadman@%n.service`; install the deadman template alongside `warden.service` so unexpected daemon exits trigger out-of-band alerting.
- **XDP Drop-In (`systemd/warden-xdp.conf.example`):** When enabling `[xdp]`, review and install the optional drop-in override from `systemd/warden-xdp.conf.example` for interface-bound XDP capability scoping.
