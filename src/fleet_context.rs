//! fleet_context.rs — Zero-syscall container & Kubernetes pod context parser
//! from Linux cgroup v1/v2 paths for multi-tenant enterprise fleets.
//!
//! Extracts `container_runtime` (`containerd`, `docker`, `crio`, `podman`),
//! `container_id` (64-hex truncated to 12 chars), and `k8s_pod_uid` directly
//! from `ProcessInfo.cgroup` so SOC/SIEM teams can pinpoint the exact pod and
//! container on 1,000+ node clusters without extra `/proc` or CRI API calls.

use serde::Serialize;

/// Parsed container / Kubernetes workload identity from a cgroup path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContainerContext {
    pub runtime: &'static str,
    pub container_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_pod_uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_qos_class: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_pod_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_container_name: Option<String>,
    /// W8-L20: Provenance of K8s workload fields (`"cgroup"` vs `"proc_environ_untrusted"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_metadata_source: Option<&'static str>,
}

/// Parse container runtime, short container ID, and Kubernetes pod UID from a
/// Linux cgroup v1/v2 path (e.g.,
/// `/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234_5678.slice/cri-containerd-a1b2c3...scope`
/// or `/system.slice/docker-a1b2c3...scope`).
pub fn parse_container_context(cgroup: &str) -> Option<ContainerContext> {
    if cgroup.is_empty() || cgroup == "/" {
        return None;
    }

    let k8s_pod_uid = extract_k8s_pod_uid(cgroup);
    let k8s_qos_class = extract_k8s_qos_class(cgroup);
    let k8s_metadata_source = k8s_pod_uid.as_ref().map(|_| "cgroup");

    // Inspect path segments from leaf upward to find runtime + 64-hex container ID.
    for seg in cgroup.rsplit('/') {
        let clean = seg.strip_suffix(".scope").unwrap_or(seg);
        if let Some(id) = clean
            .strip_prefix("cri-containerd-")
            .or_else(|| clean.strip_prefix("containerd-"))
        {
            if is_hex_container_id(id) {
                return Some(ContainerContext {
                    runtime: "containerd",
                    container_id: short_id(id),
                    k8s_pod_uid,
                    k8s_qos_class,
                    k8s_namespace: None,
                    k8s_pod_name: None,
                    k8s_container_name: None,
                    k8s_metadata_source,
                });
            }
        }
        if let Some(id) = clean.strip_prefix("docker-") {
            if is_hex_container_id(id) {
                return Some(ContainerContext {
                    runtime: "docker",
                    container_id: short_id(id),
                    k8s_pod_uid,
                    k8s_qos_class,
                    k8s_namespace: None,
                    k8s_pod_name: None,
                    k8s_container_name: None,
                    k8s_metadata_source,
                });
            }
        }
        if let Some(id) = clean.strip_prefix("crio-") {
            if is_hex_container_id(id) {
                return Some(ContainerContext {
                    runtime: "crio",
                    container_id: short_id(id),
                    k8s_pod_uid,
                    k8s_qos_class,
                    k8s_namespace: None,
                    k8s_pod_name: None,
                    k8s_container_name: None,
                    k8s_metadata_source,
                });
            }
        }
        if let Some(id) = clean.strip_prefix("libpod-") {
            if is_hex_container_id(id) {
                return Some(ContainerContext {
                    runtime: "podman",
                    container_id: short_id(id),
                    k8s_pod_uid,
                    k8s_qos_class,
                    k8s_namespace: None,
                    k8s_pod_name: None,
                    k8s_container_name: None,
                    k8s_metadata_source,
                });
            }
        }
        // Classic cgroup v1 `/docker/<64-hex>` or `/kubepods/.../<64-hex>`
        if is_hex_container_id(clean) {
            let runtime = if cgroup.contains("/docker/") {
                "docker"
            } else if cgroup.contains("crio") {
                "crio"
            } else {
                "containerd"
            };
            return Some(ContainerContext {
                runtime,
                container_id: short_id(clean),
                k8s_pod_uid,
                k8s_qos_class,
                k8s_namespace: None,
                k8s_pod_name: None,
                k8s_container_name: None,
                k8s_metadata_source,
            });
        }
    }

    None
}

fn is_hex_container_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn short_id(id: &str) -> String {
    id.chars().take(12).collect()
}

fn is_valid_k8s_pod_uid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() == 32 {
        return b.iter().all(|c| c.is_ascii_hexdigit());
    }
    if b.len() == 36 {
        // Strict 8-4-4-4-12 UUID format (hyphens ONLY at 8, 13, 18, 23).
        return b[8] == b'-'
            && b[13] == b'-'
            && b[18] == b'-'
            && b[23] == b'-'
            && b.iter()
                .enumerate()
                .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit());
    }
    false
}

fn has_kubepods_ancestor_idx(segs: &[&str]) -> Option<usize> {
    segs.iter().position(|seg| {
        let l = seg.to_ascii_lowercase();
        l == "kubepods" || l == "kubepods.slice"
    })
}

fn extract_k8s_pod_uid(cgroup: &str) -> Option<String> {
    // R31-T2-07: Require a proper `kubepods`/`kubepods.slice` ancestor segment
    // and strict UUID (32-hex or 8-4-4-4-12) format so non-K8s cgroups cannot
    // spoof kernel-trusted `"cgroup"` Kubernetes attribution.
    let segs: Vec<&str> = cgroup.split('/').collect();
    let kube_idx = has_kubepods_ancestor_idx(&segs)?;
    for seg in &segs[kube_idx + 1..] {
        let lower = seg.to_ascii_lowercase();
        if let Some(idx) = lower.rfind("pod") {
            let tail = &seg[idx + 3..];
            let trimmed = tail
                .strip_suffix(".slice")
                .unwrap_or(tail)
                .replace('_', "-");
            if is_valid_k8s_pod_uid(&trimmed) {
                return Some(trimmed);
            }
        }
    }
    None
}

fn extract_k8s_qos_class(cgroup: &str) -> Option<&'static str> {
    // R31-T2-07: Match QoS class strictly on segment boundaries under `kubepods`.
    let segs: Vec<&str> = cgroup.split('/').collect();
    let kube_idx = has_kubepods_ancestor_idx(&segs)?;
    for seg in &segs[kube_idx + 1..] {
        let l = seg.to_ascii_lowercase();
        if l == "burstable" || l == "kubepods-burstable.slice" {
            return Some("burstable");
        }
        if l == "besteffort" || l == "kubepods-besteffort.slice" {
            return Some("besteffort");
        }
    }
    Some("guaranteed")
}

/// Privacy-safe enrichment of Kubernetes downward-API workload metadata from
/// NUL-separated `/proc/<pid>/environ` bytes. Inspects ONLY safe K8s identity
/// keys (`POD_NAMESPACE`, `KUBERNETES_NAMESPACE`, `POD_NAME`, `KUBERNETES_POD_NAME`,
/// `CONTAINER_NAME`, `HOSTNAME`) — never reads or retains tokens or secrets.
fn sanitize_k8s_label(raw: &str, max_len: usize) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(max_len)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

pub fn enrich_k8s_workload_from_env_bytes(ctx: &mut ContainerContext, raw_environ: &[u8]) {
    let mut env_populated = false;
    for entry in raw_environ.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Ok(s) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some(v) = s
            .strip_prefix("POD_NAMESPACE=")
            .or_else(|| s.strip_prefix("KUBERNETES_NAMESPACE="))
        {
            if ctx.k8s_namespace.is_none() {
                if let Some(clean) = sanitize_k8s_label(v, 63) {
                    ctx.k8s_namespace = Some(clean);
                    env_populated = true;
                }
            }
        } else if let Some(v) = s
            .strip_prefix("POD_NAME=")
            .or_else(|| s.strip_prefix("KUBERNETES_POD_NAME="))
        {
            // R31-T2-08: Do not overwrite an already-populated pod name.
            if ctx.k8s_pod_name.is_none() {
                if let Some(clean) = sanitize_k8s_label(v, 128) {
                    ctx.k8s_pod_name = Some(clean);
                    env_populated = true;
                }
            }
        } else if let Some(v) = s.strip_prefix("CONTAINER_NAME=") {
            if ctx.k8s_container_name.is_none() {
                if let Some(clean) = sanitize_k8s_label(v, 64) {
                    ctx.k8s_container_name = Some(clean);
                    env_populated = true;
                }
            }
        } else if let Some(v) = s.strip_prefix("HOSTNAME=") {
            if ctx.k8s_pod_uid.is_some() && ctx.k8s_pod_name.is_none() {
                if let Some(clean) = sanitize_k8s_label(v, 128) {
                    ctx.k8s_pod_name = Some(clean);
                    env_populated = true;
                }
            }
        }
    }
    if env_populated {
        // W8-L20 / R36-T2-15: Preserve trusted cgroup provenance for `k8s_pod_uid`
        // while still marking `/proc/<pid>/environ`-derived fields as untrusted.
        ctx.k8s_metadata_source = if ctx.k8s_metadata_source == Some("cgroup") {
            Some("cgroup_and_proc_environ_untrusted")
        } else {
            Some("proc_environ_untrusted")
        };
    }
}

/// Bounded (64 KiB) enrichment of K8s workload metadata from `/proc/<pid>/environ`,
/// bracketed with `starttime_of(pid)` before and after the read to prevent
/// PID-reuse TOCTOU attribution (R31-T2-08).
pub fn enrich_k8s_workload_from_proc(ctx: &mut ContainerContext, pid: u32) {
    use std::io::Read;
    if pid <= 1 || ctx.k8s_pod_uid.is_none() {
        return;
    }
    let Some(st_before) = crate::events::starttime_of(pid) else {
        return;
    };
    let Ok(mut f) = std::fs::File::open(format!("/proc/{pid}/environ")) else {
        return;
    };
    let mut buf = vec![0u8; 64 * 1024];
    let Ok(n) = f.read(&mut buf) else {
        return;
    };
    if crate::events::starttime_of(pid) != Some(st_before) {
        return;
    }
    enrich_k8s_workload_from_env_bytes(ctx, &buf[..n]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_k8s_containerd_and_docker_cgroup_v2_paths() {
        let k8s_cg = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_1234567890ab.slice/cri-containerd-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope";
        let ctx = parse_container_context(k8s_cg).expect("k8s containerd cgroup must parse");
        assert_eq!(ctx.runtime, "containerd");
        assert_eq!(ctx.container_id, "0123456789ab");
        assert_eq!(
            ctx.k8s_pod_uid.as_deref(),
            Some("12345678-1234-1234-1234-1234567890ab")
        );

        let docker_cg = "/system.slice/docker-fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210.scope";
        let dctx = parse_container_context(docker_cg).expect("docker cgroup must parse");
        assert_eq!(dctx.runtime, "docker");
        assert_eq!(dctx.container_id, "fedcba987654");
        assert!(dctx.k8s_pod_uid.is_none());

        assert!(parse_container_context("/system.slice/nginx.service").is_none());
        assert_eq!(ctx.k8s_qos_class, Some("burstable"));
    }

    #[test]
    fn enriches_k8s_workload_from_downward_api_env_without_reading_secrets() {
        let k8s_cg = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_1234567890ab.slice/cri-containerd-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope";
        let mut ctx = parse_container_context(k8s_cg).expect("must parse");
        let env = b"AWS_SECRET_ACCESS_KEY=supersecret\x00POD_NAMESPACE=payments\x00POD_NAME=checkout-api-7d9f\x00CONTAINER_NAME=api\x00";
        enrich_k8s_workload_from_env_bytes(&mut ctx, env);
        assert_eq!(ctx.k8s_namespace.as_deref(), Some("payments"));
        assert_eq!(ctx.k8s_pod_name.as_deref(), Some("checkout-api-7d9f"));
        assert_eq!(ctx.k8s_container_name.as_deref(), Some("api"));
    }
}
