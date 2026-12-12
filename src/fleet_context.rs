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

fn extract_k8s_pod_uid(cgroup: &str) -> Option<String> {
    for seg in cgroup.split('/') {
        let lower = seg.to_ascii_lowercase();
        if let Some(idx) = lower.rfind("pod") {
            let tail = &seg[idx + 3..];
            let trimmed = tail
                .strip_suffix(".slice")
                .unwrap_or(tail)
                .replace('_', "-");
            // Standard UUID length (36 chars with hyphens) or 32 hex chars
            if (trimmed.len() == 36 || trimmed.len() == 32)
                && trimmed.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
            {
                return Some(trimmed);
            }
        }
    }
    None
}

fn extract_k8s_qos_class(cgroup: &str) -> Option<&'static str> {
    let lower = cgroup.to_ascii_lowercase();
    if !lower.contains("kubepods") {
        return None;
    }
    if lower.contains("burstable") {
        Some("burstable")
    } else if lower.contains("besteffort") {
        Some("besteffort")
    } else {
        Some("guaranteed")
    }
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
            if let Some(clean) = sanitize_k8s_label(v, 128) {
                ctx.k8s_pod_name = Some(clean);
                env_populated = true;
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
        // W8-L20: Mark `/proc/<pid>/environ`-derived K8s metadata as untrusted
        // so downstream SIEM/policy consumers distinguish it from kernel cgroup metadata.
        ctx.k8s_metadata_source = Some("proc_environ_untrusted");
    }
}

/// Bounded (64 KiB) enrichment of K8s workload metadata from `/proc/<pid>/environ`.
pub fn enrich_k8s_workload_from_proc(ctx: &mut ContainerContext, pid: u32) {
    use std::io::Read;
    if pid <= 1 || ctx.k8s_pod_uid.is_none() {
        return;
    }
    let Ok(mut f) = std::fs::File::open(format!("/proc/{pid}/environ")) else {
        return;
    };
    let mut buf = vec![0u8; 64 * 1024];
    if let Ok(n) = f.read(&mut buf) {
        enrich_k8s_workload_from_env_bytes(ctx, &buf[..n]);
    }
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
