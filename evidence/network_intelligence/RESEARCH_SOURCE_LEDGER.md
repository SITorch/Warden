# Research source ledger — advanced network intelligence

Checked 2026-11-28. This ledger records what each external source actually
supports. MITRE, kernel/eBPF documentation and RFCs are reference context only:
none of them proves that WARDEN implements, sees, decrypts or blocks anything.
The ground truth for WARDEN behaviour is the local source and the verification
logs in this evidence bundle.

## 1. MITRE ATT&CK techniques fetched from parent pages

| Technique | URL | Version | Created | Last modified | Relevance actually supported | Boundary |
|---|---|---:|---|---|---|---|
| T1071 Application Layer Protocol | https://attack.mitre.org/techniques/T1071/ | 2.4 | 31 May 2017 | 03 Sep 2026 | Application-layer C2 is a threat pattern; motivates metadata-only egress correlation | No claim that Warden parses application protocols |
| T1071.004 Web Protocols / DNS tunneling context | https://attack.mitre.org/techniques/T1071/004/ | 1.4 | 15 Mar 2020 | 03 Sep 2026 | DNS/application-layer abuse is a detection topic | Warden does **not** read DNS query names, TLS SNI, certificates or payloads |
| T1046 Network Service Discovery | https://attack.mitre.org/techniques/T1046/ | 3.2 | 31 May 2017 | 03 Nov 2026 | Repeated dial fan-out is relevant to discovery doctrine | Warden sees dial *shape* only; it sends no probes and inspects no responses |
| T1090 Proxy | https://attack.mitre.org/techniques/T1090/ | 3.2 | 31 May 2017 | 08 Sep 2026 | Proxy/bridge behaviour motivates inbound/outbound overlap findings | Overlap is temporal co-occurrence, not proof of forwarding |
| T1041 Exfiltration Over C2 Channel | https://attack.mitre.org/techniques/T1041/ | 2.4 | 31 May 2017 | 11 Sep 2026 | Preparation-to-egress correlation is relevant context | No per-flow bytes, content or transmission proof |
| T1095 Non-Application Layer Protocol | https://attack.mitre.org/techniques/T1095/ | 2.4 | 31 May 2017 | 03 Sep 2026 | Raw transport egress relevance | No protocol classification beyond existing event metadata |
| T1571 Non-Standard Port | https://attack.mitre.org/techniques/T1571/ | 1.3 | 14 Mar 2020 | 03 Nov 2026 | Uncommon destination ports are useful context | Port number alone is not malicious proof; allowlists and common ports suppress noise |
| T1572 Protocol Tunneling | https://attack.mitre.org/techniques/T1572/ | 1.1 | 15 Mar 2020 | 03 Sep 2026 | Tunnel behaviour is relevant doctrine | No payload, TLS, QUIC or tunnel-content claim |
| T1048 Exfiltration Over Alternative Protocol | https://attack.mitre.org/techniques/T1048/ | 1.6 | 31 May 2017 | 03 Sep 2026 | Cross-domain egress relevance | No byte-count or content claim |
| T1020 Automated Exfiltration | https://attack.mitre.org/techniques/T1020/ | 1.3 | 31 May 2017 | 12 May 2026 | Repeated transfer behaviour relevance | No exfiltration verdict; only temporal correlation |
| T1030 Data Transfer Size Limits | https://attack.mitre.org/techniques/T1030/ | 1.2 | 31 May 2017 | 16 Sep 2026 | Volume-shaping doctrine | Warden publishes per-flow byte counts as unsupported |
| T1018 Remote System Discovery | https://attack.mitre.org/techniques/T1018/ | 3.6 | 31 May 2017 | 12 May 2026 | Remote-discovery relevance | No OS discovery-command semantics or host-response visibility |
| T1049 System Network Connections Discovery | https://attack.mitre.org/techniques/T1049/ | 2.5 | 31 May 2017 | 12 May 2026 | Local connection-discovery relevance | Full Linux socket coverage is explicitly unsupported |

## 2. MITRE detection strategies

The direct detection-strategy URLs returned HTTP 404 in this pass. Titles and
IDs below were verified from the linked detection lists on the named parent
technique pages, not from the missing standalone pages.

| ID | Parent page used | Verified title from parent page | Boundary |
|---|---|---|---|
| DET0444 | https://attack.mitre.org/techniques/T1071/ | Detection of Command and Control Over Application Layer Protocols | Detection doctrine; not evidence of WARDEN application-layer visibility |
| DET0400 | https://attack.mitre.org/techniques/T1071/004/ | Behavioral Detection of DNS Tunneling and Application Layer Abuse | WARDEN has no DNS-name or application-data sensor |
| DET0445 | https://attack.mitre.org/techniques/T1090/ | Detection of Proxy Infrastructure Setup and Traffic Bridging | WARDEN reports overlap only, not forwarding proof |
| DET0376 | https://attack.mitre.org/techniques/T1046/ | Behavioral Detection Strategy for Network Service Discovery Across Platforms | WARDEN reports dial shape only, not an active scan |

404 checks performed: `DET0444`, `DET0400`, `DET0445`, `DET0376` at
`https://attack.mitre.org/detections/<ID>/`.

## 3. Kernel / eBPF reference sources

| Source | URL | Retrieved version/date | Supports | Boundary |
|---|---|---|---|---|
| eBPF Docs, cgroup sock-addr program type | https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SOCK_ADDR/ | Page retrieved 2026-11-28; no explicit version printed in retrieved text | Existing cgroup connect/sendmsg hooks observe intended socket addresses such as connect and sendmsg destinations | This pass did not rebuild, load or attach any BPF object; the existing object is unchanged by this work |
| eBPF Docs, `bpf_get_socket_cookie` | https://docs.ebpf.io/linux/helper-function/bpf_get_socket_cookie/ | Page retrieved 2026-11-28; no explicit version printed in retrieved text | A socket cookie can identify a kernel socket object in eBPF programs | WARDEN's new tracker does **not** depend on a socket cookie; it joins events by `pid + kernel starttime` |
| Linux kernel BPF program-type page | https://docs.kernel.org/userspace-api/ebpf/prog-type.html | HTTP 404 on 2026-11-28 | Unavailable in this pass | No claim is based on this URL |

## 4. Standards reference

| Source | URL | Version/date | Supports | Boundary |
|---|---|---|---|---|
| RFC 7011, IPFIX | https://www.rfc-editor.org/rfc/rfc7011 | September 2013; STD 77 | Flow records are metadata records with an information-model vocabulary; useful context for separating flow metadata from payload | RFC is not a WARDEN implementation claim; WARDEN emits its own local findings and does not export IPFIX |

## 5. Local ground truth

`src/network_intel.rs`, `src/detect.rs`, `src/main.rs`, `src/explain.rs`,
`src/telemetry.rs`, the two coverage matrices, and the logs in this evidence
directory are the authority for what this pass implemented and verified. Where
external doctrine is broader than the implementation, the implementation
boundary wins: no DNS names, TLS SNI/certificates, application payloads,
encrypted content, per-flow byte counts, active scanning, listener probing,
remediation, egress enforcement, or full Linux socket coverage.
