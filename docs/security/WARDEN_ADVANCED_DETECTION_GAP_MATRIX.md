# WARDEN Advanced Detection Gap Matrix

Campaign: `WARDEN-TRUST-ANTI-TAMPERING-DETECTION-EXPANSION-01`
Workstream: `WARDEN-DETECTION-COVERAGE-AND-INTELLIGENCE-EXPANSION-03`, Phase 6

Evidence statuses are limited to `DIRECTLY_OBSERVED`, `CORRELATED`, `PARTIALLY_OBSERVED`, `UNSUPPORTED`, `UNKNOWN` and `NOT_TESTED`. A mapping describes measured evidence, not attestation of a campaign technique.

| Behavior / technique class | Current sensor evidence | Status | Gap / non-claim |
|---|---|---|---|
| systemd unit definition in load path | `security_inode_create` path ladder, persistence lifecycle `created` | `DIRECTLY_OBSERVED` for path shape; `PARTIALLY_OBSERVED` for lifecycle | Unit contents unread; enablement is a separate observation. |
| systemd `.wants`/`.requires` link or `.service.d` drop-in | Path classification and lifecycle `activation_configured` | `DIRECTLY_OBSERVED` for wiring shape | No proof the unit ran. |
| cron/at schedule artifact | Schedule directory path classification | `DIRECTLY_OBSERVED` for placement | Schedule file content unread. |
| init.d, rc.local, XDG autostart | Path classification | `DIRECTLY_OBSERVED` for placement | Execution must be separately observed. |
| shell profile / sudoers / ld.so.preload / PAM / sshd_config / authorized_keys | Path classification and registered-on-create stage | `PARTIALLY_OBSERVED` | Appending a line to an existing file is not generally visible. |
| Sensitive-file access | ACCESS `(dev, ino)`, intent, observed/denied bit | `DIRECTLY_OBSERVED` | No path, contents, key material or cmdline in the observation finding. |
| Sensitive-file write intent | ACCESS write-intent bit on configured sensitive inode | `DIRECTLY_OBSERVED` for intent | `confirmed_modification = false`; not a write-success claim. |
| Artifact execution | EXEC target compared with tracked artifact path | `CORRELATED` | Requires a measured identity anchor for strong attribution; otherwise `unresolved`. |
| Activation daemon execution | Known daemon exec within activation window | `CORRELATED` | Search/activation behavior is inferred from timing and identity, not from daemon config contents. |
| Shell-originated dial | CONNECT attributed to matched shell identity | `DIRECTLY_OBSERVED` for dial; `CORRELATED` for shell match | No payload or TLS inspection. |
| Preparation → egress | Same `(pid, starttime)` within bounded window | `CORRELATED` | No proof the observed file was transmitted. |
| Persistence activation/execution → egress | Lifecycle marker fed to existing prep queue | `CORRELATED` | No content or payload proof; unresolved identity is counted, not joined. |
| Horizontal/vertical discovery | Bounded dial history by endpoint/port | `CORRELATED` | Allowlisted/common client ports excluded; not an active scan. |
| Exposed listener / relay ambiguity | LISTEN and FLOW shape | `DIRECTLY_OBSERVED` for bind/flow; `CORRELATED` for overlap | Relay finding is explicitly ambiguous; no forwarded-packet proof. |
| Rename-into installs, symlink enablement, in-memory persistence | Current event set does not carry sufficient shape | `UNSUPPORTED` | Requires new sensor or evidence not present in this campaign. |
| Content-level persistence (profile/sudoers line append) | No content read by design | `UNSUPPORTED` | Must not be inferred from write intent. |
| Windows/macOS persistence | No sensor | `UNSUPPORTED` | Out of platform scope. |
| Live host efficacy and false-positive rate | No live exercise | `NOT_TESTED` | Production qualification remains closed. |

## MITRE mapping discipline

Mapping is a retrieval aid, not a verdict. `DIRECTLY_OBSERVED` applies only to the metadata the hook actually emitted. `CORRELATED` applies to bounded, identity-scoped temporal joins. `PARTIALLY_OBSERVED` marks a real but incomplete lifecycle view. `UNSUPPORTED`, `UNKNOWN` and `NOT_TESTED` are never promoted by a mapping.

## Verdict

Phase verdict: `COMPLETE_WITH_LIMITATIONS`.
