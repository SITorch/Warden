//! inspection.rs - bounded kernel BPF inventory snapshot and reconciliation.
//!
//! Read-only: `KernelBpfInspection` enumerates programs, links and maps with
//! `BPF_*_GET_NEXT_ID` under a fixed cap and `reconcile_bpf` compares the result
//! against the attach-time snapshot. Nothing here repairs, loads or detaches.

use super::*;

// ── Phase 5: bounded kernel BPF reconciliation ──────────────────────────────
//
// The attachment booleans elsewhere in this module answer "did OUR attach calls
// return Ok?". They cannot answer "is the hook still in the kernel now?". This
// section asks the kernel for the current program/link inventory, compares it
// against the inventory captured at attach time, and reports the difference.
// It NEVER repairs, reattaches, unloads or otherwise changes kernel state: an
// operator, not the sensor, decides what a drift means.

/// Hard bound on one side of one comparison. The host may be running unrelated
/// BPF programs; a snapshot is a bounded sample, never an unbounded mirror of
/// kernel state.
pub const BPF_SNAPSHOT_MAX: usize = 256;
/// Work bound for the iteration itself. Past this many items the scan stops and
/// reports a lower bound on what it omitted instead of walking an arbitrary
/// kernel-supplied list.
const BPF_SCAN_MAX: usize = 4 * BPF_SNAPSHOT_MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedProgram {
    pub id: u32,
    /// Kernel program names are capped at 16 bytes by the kernel; `None` means
    /// the kernel did not expose one. Identity is always the id, never the name.
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedLink {
    pub id: u32,
    /// The link's parent program. Retained so reconciliation can distinguish a
    /// stable link id that was rebound to a different program from an unchanged
    /// identity.
    pub prog_id: u32,
}

/// The kernel-exposed shape of a map. Contents are never read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapShape {
    /// `None` means the kernel did not expose a map type this Aya version can
    /// name; it is never coerced to a benign zero.
    pub map_type: Option<u32>,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedMap {
    pub id: u32,
    pub name: Option<String>,
    pub shape: MapShape,
}

/// Kernel ids captured from THIS agent's loaded map handles, before any map is
/// moved into a typed reader. This is the attribution evidence the name/shape
/// inventory cannot provide: an id read back from our own map fd is a fact
/// about our object, not a guess from a kernel-wide name match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapIdentitySnapshot {
    pub maps: Vec<ObservedMap>,
    /// Every map in the loaded object was read and answered
    /// `BPF_OBJ_GET_INFO_BY_FD`. False means identity is UNPROVEN, never clean.
    pub complete: bool,
}

/// Borrow the `MapData` behind any Aya map enum variant. Aya does not expose a
/// generic accessor on `Map`; the variants all wrap the same descriptor-bearing
/// type, so this match is only about reaching it without cloning a map.
pub(super) fn map_data(map: &Map) -> &MapData {
    match map {
        Map::Array(m)
        | Map::BloomFilter(m)
        | Map::CpuMap(m)
        | Map::DevMap(m)
        | Map::DevMapHash(m)
        | Map::HashMap(m)
        | Map::LpmTrie(m)
        | Map::LruHashMap(m)
        | Map::PerCpuArray(m)
        | Map::PerCpuHashMap(m)
        | Map::PerCpuLruHashMap(m)
        | Map::PerfEventArray(m)
        | Map::ProgramArray(m)
        | Map::Queue(m)
        | Map::RingBuf(m)
        | Map::SockHash(m)
        | Map::SockMap(m)
        | Map::Stack(m)
        | Map::StackTraceMap(m)
        | Map::Unsupported(m)
        | Map::XskMap(m) => m,
    }
}

/// Read the kernel id and shape of every map still owned by `ebpf`. Metadata
/// only; no map contents are read and no map is mutated. Called before the
/// first `take_map`, when the loaded object still owns all of its descriptors.
/// Linux truncates BPF object names in `bpf_map_info.name` to
/// `BPF_OBJ_NAME_LEN - 1` (15 bytes) because the 16-byte kernel buffer is
/// NUL-terminated. Normalizing ELF manifest and captured map names to the same
/// 15-byte boundary eliminates false drift on 16+ byte ELF map names such as
/// `net_volume_stats` (which the kernel reports as `net_volume_stat`).
const BPF_OBJ_NAME_MAX_LEN: usize = 15;

pub(super) fn kernel_bpf_obj_name(name: &str) -> String {
    if name.len() <= BPF_OBJ_NAME_MAX_LEN {
        return name.to_string();
    }
    let mut end = BPF_OBJ_NAME_MAX_LEN;
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_string()
}

pub(super) fn capture_map_identity(ebpf: &Ebpf) -> MapIdentitySnapshot {
    let mut out = MapIdentitySnapshot {
        maps: Vec::with_capacity(ebpf.maps().count()),
        complete: true,
    };
    for (name, map) in ebpf.maps() {
        match map_data(map).info() {
            Ok(info) => out.maps.push(ObservedMap {
                id: info.id(),
                name: Some(kernel_bpf_obj_name(name)),
                shape: MapShape {
                    map_type: info.map_type().ok().map(|kind| kind as u32),
                    key_size: info.key_size(),
                    value_size: info.value_size(),
                    max_entries: info.max_entries(),
                    flags: info.map_flags(),
                },
            }),
            Err(e) => {
                out.complete = false;
                log::warn!(
                    "bpf identity: could not read the kernel id of map {name} ({e}); map \
                     ownership will be reported as UNPROVEN, not MATCHED"
                );
            }
        }
    }
    out
}

/// A bounded view of `BPF_PROG_GET_NEXT_ID` / `BPF_LINK_GET_NEXT_ID` and
/// `BPF_MAP_GET_NEXT_ID`. Used for BOTH the expected inventory and a later live
/// observation, so both sides go through exactly the same reduction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BpfSnapshot {
    pub programs: Vec<ObservedProgram>,
    pub links: Vec<ObservedLink>,
    pub maps: Vec<ObservedMap>,
    /// Lower bound on retained entries omitted because the bound was reached.
    /// Non-zero means this snapshot is NOT a complete inventory.
    pub programs_omitted_at_least: u64,
    pub links_omitted_at_least: u64,
    pub maps_omitted_at_least: u64,
    /// Aya yields a single error item when iteration cannot be performed (for
    /// example, without privilege). That is `UNAVAILABLE`, never an empty clean
    /// inventory.
    pub program_iteration_failed: bool,
    pub link_iteration_failed: bool,
    pub map_iteration_failed: bool,
    /// The expected map manifest could not be parsed from the embedded object.
    /// This is a local definition failure, not a kernel read failure.
    pub map_definition_failed: bool,
    /// RASA-087: Cgroup BPF links whose `cgroup_id` collapsed to 0 (detached
    /// after cgroup rmdir / container death while the link fd stayed open).
    pub detached_cgroup_links: Vec<u32>,
    /// IDs captured from this agent's own loaded map handles. Used only on the
    /// expected side; an observed snapshot leaves this default/incomplete.
    pub map_identity: MapIdentitySnapshot,
}

impl BpfSnapshot {
    pub(super) fn programs_complete(&self) -> bool {
        !self.program_iteration_failed && self.programs_omitted_at_least == 0
    }

    pub(super) fn links_complete(&self) -> bool {
        !self.link_iteration_failed && self.links_omitted_at_least == 0
    }

    pub(super) fn maps_complete(&self) -> bool {
        !self.map_iteration_failed && !self.map_definition_failed && self.maps_omitted_at_least == 0
    }
}

/// The seam the reconciliation is tested against. The real implementation reads
/// the kernel; tests supply a fixed snapshot so drift and unreadability can be
/// exercised without loading BPF.
pub trait BpfInspection {
    fn snapshot(&self) -> BpfSnapshot;
}

pub struct KernelBpfInspection;

impl BpfInspection for KernelBpfInspection {
    fn snapshot(&self) -> BpfSnapshot {
        let mut out = BpfSnapshot::default();
        let mut seen_programs = BTreeSet::new();

        // `loaded_programs()` is a stable aya API. An Err item means the kernel
        // refused the walk; stop and say so instead of presenting the entries
        // collected so far as if they were the whole answer.
        for (index, item) in aya::programs::loaded_programs().enumerate() {
            if index >= BPF_SCAN_MAX {
                out.programs_omitted_at_least = out.programs_omitted_at_least.saturating_add(1);
                break;
            }
            match item {
                Ok(info) => {
                    if !seen_programs.insert(info.id()) {
                        continue;
                    }
                    let name_opt = info.name_as_str().map(str::to_owned);
                    let is_warden = name_opt
                        .as_deref()
                        .is_some_and(|n| n.starts_with("warden_"));
                    // R31-T3-05 / R32-T1-01: Prioritize `warden_`-prefixed programs on busy
                    // hosts while strictly bounding `out.programs` to `BPF_SNAPSHOT_MAX` and
                    // accounting for every omitted or evicted program.
                    if out.programs.len() < BPF_SNAPSHOT_MAX {
                        out.programs.push(ObservedProgram {
                            id: info.id(),
                            name: name_opt,
                        });
                    } else if is_warden {
                        if let Some(pos) = out.programs.iter().position(|p| {
                            !p.name.as_deref().is_some_and(|n| n.starts_with("warden_"))
                        }) {
                            out.programs.swap_remove(pos);
                            out.programs.push(ObservedProgram {
                                id: info.id(),
                                name: name_opt,
                            });
                        }
                        out.programs_omitted_at_least =
                            out.programs_omitted_at_least.saturating_add(1);
                    } else {
                        out.programs_omitted_at_least =
                            out.programs_omitted_at_least.saturating_add(1);
                    }
                }
                Err(_) => {
                    out.program_iteration_failed = true;
                    break;
                }
            }
        }

        let mut seen_links = BTreeSet::new();
        // `BPF_LINK_TYPE_CGROUP` from linux/bpf.h (`enum bpf_link_type`).
        const BPF_LINK_TYPE_CGROUP: u32 = 3;
        // `loaded_links()` is public but `#[doc(hidden)]` in aya 0.13 (upstream
        // issue 645). It is the only in-tree way to enumerate links; if a later
        // aya removes it, the link dimension degrades to UNAVAILABLE at compile
        // time rather than silently reporting a clean inventory.
        for (index, item) in aya::programs::loaded_links().enumerate() {
            if index >= BPF_SCAN_MAX {
                out.links_omitted_at_least = out.links_omitted_at_least.saturating_add(1);
                break;
            }
            match item {
                Ok(info) => {
                    if !seen_links.insert(info.id) {
                        continue;
                    }
                    if out.links.len() < BPF_SNAPSHOT_MAX {
                        out.links.push(ObservedLink {
                            id: info.id,
                            prog_id: info.prog_id,
                        });
                        // RASA-087: When an attached cgroup directory is removed,
                        // the kernel orphans the bpf_link with `cgroup_id == 0`
                        // even though `link_id` & `prog_id` keep enumerating.
                        if info.type_ == BPF_LINK_TYPE_CGROUP
                            && unsafe { info.__bindgen_anon_1.cgroup.cgroup_id } == 0
                        {
                            out.detached_cgroup_links.push(info.id);
                        }
                    } else {
                        out.links_omitted_at_least = out.links_omitted_at_least.saturating_add(1);
                    }
                }
                Err(_) => {
                    out.link_iteration_failed = true;
                    break;
                }
            }
        }

        // `loaded_maps()` is stable public Aya API and uses BPF_MAP_GET_NEXT_ID,
        // BPF_MAP_GET_FD_BY_ID and BPF_OBJ_GET_INFO_BY_FD. It exposes metadata
        // only; no map contents are read. The kernel does not expose a reliable
        // owning-process field for maps, so ownership remains a documented
        // limitation rather than an inferred fact.
        let mut seen_maps = BTreeSet::new();
        for (index, item) in loaded_maps().enumerate() {
            if index >= BPF_SCAN_MAX {
                out.maps_omitted_at_least = out.maps_omitted_at_least.saturating_add(1);
                break;
            }
            match item {
                Ok(info) => {
                    if !seen_maps.insert(info.id()) {
                        continue;
                    }
                    if out.maps.len() < BPF_SNAPSHOT_MAX {
                        out.maps.push(ObservedMap {
                            id: info.id(),
                            name: info.name_as_str().map(str::to_owned),
                            shape: MapShape {
                                map_type: info.map_type().ok().map(|kind| kind as u32),
                                key_size: info.key_size(),
                                value_size: info.value_size(),
                                max_entries: info.max_entries(),
                                flags: info.map_flags(),
                            },
                        });
                    } else {
                        out.maps_omitted_at_least = out.maps_omitted_at_least.saturating_add(1);
                    }
                }
                Err(_) => {
                    out.map_iteration_failed = true;
                    break;
                }
            }
        }
        out
    }
}

/// Scope a raw snapshot to this agent. Programs are identified by the kernel's
/// `warden_` name prefix because that is the only handle that survives a
/// process restart and id change; links are then scoped to those program ids,
/// never to every link on the host. Maps cannot be scoped by owner because the
/// kernel exposes no reliable ownership field: the bounded raw set is carried
/// through and the reducer applies an explicit name/shape policy.
pub(super) fn warden_scoped(raw: &BpfSnapshot) -> BpfSnapshot {
    let mut out = BpfSnapshot {
        programs: raw
            .programs
            .iter()
            .filter(|p| {
                p.name
                    .as_deref()
                    // WRD-21: Kernel truncates BPF prog names to 15 bytes (BPF_OBJ_NAME_LEN - 1),
                    // so `handle_io_uring_create` is reported by the kernel as `handle_io_uring`.
                    .is_some_and(|name| {
                        name.starts_with("warden_")
                            || name == "handle_io_uring_create"
                            || name == "handle_io_uring"
                    })
            })
            .cloned()
            .collect(),
        links: Vec::new(),
        maps: raw.maps.clone(),
        map_identity: raw.map_identity.clone(),
        ..BpfSnapshot::default()
    };
    let our_ids: BTreeSet<u32> = out.programs.iter().map(|p| p.id).collect();
    out.links.extend(
        raw.links
            .iter()
            .filter(|l| our_ids.contains(&l.prog_id))
            .cloned(),
    );
    let our_link_ids: BTreeSet<u32> = out.links.iter().map(|l| l.id).collect();
    out.detached_cgroup_links.extend(
        raw.detached_cgroup_links
            .iter()
            .filter(|id| our_link_ids.contains(id))
            .copied(),
    );
    // Carry the limits through: scoping removes entries, so an incomplete walk
    // remains incomplete even if everything retained happens to be ours.
    out.programs_omitted_at_least = raw.programs_omitted_at_least;
    out.links_omitted_at_least = raw.links_omitted_at_least;
    out.maps_omitted_at_least = raw.maps_omitted_at_least;
    out.program_iteration_failed = raw.program_iteration_failed;
    out.link_iteration_failed = raw.link_iteration_failed;
    out.map_iteration_failed = raw.map_iteration_failed;
    out.map_definition_failed = raw.map_definition_failed;
    out
}

/// Expected map shapes come from the embedded object, not from whatever the
/// kernel happened to show after attach. The manifest is the inventory
/// compatibility check; it deliberately carries synthetic ordinals, and those
/// ordinals are NEVER compared to kernel map ids. Attribution lives in
/// [`MapIdentitySnapshot`], captured from the agent's own map fds.
fn expected_map_shapes(ring_bytes_override: Option<u32>) -> (BTreeMap<String, MapShape>, bool) {
    let Ok(obj) = aya_obj::Object::parse(WARDEN_OBJ) else {
        return (BTreeMap::new(), true);
    };
    let maps = obj
        .maps
        .iter()
        .map(|(name, map)| {
            let kname = kernel_bpf_obj_name(name);
            let max_entries = if kname == "events" {
                ring_bytes_override.unwrap_or_else(|| map.max_entries())
            } else {
                map.max_entries()
            };
            (
                kname,
                MapShape {
                    map_type: Some(map.map_type()),
                    key_size: map.key_size(),
                    value_size: map.value_size(),
                    max_entries,
                    flags: map.map_flags(),
                },
            )
        })
        .collect();
    (maps, false)
}

pub(super) fn capture_expected_bpf(
    map_identity: MapIdentitySnapshot,
    ring_bytes_override: Option<u32>,
) -> BpfSnapshot {
    let mut out = warden_scoped(&KernelBpfInspection.snapshot());
    let (shapes, failed) = expected_map_shapes(ring_bytes_override);
    out.maps = shapes
        .into_iter()
        .enumerate()
        .map(|(index, (name, shape))| ObservedMap {
            id: index as u32 + 1,
            name: Some(name),
            shape,
        })
        .collect();
    // The object manifest is authoritative for map shapes; the live kernel walk
    // belongs only to the observed side.
    out.maps_omitted_at_least = 0;
    out.map_iteration_failed = false;
    out.map_definition_failed = failed;
    out.map_identity = map_identity;
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfReconciliationVerdict {
    Matched,
    Drift,
    Unknown,
    Incomplete,
    Unavailable,
}

impl BpfReconciliationVerdict {
    pub fn word(self) -> &'static str {
        match self {
            Self::Matched => "MATCHED",
            Self::Drift => "DRIFT",
            Self::Unknown => "UNKNOWN",
            Self::Incomplete => "INCOMPLETE",
            Self::Unavailable => "UNAVAILABLE",
        }
    }

    /// Conservative ordering: a measured difference outranks an inability to
    /// see, and an inability to see outranks a truncated but readable sample.
    /// None of them can be reduced to `Matched`.
    fn worse(self, other: Self) -> Self {
        fn rank(v: BpfReconciliationVerdict) -> u8 {
            match v {
                BpfReconciliationVerdict::Matched => 0,
                BpfReconciliationVerdict::Unknown => 1,
                BpfReconciliationVerdict::Incomplete => 2,
                BpfReconciliationVerdict::Unavailable => 3,
                BpfReconciliationVerdict::Drift => 4,
            }
        }
        if rank(self) >= rank(other) {
            self
        } else {
            other
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkProgramDrift {
    pub link_id: u32,
    pub expected_prog_id: u32,
    pub observed_prog_id: u32,
}

/// One expected map id that is missing, or that now points at a different
/// name/shape. The id is the identity; a recycled name is not the same map and
/// a same-named map with a different id is not ours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapIdentityDrift {
    pub id: u32,
    pub expected_name: String,
    pub observed_name: Option<String>,
    pub shape_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationReport {
    /// Worst of all dimensions. A measured drift outranks an unreadable
    /// dimension: a fact we have must not hide behind a fact we lack.
    pub verdict: BpfReconciliationVerdict,
    pub programs_verdict: BpfReconciliationVerdict,
    pub links_verdict: BpfReconciliationVerdict,
    pub link_identity_verdict: BpfReconciliationVerdict,
    pub maps_verdict: BpfReconciliationVerdict,
    /// Whether the ids of our own loaded maps were captured from their fds.
    /// This is separate from the name/shape inventory: `maps_verdict` can be
    /// MATCHED while identity is UNPROVEN, and the overall verdict may not.
    pub map_identity_verdict: BpfReconciliationVerdict,
    /// True when no complete fd-derived identity exists, so the report is not
    /// proof of map ownership even if names and shapes line up.
    pub map_ownership_limited: bool,
    pub map_identity_drifts: Vec<MapIdentityDrift>,
    pub expected_programs: usize,
    pub observed_programs: usize,
    /// Ids captured at attach that are no longer visible. Identity is the id,
    /// never the name, so a recycled name cannot be treated as the same hook.
    pub missing_programs: Vec<u32>,
    pub unexpected_programs: Vec<u32>,
    pub expected_links: usize,
    pub observed_links: usize,
    pub missing_links: Vec<u32>,
    pub unexpected_links: Vec<u32>,
    /// A link id that is still present but points at a different program.
    pub link_program_drifts: Vec<LinkProgramDrift>,
    /// Link ids observed with contradictory parent program ids.
    pub duplicate_link_ids: Vec<u32>,
    pub missing_maps: Vec<String>,
    /// Only WARDEN-shaped names are reported here; unrelated host maps are not
    /// claimed as WARDEN-owned.
    pub unexpected_maps: Vec<String>,
    pub map_shape_mismatches: Vec<String>,
    pub duplicate_map_ids: Vec<u32>,
    /// RASA-087: Cgroup links owned by Warden whose `cgroup_id == 0` (detached).
    pub detached_cgroup_links: Vec<u32>,
}

impl ReconciliationReport {
    /// Claims for all four independently measured dimensions. An unreadable or
    /// truncated inventory can never be a verified clean coverage claim.
    pub fn claims(&self) -> [crate::telemetry::CoverageClaim; 5] {
        use crate::telemetry::CoverageClaim;
        let claim = |name: &'static str, verdict: BpfReconciliationVerdict| match verdict {
            BpfReconciliationVerdict::Drift => CoverageClaim::required_verified(name, true),
            BpfReconciliationVerdict::Matched => CoverageClaim::required_verified(name, false),
            BpfReconciliationVerdict::Unknown
            | BpfReconciliationVerdict::Incomplete
            | BpfReconciliationVerdict::Unavailable => CoverageClaim::required_unknown(name),
        };
        [
            claim("bpf_program_inventory", self.programs_verdict),
            claim("bpf_link_inventory", self.links_verdict),
            claim("bpf_link_identity", self.link_identity_verdict),
            claim("bpf_map_inventory", self.maps_verdict),
            claim("bpf_map_identity", self.map_identity_verdict),
        ]
    }

    /// Bounded, secret-free journal sentence. Only ids, names from the embedded
    /// object and counts are printed: an unexpected program's name belongs to
    /// another process and is not ours to copy into the log.
    pub fn summary(&self) -> String {
        format!(
            "bpf inventory: programs {} ({} expected, {} observed, {} missing, {} unexpected); \
             links {} ({} expected, {} observed, {} missing, {} unexpected, {} reassigned, \
             {} inconsistent ids); maps {} ({} missing, {} unexpected, {} shape mismatches, \
             {} inconsistent ids); map identity {} ({} drift); ownership {}; \
             read-only, no automatic repair",
            self.programs_verdict.word(),
            self.expected_programs,
            self.observed_programs,
            self.missing_programs.len(),
            self.unexpected_programs.len(),
            self.links_verdict.word(),
            self.expected_links,
            self.observed_links,
            self.missing_links.len(),
            self.unexpected_links.len(),
            self.link_program_drifts.len(),
            self.duplicate_link_ids.len(),
            self.maps_verdict.word(),
            self.missing_maps.len(),
            self.unexpected_maps.len(),
            self.map_shape_mismatches.len(),
            self.duplicate_map_ids.len(),
            self.map_identity_verdict.word(),
            self.map_identity_drifts.len(),
            if self.map_ownership_limited {
                "LIMITED (no fd-derived identity)"
            } else {
                "fd-attributed"
            },
        )
    }
}

/// Pure reduction: no kernel access, no mutation, no repair. Both sides are
/// scoped snapshots so unrelated BPF activity on the host cannot manufacture a
/// false drift. Missing ids are only inferred when BOTH walks were complete;
/// an unexpected id we actually saw is still reported, but a truncated walk
/// can never produce a `Matched` verdict.
pub fn reconcile_bpf(expected: &BpfSnapshot, raw_observed: &BpfSnapshot) -> ReconciliationReport {
    let observed = warden_scoped(raw_observed);
    let expected_program_ids: BTreeSet<u32> = expected.programs.iter().map(|p| p.id).collect();
    let observed_program_ids: BTreeSet<u32> = observed.programs.iter().map(|p| p.id).collect();

    let both_program_walks_complete = expected.programs_complete() && observed.programs_complete();
    let unexpected_programs: Vec<u32> = if expected.programs_complete() {
        observed
            .programs
            .iter()
            .filter(|p| !expected_program_ids.contains(&p.id))
            .map(|p| p.id)
            .collect()
    } else {
        Vec::new()
    };
    let missing_programs: Vec<u32> = if both_program_walks_complete {
        expected_program_ids
            .difference(&observed_program_ids)
            .copied()
            .collect()
    } else {
        Vec::new()
    };
    let programs_verdict = if !missing_programs.is_empty() || !unexpected_programs.is_empty() {
        BpfReconciliationVerdict::Drift
    } else if expected.program_iteration_failed || observed.program_iteration_failed {
        BpfReconciliationVerdict::Unavailable
    } else if !both_program_walks_complete {
        BpfReconciliationVerdict::Incomplete
    } else {
        BpfReconciliationVerdict::Matched
    };

    // ── Link identity: id AND parent program id ──────────────────────────────
    let mut expected_link_prog: BTreeMap<u32, u32> = BTreeMap::new();
    let mut expected_link_duplicates = BTreeSet::new();
    for link in &expected.links {
        if let Some(previous) = expected_link_prog.insert(link.id, link.prog_id) {
            if previous != link.prog_id {
                expected_link_duplicates.insert(link.id);
            }
        }
    }
    let mut observed_link_prog: BTreeMap<u32, u32> = BTreeMap::new();
    let mut observed_link_duplicates = BTreeSet::new();
    for link in &observed.links {
        if let Some(previous) = observed_link_prog.insert(link.id, link.prog_id) {
            if previous != link.prog_id {
                observed_link_duplicates.insert(link.id);
            }
        }
    }
    let duplicate_link_ids: Vec<u32> = expected_link_duplicates
        .iter()
        .chain(observed_link_duplicates.iter())
        .copied()
        .collect();

    let link_program_drifts: Vec<LinkProgramDrift> = expected_link_prog
        .iter()
        .filter_map(|(id, expected_prog_id)| {
            observed_link_prog.get(id).and_then(|observed_prog_id| {
                (observed_prog_id != expected_prog_id).then_some(LinkProgramDrift {
                    link_id: *id,
                    expected_prog_id: *expected_prog_id,
                    observed_prog_id: *observed_prog_id,
                })
            })
        })
        .collect();

    let expected_link_ids: BTreeSet<u32> = expected.links.iter().map(|l| l.id).collect();
    let observed_link_ids: BTreeSet<u32> = observed.links.iter().map(|l| l.id).collect();
    let in_scope_links: BTreeSet<u32> = expected_program_ids
        .iter()
        .chain(observed_program_ids.iter())
        .copied()
        .collect();
    let both_link_walks_complete = expected.links_complete() && observed.links_complete();
    let unexpected_links: Vec<u32> = if expected.links_complete() {
        observed
            .links
            .iter()
            .filter(|l| in_scope_links.contains(&l.prog_id))
            .filter(|l| !expected_link_ids.contains(&l.id))
            .map(|l| l.id)
            .collect()
    } else {
        Vec::new()
    };
    let missing_links: Vec<u32> = if both_link_walks_complete {
        expected_link_ids
            .difference(&observed_link_ids)
            .copied()
            .collect()
    } else {
        Vec::new()
    };
    let links_verdict = if !missing_links.is_empty()
        || !unexpected_links.is_empty()
        || !link_program_drifts.is_empty()
        || !observed_link_duplicates.is_empty()
        || !observed.detached_cgroup_links.is_empty()
    {
        BpfReconciliationVerdict::Drift
    } else if expected.link_iteration_failed || observed.link_iteration_failed {
        BpfReconciliationVerdict::Unavailable
    } else if !both_link_walks_complete {
        BpfReconciliationVerdict::Incomplete
    } else {
        BpfReconciliationVerdict::Matched
    };
    // Identity has its own claim so a link that stayed present but was rebound
    // to another program cannot hide behind equal link-id sets.
    let link_identity_verdict =
        if !link_program_drifts.is_empty() || !observed_link_duplicates.is_empty() {
            BpfReconciliationVerdict::Drift
        } else if !expected_link_duplicates.is_empty() {
            BpfReconciliationVerdict::Unknown
        } else if expected.link_iteration_failed || observed.link_iteration_failed {
            BpfReconciliationVerdict::Unavailable
        } else if !both_link_walks_complete {
            BpfReconciliationVerdict::Incomplete
        } else {
            BpfReconciliationVerdict::Matched
        };

    // ── Map inventory: object manifest vs metadata-only kernel walk ──────────
    let expected_maps: BTreeMap<&str, &MapShape> = expected
        .maps
        .iter()
        .filter_map(|m| m.name.as_deref().map(|name| (name, &m.shape)))
        .collect();
    let observed_maps_by_name: BTreeMap<&str, Vec<&ObservedMap>> = {
        let mut grouped: BTreeMap<&str, Vec<&ObservedMap>> = BTreeMap::new();
        for map in &observed.maps {
            if let Some(name) = map.name.as_deref() {
                grouped.entry(name).or_default().push(map);
            }
        }
        grouped
    };
    let both_map_walks_complete = expected.maps_complete() && observed.maps_complete();
    let missing_maps: Vec<String> = if both_map_walks_complete {
        expected_maps
            .keys()
            .filter(|name| !observed_maps_by_name.contains_key(**name))
            .map(|name| name.to_string())
            .collect()
    } else {
        Vec::new()
    };
    let mut map_shape_mismatches: Vec<String> = Vec::new();
    for (name, shape) in &expected_maps {
        if let Some(found) = observed_maps_by_name.get(*name) {
            if found.iter().any(|m| &m.shape != *shape) {
                map_shape_mismatches.push((*name).to_string());
            }
        }
    }
    // Only names that are either in our object manifest or explicitly marked
    // WARDEN-shaped are reported. An unrelated host map with a different name is
    // not claimed as ours merely because the kernel enumerated it.
    let mut unexpected_maps: Vec<String> = observed_maps_by_name
        .keys()
        .filter(|name| name.starts_with("warden_") && !expected_maps.contains_key(**name))
        .map(|name| name.to_string())
        .collect();
    for (name, found) in &observed_maps_by_name {
        if expected_maps.contains_key(*name) && found.len() > 1 {
            unexpected_maps.push((*name).to_string());
        }
    }
    unexpected_maps.sort();
    unexpected_maps.dedup();

    let mut seen_map_ids: BTreeSet<u32> = BTreeSet::new();
    let mut duplicate_map_id_set: BTreeSet<u32> = BTreeSet::new();
    for map in &observed.maps {
        if !seen_map_ids.insert(map.id) {
            duplicate_map_id_set.insert(map.id);
        }
    }
    let duplicate_map_ids: Vec<u32> = duplicate_map_id_set.into_iter().collect();

    let maps_verdict = if !missing_maps.is_empty()
        || !unexpected_maps.is_empty()
        || !map_shape_mismatches.is_empty()
        || !duplicate_map_ids.is_empty()
    {
        BpfReconciliationVerdict::Drift
    } else if expected.map_definition_failed
        || observed.map_definition_failed
        || expected.map_iteration_failed
        || observed.map_iteration_failed
    {
        BpfReconciliationVerdict::Unavailable
    } else if !both_map_walks_complete {
        BpfReconciliationVerdict::Incomplete
    } else {
        BpfReconciliationVerdict::Matched
    };

    // ── Map identity: ids captured from our own map fds vs the kernel ────────
    //
    // The inventory above is a name/shape compatibility check: it can be clean
    // while the map under a name belongs to someone else. Identity is stricter.
    // Every expected id came from a descriptor this agent created, so an id that
    // is gone, renamed, reshaped or ambiguous is measured drift; an identity
    // that was never captured is UNKNOWN, never silently MATCHED.
    let identity_manifest_names: BTreeSet<&str> = expected_maps.keys().copied().collect();
    let identity_captured_names: BTreeSet<&str> = expected
        .map_identity
        .maps
        .iter()
        .filter_map(|m| m.name.as_deref())
        .collect();
    let mut identity_ids = BTreeSet::new();
    let identity_ids_unique = expected
        .map_identity
        .maps
        .iter()
        .all(|m| identity_ids.insert(m.id));
    let identity_captured = expected.map_identity.complete
        && !expected.map_definition_failed
        && identity_ids_unique
        && identity_manifest_names == identity_captured_names;

    let observed_maps_by_id: BTreeMap<u32, Vec<&ObservedMap>> = {
        let mut grouped: BTreeMap<u32, Vec<&ObservedMap>> = BTreeMap::new();
        for map in &observed.maps {
            grouped.entry(map.id).or_default().push(map);
        }
        grouped
    };
    let observed_maps_complete = observed.maps_complete();
    let mut map_identity_drifts: Vec<MapIdentityDrift> = Vec::new();
    if identity_captured {
        for expected_map in &expected.map_identity.maps {
            let expected_name = expected_map
                .name
                .clone()
                .expect("identity_captured requires a name for every map"); // ALLOW-EXPECT: validated by identity_captured()
            match observed_maps_by_id.get(&expected_map.id) {
                Some(found) if found.len() == 1 => {
                    let actual = found[0];
                    let same_name = actual.name.as_deref() == Some(expected_name.as_str());
                    let same_shape = actual.shape == expected_map.shape;
                    if !same_name || !same_shape {
                        map_identity_drifts.push(MapIdentityDrift {
                            id: expected_map.id,
                            expected_name,
                            observed_name: actual.name.clone(),
                            shape_changed: !same_shape,
                        });
                    }
                }
                Some(found) => {
                    // Contradictory kernel answers for one id: identity is not
                    // provable, and the duplication is itself a measured fact.
                    map_identity_drifts.push(MapIdentityDrift {
                        id: expected_map.id,
                        expected_name,
                        observed_name: found.first().and_then(|m| m.name.clone()),
                        shape_changed: found.iter().any(|m| m.shape != expected_map.shape),
                    });
                }
                None if observed_maps_complete => {
                    map_identity_drifts.push(MapIdentityDrift {
                        id: expected_map.id,
                        expected_name,
                        observed_name: None,
                        shape_changed: false,
                    });
                }
                // A truncated/failed walk cannot prove absence.
                None => {}
            }
        }
    }
    let map_identity_verdict = if !identity_captured {
        BpfReconciliationVerdict::Unknown
    } else if !map_identity_drifts.is_empty() {
        BpfReconciliationVerdict::Drift
    } else if observed.map_iteration_failed {
        BpfReconciliationVerdict::Unavailable
    } else if !observed_maps_complete {
        BpfReconciliationVerdict::Incomplete
    } else {
        BpfReconciliationVerdict::Matched
    };
    let map_ownership_limited = !identity_captured;

    let verdict = programs_verdict
        .worse(links_verdict)
        .worse(link_identity_verdict)
        .worse(maps_verdict)
        .worse(map_identity_verdict);

    ReconciliationReport {
        verdict,
        programs_verdict,
        links_verdict,
        link_identity_verdict,
        maps_verdict,
        map_identity_verdict,
        map_ownership_limited,
        map_identity_drifts,
        expected_programs: expected_program_ids.len(),
        observed_programs: observed_program_ids.len(),
        missing_programs,
        unexpected_programs,
        expected_links: expected_link_ids.len(),
        observed_links: observed_link_ids.len(),
        missing_links,
        unexpected_links,
        link_program_drifts,
        duplicate_link_ids,
        missing_maps,
        unexpected_maps,
        map_shape_mismatches,
        duplicate_map_ids,
        detached_cgroup_links: observed.detached_cgroup_links,
    }
}
