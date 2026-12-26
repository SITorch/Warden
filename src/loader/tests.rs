#![cfg(test)]
use super::*;
use crate::events::Kind;

#[test]
fn w8_hi_04_stale_guard_keys_retain_only_cross_device_overmount_evidence() {
    let previous = (10u64, 100u64);
    let current = (11u64, 200u64);
    let path = "/etc/warden-protected.conf".to_string();
    let have: BTreeSet<(u64, u64)> = [previous].into_iter().collect();
    let want_keys: BTreeSet<(u64, u64)> = [current].into_iter().collect();
    let mut previous_paths = BTreeMap::new();
    previous_paths.insert(path.clone(), previous);
    let mut current_paths = BTreeMap::new();
    current_paths.insert(path.clone(), Some(current));

    assert_eq!(
        stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths),
        [previous].into_iter().collect(),
        "a tracked path now resolving to a wanted key on another device is overmount evidence"
    );

    // Same-device inode replacement is a normal rewrite, not an overmount:
    // the old key must be reaped so a stale policy cannot linger.
    current_paths.insert(path.clone(), Some((previous.0, 999)));
    assert!(
        stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths).is_empty()
    );

    // Missing path, a path no longer tracked, and a current key that is not
    // wanted are all safe to reap.
    current_paths.insert(path.clone(), None);
    assert!(
        stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths).is_empty()
    );
    assert!(
        stale_guard_keys_to_retain(&have, &want_keys, &BTreeMap::new(), &current_paths).is_empty()
    );
    current_paths.insert(path, Some((11u64, 999)));
    assert!(
        stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths).is_empty()
    );
}

#[test]
fn w8_hi_04_previous_mapping_is_pinned_for_sticky_overmount_detection() {
    let key = (10u64, 100u64);
    let path = "/etc/shadow".to_string();
    let mut previous_paths = BTreeMap::new();
    previous_paths.insert(path.clone(), key);
    let have: BTreeSet<(u64, u64)> = [key].into_iter().collect();
    let want_keys: BTreeSet<(u64, u64)> = [(11u64, 200u64)].into_iter().collect();
    let mut current_paths = BTreeMap::new();
    current_paths.insert(path, Some((11u64, 200u64)));
    assert_eq!(
        stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths),
        [key].into_iter().collect()
    );
    // Once the path mapping is retained, a second tick with the same evidence
    // must keep reporting the same stale key (not forget it after one pass).
    assert_eq!(
        stale_guard_keys_to_retain(&have, &want_keys, &previous_paths, &current_paths),
        [key].into_iter().collect()
    );
}

#[test]
fn the_perf_gate_refuses_only_when_both_facts_agree() {
    // The rule the kernel applies (kernel/events/core.c: the tracepoint/kprobe
    // case requires CAP_SYS_ADMIN while perf_event_paranoid > 1), measured on
    // Debian 13 / 6.12.107+deb13: paranoid=3 with CAP_BPF+CAP_PERFMON+
    // CAP_SYS_PTRACE+CAP_KILL → EACCES on the first attach; add CAP_SYS_ADMIN
    // → all 14 sensors and the 6 enforcing programs attach.
    for p in [2, 3, 4] {
        assert!(
            PerfGate::from_parts(Some(p), Some(false)).refuses_tracepoints(),
            "paranoid={p} without CAP_SYS_ADMIN is the refusal this preflight exists to name"
        );
    }
    assert!(
        PerfGate::from_parts(Some(4), Some(false)).refuses_tracepoints(),
        "the gate is `> 1`, not `== 3`: Ubuntu ships a patched 4 and it refuses too"
    );

    // Each way the answer can legitimately change…
    assert!(!PerfGate::from_parts(Some(1), Some(false)).refuses_tracepoints());
    assert!(!PerfGate::from_parts(Some(-1), Some(false)).refuses_tracepoints());
    assert!(!PerfGate::from_parts(Some(3), Some(true)).refuses_tracepoints());

    // …and each way it cannot be known. A preflight that guessed here would
    // refuse a start that was going to work, which is the false-negative class
    // doctor.rs's `State::Unreadable` exists to prevent.
    assert!(
        !PerfGate::from_parts(None, Some(false)).refuses_tracepoints(),
        "an unreadable knob is not a refusal"
    );
    assert!(
        !PerfGate::from_parts(Some(3), None).refuses_tracepoints(),
        "unreadable capabilities are not a refusal"
    );
}

#[test]
fn the_gate_reads_this_host_and_refuses_exactly_when_the_kernel_would() {
    let g = PerfGate::read();
    // Both files are world-readable, so a None here is the parser's fault, not
    // the host's — which is the one way this test can be a real assertion.
    let paranoid = g
        .paranoid()
        .expect("kernel.perf_event_paranoid is readable and parses as an integer");
    assert!(
        (-1..=5).contains(&paranoid),
        "paranoid={paranoid} is not a value any kernel documents — the wrong file was read"
    );
    let admin = g
        .holds_sys_admin()
        .expect("/proc/self/status carries CapEff");
    assert_eq!(
        g.refuses_tracepoints(),
        paranoid > 1 && !admin,
        "the preflight and the kernel's rule must not be two different answers"
    );
}

#[test]
fn the_refusal_sentence_names_the_knob_the_capability_and_both_remedies() {
    // An operator reads this once, in a journal line, while the host is
    // unprotected. It has to carry the whole answer.
    let s = PerfGate::from_parts(Some(3), Some(false)).explain();
    for needle in [
        "kernel.perf_event_paranoid is 3",
        "CAP_SYS_ADMIN",
        "CAP_PERFMON",
        "AmbientCapabilities",
        "kernel.perf_event_paranoid = 1",
    ] {
        assert!(s.contains(needle), "the sentence omits {needle}: {s}");
    }
}

#[test]
fn the_worst_dropping_sensor_is_named() {
    // W2K-14 exists so the flood warning can answer "which sensor?" — the
    // largest per-kind loss is what the journal line prints.
    let mut c = SensorCounters::default();
    assert_eq!(c.worst_drop(), None, "nothing lost is not attributable");
    c.drops[Kind::Connect as usize] = 3;
    c.drops[Kind::File as usize] = 11;
    let (kind, n) = c.worst_drop().expect("a non-zero loss is attributable");
    assert_eq!(kind, Kind::File);
    assert_eq!(n, 11);
}

#[test]
fn the_unused_slot_is_never_reported_as_a_sensor() {
    // Slot 0 is not an event kind. If it were ever mistaken for one, a kernel
    // that lost nothing would appear to have lost events on a sensor that does
    // not exist.
    let mut c = SensorCounters::default();
    c.drops[0] = 5;
    assert_eq!(c.worst_drop(), None);
}

#[test]
fn every_decodable_kind_has_a_counter_slot() {
    // The kernel indexes both maps by `Kind as u32` and refuses to bump a slot
    // outside the bound, so a kind that outran KIND_SLOTS would stop being
    // counted while still being decoded normally in userspace — invisible loss
    // of the exact kind W-02 was added to make visible.
    for kind in Kind::ALL {
        let slot = kind as usize;
        assert!(
            slot > 0 && slot < KIND_SLOTS,
            "kind {kind:?} ({slot}) has no counter slot (KIND_SLOTS = {KIND_SLOTS})"
        );
        assert_eq!(
            Kind::from_u32(slot as u32),
            Some(kind),
            "the wire number for {kind:?} drifted from its discriminant"
        );
    }
}

#[test]
fn partial_lsm_attachment_is_never_reported_as_complete() {
    let mut coverage = LsmCoverage::new();
    assert!(!coverage.complete());
    assert_eq!(
        coverage.state(LSM_PROGRAMS[0].0),
        LsmHookState::NotAttempted
    );
    for (prog, _) in LSM_PROGRAMS.iter().take(6) {
        coverage.set(prog, LsmHookState::Attaching);
        coverage.set(prog, LsmHookState::Attached);
    }
    coverage.set(LSM_PROGRAMS[6].0, LsmHookState::Failed);
    assert_eq!(coverage.attached_count(), 6);
    assert!(
        !coverage.complete(),
        "six of seven hooks is not full coverage"
    );
    assert!(coverage.summary().contains("6/7"));
    coverage.set(LSM_PROGRAMS[6].0, LsmHookState::Attached);
    assert!(coverage.complete());
}

#[test]
fn failed_lsm_rollback_is_recorded_as_unknown_not_healthy() {
    let mut coverage = LsmCoverage::new();
    coverage.set(LSM_PROGRAMS[0].0, LsmHookState::Attaching);
    coverage.set(LSM_PROGRAMS[0].0, LsmHookState::Attached);
    coverage.set(LSM_PROGRAMS[0].0, LsmHookState::Unknown);
    coverage.fail_rest(LsmHookState::NotAttempted);
    coverage.reason = Some("rollback failed".into());
    assert!(!coverage.complete());
    assert_eq!(coverage.state(LSM_PROGRAMS[0].0), LsmHookState::Unknown);
    assert!(coverage.summary().contains("UNKNOWN"));
}

#[test]
fn a_missing_optional_network_half_invalidates_only_its_pair() {
    let mut hooks = NetworkHookCoverage::default();
    hooks.set("connect_start", LsmHookState::Attached);
    hooks.set("connect_result", LsmHookState::Failed);
    hooks.set("accept_start", LsmHookState::Attached);
    hooks.set("accept_flow", LsmHookState::Attached);
    assert!(!hooks.connect_pair_complete());
    assert!(hooks.accept_pair_complete());
    assert_eq!(hooks.attached_count(), 3);
}

// ── Phase 5: bounded, read-only BPF reconciliation ────────────────────

fn snapshot(program_ids: &[u32], link_ids: &[(u32, u32)]) -> BpfSnapshot {
    BpfSnapshot {
        programs: program_ids
            .iter()
            .map(|id| ObservedProgram {
                id: *id,
                name: Some(format!("warden_hook_{id}")),
            })
            .collect(),
        links: link_ids
            .iter()
            .map(|(id, prog_id)| ObservedLink {
                id: *id,
                prog_id: *prog_id,
            })
            .collect(),
        // Unit fixtures that do not exercise maps explicitly carry a
        // complete empty identity, matching their empty map manifest.
        // Identity-specific tests replace this with fd-derived ids.
        map_identity: MapIdentitySnapshot {
            maps: Vec::new(),
            complete: true,
        },
        ..BpfSnapshot::default()
    }
}

#[test]
fn an_unchanged_inventory_matches_without_any_claim_of_repair() {
    let expected = snapshot(&[10, 11], &[(100, 10), (101, 11)]);
    let report = reconcile_bpf(&expected, &expected);
    assert_eq!(report.verdict, BpfReconciliationVerdict::Matched);
    assert_eq!(report.programs_verdict, BpfReconciliationVerdict::Matched);
    assert_eq!(report.links_verdict, BpfReconciliationVerdict::Matched);
    assert!(report.missing_programs.is_empty() && report.unexpected_programs.is_empty());
    assert!(report.missing_links.is_empty() && report.unexpected_links.is_empty());
    let claims = report.claims();
    assert!(!claims[0].degraded && !claims[1].degraded);
    assert!(claims[0].required && claims[1].required);
    assert!(report.summary().contains("read-only"));
}

#[test]
fn a_missing_program_is_measured_drift_identified_by_id() {
    let expected = snapshot(&[10, 11], &[(100, 10)]);
    let observed = snapshot(&[10], &[(100, 10)]);
    let report = reconcile_bpf(&expected, &observed);
    assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(report.programs_verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(report.links_verdict, BpfReconciliationVerdict::Matched);
    assert_eq!(report.missing_programs, vec![11]);
    assert!(report.claims()[0].degraded);
    assert!(!report.claims()[1].degraded);
    assert!(report.summary().contains("1 missing"));
}

#[test]
fn a_new_warden_program_is_drift_but_an_unrelated_program_is_not() {
    let expected = snapshot(&[10], &[]);
    let mut observed = snapshot(&[10], &[]);
    // Another process's BPF program with a different name is out of scope.
    observed.programs.push(ObservedProgram {
        id: 99,
        name: Some("other_agent_prog".into()),
    });
    assert_eq!(
        reconcile_bpf(&expected, &observed).verdict,
        BpfReconciliationVerdict::Matched
    );
    // A Warden-named program that was not captured at attach is drift.
    observed.programs.push(ObservedProgram {
        id: 100,
        name: Some("warden_unexpected".into()),
    });
    let report = reconcile_bpf(&expected, &observed);
    assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(report.unexpected_programs, vec![100]);
    assert!(!report.summary().contains("warden_unexpected"));
}

#[test]
fn a_missing_link_is_drift_scoped_to_our_programs() {
    let expected = snapshot(&[10], &[(100, 10), (101, 10)]);
    let observed = snapshot(&[10], &[(100, 10)]);
    let report = reconcile_bpf(&expected, &observed);
    assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(report.programs_verdict, BpfReconciliationVerdict::Matched);
    assert_eq!(report.links_verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(report.missing_links, vec![101]);
    assert!(report.claims()[1].degraded);

    // A link belonging to somebody else's program must not be in scope.
    let mut unrelated = snapshot(&[10], &[(100, 10), (101, 10)]);
    unrelated.links.push(ObservedLink {
        id: 500,
        prog_id: 77,
    });
    let report = reconcile_bpf(&expected, &unrelated);
    assert_eq!(report.unexpected_links, Vec::<u32>::new());
    assert_eq!(report.verdict, BpfReconciliationVerdict::Matched);
}

#[test]
fn an_unreadable_walk_is_unavailable_never_an_empty_clean_inventory() {
    let expected = snapshot(&[10], &[(100, 10)]);
    let observed = BpfSnapshot {
        program_iteration_failed: true,
        link_iteration_failed: true,
        ..Default::default()
    };
    let report = reconcile_bpf(&expected, &observed);
    assert_eq!(report.verdict, BpfReconciliationVerdict::Unavailable);
    assert_eq!(
        report.programs_verdict,
        BpfReconciliationVerdict::Unavailable
    );
    assert_eq!(report.links_verdict, BpfReconciliationVerdict::Unavailable);
    // An empty snapshot cannot prove that an expected hook vanished.
    assert!(report.missing_programs.is_empty() && report.missing_links.is_empty());
    let claims = report.claims();
    assert_eq!(
        claims[0].status,
        crate::telemetry::MeasurementStatus::Unknown
    );
    assert_eq!(
        claims[1].status,
        crate::telemetry::MeasurementStatus::Unknown
    );
}

#[test]
fn a_truncated_walk_cannot_produce_matched_even_if_it_looks_clean() {
    let expected = snapshot(&[10], &[(100, 10)]);
    let mut observed = snapshot(&[10], &[(100, 10)]);
    observed.programs_omitted_at_least = 1;
    let report = reconcile_bpf(&expected, &observed);
    assert_eq!(
        report.programs_verdict,
        BpfReconciliationVerdict::Incomplete
    );
    assert_eq!(report.verdict, BpfReconciliationVerdict::Incomplete);
    assert!(report.missing_programs.is_empty());

    // Truncation suppresses INFERRED absence: a missing expected id cannot
    // be distinguished from an omitted one.
    let mut absent = observed.clone();
    absent.programs = snapshot(&[], &[]).programs;
    let report = reconcile_bpf(&expected, &absent);
    assert_eq!(
        report.programs_verdict,
        BpfReconciliationVerdict::Incomplete
    );
    assert!(report.missing_programs.is_empty());

    // An explicitly SEEN extra id is a fact we hold even in a truncated
    // walk, and measured drift outranks the unreadable dimension.
    observed.programs.push(ObservedProgram {
        id: 999,
        name: Some("warden_extra".into()),
    });
    let report = reconcile_bpf(&expected, &observed);
    assert_eq!(report.programs_verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
}

#[test]
fn capture_scope_drops_other_agents_programs_and_links() {
    let mut raw = snapshot(&[10], &[(100, 10)]);
    raw.programs.push(ObservedProgram {
        id: 77,
        name: Some("other_agent_prog".into()),
    });
    raw.links.push(ObservedLink {
        id: 500,
        prog_id: 77,
    });
    // Limits survive scoping: removing entries is not the same as having
    // read a complete inventory.
    raw.links_omitted_at_least = 2;
    let scoped = warden_scoped(&raw);
    assert_eq!(scoped.programs.len(), 1);
    assert_eq!(scoped.links.len(), 1);
    assert_eq!(scoped.links_omitted_at_least, 2);
    assert!(!scoped.links_complete());
    assert_eq!(
        reconcile_bpf(&scoped, &scoped).links_verdict,
        BpfReconciliationVerdict::Incomplete
    );
}

#[test]
fn the_snapshot_is_bounded_and_accounts_for_what_it_did_not_keep() {
    let mut raw = BpfSnapshot::default();
    for id in 0..(BPF_SNAPSHOT_MAX as u32 + 3) {
        raw.programs.push(ObservedProgram {
            id,
            name: Some(format!("warden_{id}")),
        });
    }
    assert_eq!(raw.programs.len(), BPF_SNAPSHOT_MAX + 3);
    // The reduction keeps its own bound; a caller that supplies more than
    // the bound is explicitly marked incomplete rather than silently cut.
    let mut counted = BpfSnapshot::default();
    for (index, p) in raw.programs.iter().enumerate() {
        if index >= BPF_SNAPSHOT_MAX {
            counted.programs_omitted_at_least += 1;
            break;
        }
        counted.programs.push(p.clone());
    }
    assert_eq!(counted.programs.len(), BPF_SNAPSHOT_MAX);
    assert_eq!(counted.programs_omitted_at_least, 1);
    assert!(!counted.programs_complete());
}

fn shape(map_type: u32, key: u32, value: u32, max: u32, flags: u32) -> MapShape {
    MapShape {
        map_type: Some(map_type),
        key_size: key,
        value_size: value,
        max_entries: max,
        flags,
    }
}

fn map(id: u32, name: &str, shape: MapShape) -> ObservedMap {
    ObservedMap {
        id,
        name: Some(name.to_string()),
        shape,
    }
}

#[test]
fn a_link_that_keeps_its_id_but_changes_program_is_not_matched() {
    // Both program ids are expected, so the program dimension stays clean;
    // only the Link→Program relationship changed.
    let expected = snapshot(&[10, 11], &[(100, 10)]);
    let observed = snapshot(&[10, 11], &[(100, 11)]);
    let report = reconcile_bpf(&expected, &observed);
    assert_eq!(report.programs_verdict, BpfReconciliationVerdict::Matched);
    // The id-set comparison is clean, but the link dimension must not be:
    // identity includes the parent program, so this is measured drift.
    assert_eq!(report.links_verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(
        report.link_identity_verdict,
        BpfReconciliationVerdict::Drift
    );
    assert_eq!(
        report.link_program_drifts,
        vec![LinkProgramDrift {
            link_id: 100,
            expected_prog_id: 10,
            observed_prog_id: 11,
        }]
    );
    assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
    assert!(report.claims()[2].degraded);
}

#[test]
fn contradictory_link_identity_is_reported_not_silently_deduplicated() {
    let expected = snapshot(&[10, 11], &[(100, 10)]);
    let mut observed = snapshot(&[10, 11], &[(100, 10)]);
    observed.links.push(ObservedLink {
        id: 100,
        prog_id: 11,
    });
    let report = reconcile_bpf(&expected, &observed);
    assert_eq!(report.duplicate_link_ids, vec![100]);
    assert_eq!(
        report.link_identity_verdict,
        BpfReconciliationVerdict::Drift
    );
    assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
}

#[test]
fn map_shape_mismatch_and_missing_map_are_measured_drift() {
    let good = shape(1, 4, 8, 16, 0);
    let changed = shape(1, 4, 16, 16, 0);
    let mut expected = snapshot(&[10], &[(100, 10)]);
    expected.maps = vec![
        map(1, "events", good.clone()),
        map(2, "runtime_cfg", good.clone()),
    ];
    expected.map_identity = MapIdentitySnapshot {
        maps: expected.maps.clone(),
        complete: true,
    };
    let mut observed = snapshot(&[10], &[(100, 10)]);
    observed.maps = vec![map(9, "events", changed)];
    let report = reconcile_bpf(&expected, &observed);
    assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(report.missing_maps, vec!["runtime_cfg"]);
    assert_eq!(report.map_shape_mismatches, vec!["events"]);
    assert_eq!(report.map_identity_verdict, BpfReconciliationVerdict::Drift);
    assert!(
        !report.map_ownership_limited,
        "fd-derived ids were captured, so ownership is not LIMITED"
    );
    assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
}

#[test]
fn kernel_bpf_obj_name_truncates_to_15_bytes_for_map_reconciliation() {
    assert_eq!(kernel_bpf_obj_name("events"), "events");
    assert_eq!(kernel_bpf_obj_name("connect_pending"), "connect_pending");
    assert_eq!(kernel_bpf_obj_name("net_volume_stats"), "net_volume_stat");
}

#[test]
fn only_warden_shaped_unexpected_maps_are_claimed_as_ours() {
    let good = shape(1, 4, 8, 16, 0);
    let mut snapshot_base = snapshot(&[10], &[(100, 10)]);
    snapshot_base.maps = vec![map(1, "events", good.clone())];
    snapshot_base.map_identity = MapIdentitySnapshot {
        maps: snapshot_base.maps.clone(),
        complete: true,
    };
    let mut observed = snapshot_base.clone();
    observed.maps.push(map(9, "other_agent_map", good.clone()));
    let report = reconcile_bpf(&snapshot_base, &observed);
    assert!(report.unexpected_maps.is_empty());
    assert_eq!(report.verdict, BpfReconciliationVerdict::Matched);

    observed.maps.push(map(10, "warden_foreign_map", good));
    let report = reconcile_bpf(&snapshot_base, &observed);
    assert_eq!(report.unexpected_maps, vec!["warden_foreign_map"]);
    assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Drift);
}

#[test]
fn map_enumeration_failure_and_truncation_are_never_matched() {
    let good = shape(1, 4, 8, 16, 0);
    let mut expected = snapshot(&[10], &[(100, 10)]);
    expected.maps = vec![map(1, "events", good.clone())];
    expected.map_identity = MapIdentitySnapshot {
        maps: expected.maps.clone(),
        complete: true,
    };

    let mut failed = expected.clone();
    failed.map_iteration_failed = true;
    let report = reconcile_bpf(&expected, &failed);
    assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Unavailable);
    assert!(report.missing_maps.is_empty());

    let mut truncated = expected.clone();
    truncated.maps_omitted_at_least = 1;
    let report = reconcile_bpf(&expected, &truncated);
    assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Incomplete);
    assert!(!report.claims()[3].degraded);
    assert_eq!(
        report.claims()[3].status,
        crate::telemetry::MeasurementStatus::Unknown
    );
}

#[test]
fn an_unparseable_expected_map_manifest_is_unavailable_not_clean() {
    let mut expected = snapshot(&[10], &[(100, 10)]);
    expected.map_definition_failed = true;
    let report = reconcile_bpf(&expected, &expected);
    assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Unavailable);
    assert_eq!(report.verdict, BpfReconciliationVerdict::Unavailable);
}

#[test]
fn an_same_named_map_with_a_different_id_is_identity_drift() {
    let good = shape(1, 4, 8, 16, 0);
    let mut expected = snapshot(&[10], &[(100, 10)]);
    expected.maps = vec![map(1, "events", good.clone())];
    expected.map_identity = MapIdentitySnapshot {
        maps: expected.maps.clone(),
        complete: true,
    };
    // Name and shape line up, so the inventory dimension is clean. The id
    // is different, which means this is not the map Warden loaded.
    let mut observed = snapshot(&[10], &[(100, 10)]);
    observed.maps = vec![map(9, "events", good)];

    let report = reconcile_bpf(&expected, &observed);

    assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Matched);
    assert_eq!(report.map_identity_verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(
        report.map_identity_drifts,
        vec![MapIdentityDrift {
            id: 1,
            expected_name: "events".to_string(),
            observed_name: None,
            shape_changed: false,
        }]
    );
    assert_eq!(report.verdict, BpfReconciliationVerdict::Drift);
}

#[test]
fn an_unproven_map_identity_can_never_produce_an_overall_match() {
    let good = shape(1, 4, 8, 16, 0);
    let mut expected = snapshot(&[10], &[(100, 10)]);
    expected.maps = vec![map(1, "events", good.clone())];
    // Deliberately not captured: the snapshot timestamp is older than the
    // identity proof. Inventory and identity must not be conflated.
    expected.map_identity = MapIdentitySnapshot::default();
    let mut observed = snapshot(&[10], &[(100, 10)]);
    observed.maps = vec![map(1, "events", good)];

    let report = reconcile_bpf(&expected, &observed);

    assert_eq!(report.maps_verdict, BpfReconciliationVerdict::Matched);
    assert_eq!(
        report.map_identity_verdict,
        BpfReconciliationVerdict::Unknown
    );
    assert!(report.map_ownership_limited);
    assert_eq!(report.verdict, BpfReconciliationVerdict::Unknown);
    assert_eq!(
        report.claims()[4].status,
        crate::telemetry::MeasurementStatus::Unknown
    );
    assert!(report.claims()[4].required);
}

#[test]
fn a_reused_map_id_is_drift_even_when_the_name_looks_familiar() {
    let good = shape(1, 4, 8, 16, 0);
    let other = shape(2, 4, 4, 8, 0);
    let mut expected = snapshot(&[10], &[(100, 10)]);
    expected.maps = vec![map(1, "events", good.clone())];
    expected.map_identity = MapIdentitySnapshot {
        maps: expected.maps.clone(),
        complete: true,
    };
    // The captured id is now a hash map under a different name. Name
    // grouping would report both sides as "missing" and "unexpected";
    // identity names the exact id reuse.
    let mut observed = snapshot(&[10], &[(100, 10)]);
    observed.maps = vec![map(1, "reused", other)];

    let report = reconcile_bpf(&expected, &observed);

    assert_eq!(report.map_identity_verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(report.map_identity_drifts.len(), 1);
    assert_eq!(report.map_identity_drifts[0].id, 1);
    assert_eq!(
        report.map_identity_drifts[0].observed_name.as_deref(),
        Some("reused")
    );
    assert!(report.map_identity_drifts[0].shape_changed);
}

#[test]
fn a_truncated_walk_cannot_turn_a_missing_map_id_into_drift_or_match() {
    let good = shape(1, 4, 8, 16, 0);
    let mut expected = snapshot(&[10], &[(100, 10)]);
    expected.maps = vec![map(1, "events", good.clone())];
    expected.map_identity = MapIdentitySnapshot {
        maps: expected.maps.clone(),
        complete: true,
    };
    let mut observed = snapshot(&[10], &[(100, 10)]);
    observed.maps_omitted_at_least = 1;

    let report = reconcile_bpf(&expected, &observed);

    assert!(
        report.map_identity_drifts.is_empty(),
        "absence cannot be inferred from a truncated walk"
    );
    assert_eq!(
        report.map_identity_verdict,
        BpfReconciliationVerdict::Incomplete
    );
    assert_eq!(report.verdict, BpfReconciliationVerdict::Incomplete);
}

#[test]
fn the_report_advertises_read_only_behavior_only() {
    let expected = snapshot(&[10], &[(100, 10)]);
    let report = reconcile_bpf(&expected, &expected);
    let summary = report.summary();
    assert!(summary.contains("read-only"));
    assert!(summary.contains("no automatic repair"));
}

#[test]
fn rasa_087_detached_cgroup_link_triggers_drift_only_when_owned_by_warden() {
    let expected = snapshot(&[10], &[(100, 10)]);

    let mut foreign_detached = snapshot(&[10], &[(100, 10)]);
    foreign_detached.links.push(ObservedLink {
        id: 999,
        prog_id: 9999,
    });
    foreign_detached.detached_cgroup_links.push(999);
    let foreign_report = reconcile_bpf(&expected, &foreign_detached);
    assert_eq!(
        foreign_report.links_verdict,
        BpfReconciliationVerdict::Matched
    );
    assert!(foreign_report.detached_cgroup_links.is_empty());

    let mut own_detached = snapshot(&[10], &[(100, 10)]);
    own_detached.detached_cgroup_links.push(100);
    let own_report = reconcile_bpf(&expected, &own_detached);
    assert_eq!(own_report.links_verdict, BpfReconciliationVerdict::Drift);
    assert_eq!(own_report.detached_cgroup_links, vec![100]);
}

fn broker_meta_for_tests(mask: u32) -> crate::broker::BrokerAttachMeta {
    crate::broker::BrokerAttachMeta {
        map_present_mask: mask,
        ring_capacity_bytes: None,
        on_exit_attached: false,
        lsm_attached: false,
        wire_tap_attached: false,
        wire_tap_any_attached: false,
        lsm_states: LSM_PROGRAMS
            .iter()
            .map(|_| LsmHookState::NotAttempted)
            .collect(),
        lsm_reason: None,
        network_states: [LsmHookState::NotAttempted; 4],
        volume_states: crate::net_vol::VolumeHook::ALL
            .iter()
            .map(|_| (false, None))
            .collect(),
        cred_states: CredProbe::ALL.iter().map(|_| (false, None)).collect(),
        egress_enabled: false,
        egress_armed: false,
        egress_hooks: [false; 4],
        egress_pkt_attached: false,
        egress_attached_cgroups: 0,
        xdp_attached: Vec::new(),
        optional_hook_warnings: Vec::new(),
        expected_bpf: BpfSnapshot::default(),
    }
}

fn required_broker_mask() -> u32 {
    (1u32 << BROKER_REQUIRED_MAP_COUNT) - 1
}

fn temp_owned_fd(tag: &str) -> OwnedFd {
    let path = std::env::temp_dir().join(format!(
        "warden_loader_test_{tag}_{}_{}",
        std::process::id(),
        BROKER_MAP_SLOTS.len()
    ));
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, b"placeholder").expect("write placeholder");
    let file = std::fs::File::open(&path).expect("open placeholder");
    let _ = std::fs::remove_file(&path);
    OwnedFd::from(file)
}

#[test]
fn fd_cursor_enforces_mask_order_and_rejects_trailing_descriptors() {
    let mask = 0b1101;
    let mut cursor = FdCursor::new(MapFdBundle {
        present_mask: mask,
        fds: vec![
            temp_owned_fd("cursor0"),
            temp_owned_fd("cursor1"),
            temp_owned_fd("cursor2"),
        ],
    });
    assert!(cursor.take(1).is_err(), "out-of-order slot must fail");
    let mut cursor = FdCursor::new(MapFdBundle {
        present_mask: mask,
        fds: vec![
            temp_owned_fd("cursor0b"),
            temp_owned_fd("cursor1b"),
            temp_owned_fd("cursor2b"),
            temp_owned_fd("cursor3b"),
        ],
    });
    assert!(cursor.take(0).expect("slot 0").is_some());
    assert!(cursor.take(1).expect("slot 1 absent").is_none());
    assert!(cursor.take(2).expect("slot 2").is_some());
    assert!(cursor.take(3).expect("slot 3").is_some());
    for slot in 4..BROKER_MAP_SLOTS.len() {
        assert!(cursor.take(slot).expect("remaining absent").is_none());
    }
    let err = cursor.finish().expect_err("trailing fd must fail");
    assert!(err.to_string().contains("trailing"), "{err}");

    let mut short = FdCursor::new(MapFdBundle {
        present_mask: 0b11,
        fds: vec![temp_owned_fd("short0")],
    });
    assert!(short.take(0).expect("slot 0").is_some());
    let err = short.take(1).expect_err("missing fd must fail");
    assert!(err.to_string().contains("ended before map slot"), "{err}");
}

#[test]
fn from_broker_rejects_inconsistent_masks_and_metadata() {
    let conn = || temp_owned_fd("conn");

    let meta = broker_meta_for_tests(required_broker_mask());
    let err = Loaded::from_broker(
        meta.clone(),
        MapFdBundle {
            present_mask: required_broker_mask() | (1 << BROKER_REQUIRED_MAP_COUNT),
            fds: Vec::new(),
        },
        conn(),
    )
    .err()
    .expect("mask mismatch must fail");
    assert!(
        err.to_string().contains("disagrees with metadata mask"),
        "{err}"
    );

    let err = Loaded::from_broker(
        meta.clone(),
        MapFdBundle {
            present_mask: required_broker_mask(),
            fds: Vec::new(),
        },
        conn(),
    )
    .err()
    .expect("fd count mismatch must fail");
    assert!(
        err.to_string().contains("broker passed 0 descriptors"),
        "{err}"
    );

    let err = Loaded::from_broker(
        broker_meta_for_tests(1),
        MapFdBundle {
            present_mask: 1,
            fds: vec![temp_owned_fd("only0")],
        },
        conn(),
    )
    .err()
    .expect("missing required slots must fail");
    assert!(
        err.to_string().contains("omitted required map slots"),
        "{err}"
    );

    let mut wrong_lsm_count = broker_meta_for_tests(required_broker_mask());
    wrong_lsm_count.lsm_states.pop();
    let fds: Vec<OwnedFd> = (0..BROKER_REQUIRED_MAP_COUNT)
        .map(|i| temp_owned_fd(&format!("lsmcount{i}")))
        .collect();
    let err = Loaded::from_broker(
        wrong_lsm_count,
        MapFdBundle {
            present_mask: required_broker_mask(),
            fds,
        },
        conn(),
    )
    .err()
    .expect("wrong LSM state count must fail");
    assert!(err.to_string().contains("invalid LSM state list"), "{err}");

    let mut inconsistent_lsm = broker_meta_for_tests(required_broker_mask());
    inconsistent_lsm.lsm_attached = true;
    let fds: Vec<OwnedFd> = (0..BROKER_REQUIRED_MAP_COUNT)
        .map(|i| temp_owned_fd(&format!("lsmflag{i}")))
        .collect();
    let err = Loaded::from_broker(
        inconsistent_lsm,
        MapFdBundle {
            present_mask: required_broker_mask(),
            fds,
        },
        conn(),
    )
    .err()
    .expect("lsm flag disagreement must fail");
    assert!(err.to_string().contains("lsm_attached disagrees"), "{err}");
}

#[test]
fn from_broker_opens_map_descriptors_and_fails_cleanly_on_non_bpf_fds() {
    let fds: Vec<OwnedFd> = (0..BROKER_REQUIRED_MAP_COUNT)
        .map(|i| temp_owned_fd(&format!("nonbpf{i}")))
        .collect();
    let mut meta = broker_meta_for_tests(required_broker_mask());
    meta.expected_bpf.map_identity.complete = true;
    let err = Loaded::from_broker(
        meta,
        MapFdBundle {
            present_mask: required_broker_mask(),
            fds,
        },
        temp_owned_fd("nonbpfconn"),
    )
    .err()
    .expect("regular files are not BPF map descriptors");
    let text = format!("{err:#}");
    assert!(
        text.contains("reconstructing map events from broker fd"),
        "{text}"
    );
}

#[test]
fn h04_root_pid_namespace_tgid_prefers_leftmost_nstgid_only_with_init_ns_procfs() {
    let status = "Name:\twarden\nNSpid:\t42\t7\nNStgid:\t9001\t42\nUid:\t0\t0\t0\t0\n";
    assert_eq!(
        root_pid_namespace_tgid_from_status(status, 42, false, true)
            .expect("parse host tgid through init-ns procfs"),
        9001,
        "with procfs proven mounted in the init PID namespace, the leftmost NStgid field is the host TGID"
    );
}

#[test]
fn h04_private_container_procfs_nstgid_never_becomes_host_tgid() {
    // Inside a container with its own procfs mount, NStgid has a single
    // namespace-local field (e.g. 1 or 17). It must never be published as the
    // host TGID even though the process is outside the init PID namespace.
    for private in [
        "Name:\twarden\nNStgid:\t1\n",
        "Name:\twarden\nNStgid:\t17\n",
    ] {
        let err = root_pid_namespace_tgid_from_status(private, 1, false, false)
            .expect_err("private-container NStgid must fail closed");
        assert!(
            format!("{err:#}").contains("private procfs"),
            "diagnostic must identify private procfs: {err:#}"
        );
    }

    // Even if the procfs superblock is in the init PID namespace, a single
    // NStgid field proves no ancestor namespace and must be rejected.
    assert!(
        root_pid_namespace_tgid_from_status("NStgid:\t42\n", 42, false, true)
            .is_err()
    );
    // The rightmost field must match this process's own TGID.
    assert!(
        root_pid_namespace_tgid_from_status("NStgid:\t9001\t99\n", 42, false, true)
            .is_err()
    );
    // A zero leftmost field is an unresolvable host identity.
    assert!(
        root_pid_namespace_tgid_from_status("NStgid:\t0\t42\n", 42, false, true)
            .is_err()
    );
}

#[test]
fn h04_missing_or_invalid_nstgid_falls_back_only_in_init_pid_ns() {
    assert_eq!(
        root_pid_namespace_tgid_from_status("Name:\tw\nNSpid:\t42\n", 42, true, true)
            .expect("init namespace fallback"),
        42,
        "init PID namespace may use process::id() when NStgid is unavailable"
    );
    assert_eq!(
        root_pid_namespace_tgid_from_status("NStgid:\t0\n", 42, true, false)
            .expect("zero fallback"),
        42
    );
    for bad in ["Name:\tw\n", "NStgid:\tnot-a-number\n", "NStgid:\t0\n"] {
        assert!(
            root_pid_namespace_tgid_from_status(bad, 42, false, true).is_err(),
            "outside the init PID namespace an unresolvable NStgid must fail closed: {bad:?}"
        );
    }
}
