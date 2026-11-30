use super::*;

#[test]
fn holds_image_matches_a_pinned_digest_or_a_tag() {
    let mut n = node("n1", &[]);
    n.images.insert("nginx:1.25".into());
    n.images.insert("ghcr.io/o/app@sha256:abc".into());
    assert!(n.holds_image("nginx:1.25", None));
    assert!(!n.holds_image("nginx:1.26", None));
    assert!(n.holds_image("ghcr.io/o/app:v2", Some("sha256:abc")));
    assert!(!n.holds_image("ghcr.io/o/app:v2", Some("sha256:def")));
    assert!(!node("n2", &[]).holds_image("nginx:1.25", None));
}

#[test]
fn drained_nodes_take_no_new_work() {
    let mut state = cluster();
    state.apply(&Request::SetAvailability {
        node: "n1".into(),
        availability: Availability::Drain,
    });
    let rejected = assign(&mut state, "n1", &[]);
    assert!(rejected.error.unwrap().contains("Drain"));
}

#[test]
fn an_unreachable_node_takes_no_new_work() {
    let mut state = cluster();
    state.apply(&Request::SetReachable {
        node: "n1".into(),
        reachable: false,
    });
    assert!(!state.can_schedule("n1"));

    let rejected = assign(&mut state, "n1", &[]);
    assert!(rejected.error.unwrap().contains("n1 is unreachable"));

    // The node coming back makes it a candidate again.
    state.apply(&Request::SetReachable {
        node: "n1".into(),
        reachable: true,
    });
    assert!(state.can_schedule("n1"));
    assert!(assign(&mut state, "n1", &[]).is_ok());
}

#[test]
fn reachability_is_only_tracked_for_known_nodes() {
    let mut state = cluster();
    let rejected = state.apply(&Request::SetReachable {
        node: "ghost".into(),
        reachable: false,
    });
    assert!(rejected.error.unwrap().contains("unknown node ghost"));
}

#[test]
fn removing_a_node_clears_its_unreachable_flag() {
    let mut state = cluster();
    state.apply(&Request::SetReachable {
        node: "n1".into(),
        reachable: false,
    });
    state.apply(&Request::RemoveNode { node: "n1".into() });
    assert!(state.unreachable.is_empty());
}

#[test]
fn docker_down_is_tracked_per_known_node_and_cleared_on_removal() {
    let mut state = cluster();
    let set = |state: &mut ClusterState, node: &str, down| {
        state.apply(&Request::SetDockerDown {
            node: node.into(),
            down,
        })
    };
    assert!(set(&mut state, "ghost", true)
        .error
        .unwrap()
        .contains("unknown node ghost"));
    assert!(set(&mut state, "n1", true).is_ok());
    assert!(state.docker_down.contains("n1"));
    assert!(set(&mut state, "n1", false).is_ok());
    assert!(state.docker_down.is_empty());

    set(&mut state, "n1", true);
    state.apply(&Request::RemoveNode { node: "n1".into() });
    assert!(state.docker_down.is_empty());
}

#[test]
fn nodes_running_work_cannot_be_removed() {
    let mut state = cluster();
    assign(&mut state, "n1", &[]);
    let rejected = state.apply(&Request::RemoveNode { node: "n1".into() });
    assert!(rejected.error.unwrap().contains("still runs gitlab.web.0"));

    state.apply(&Request::Unassign {
        instance: InstanceId::new("gitlab", "web", 0),
    });
    assert!(state
        .apply(&Request::RemoveNode { node: "n1".into() })
        .is_ok());
    assert!(!state.nodes.contains_key("n1"));
}

#[test]
fn remove_node_reassigns_volume_primary_and_purges_container_status() {
    let mut state = cluster();
    let id = VolumeId::new("fast", "data");
    assert!(state
        .apply(&Request::UpsertVolume {
            id: id.clone(),
            primary: "n1".into(),
        })
        .is_ok());
    assert!(state
        .apply(&Request::SetVolumeReplica {
            id: id.clone(),
            node: "n2".into(),
            generation: 1,
        })
        .is_ok());
    state.apply(&Request::ReportContainerStatus {
        node: "n1".into(),
        running: BTreeMap::from([(InstanceId::new("gitlab", "web", 0), true)]),
        secret_revisions: BTreeMap::new(),
        config_revisions: BTreeMap::new(),
    });
    assert!(!state.container_status.is_empty());

    assert!(state
        .apply(&Request::RemoveNode { node: "n1".into() })
        .is_ok());
    assert_eq!(state.volumes[&id].primary, "n2");
    assert!(!state.volumes[&id].replicas.contains_key("n1"));
    assert!(state.container_status.is_empty());
}

#[test]
fn remove_node_with_no_other_replica_still_succeeds() {
    let mut state = cluster();
    let id = VolumeId::new("fast", "data");
    state.apply(&Request::UpsertVolume {
        id: id.clone(),
        primary: "n1".into(),
    });
    assert!(state
        .apply(&Request::RemoveNode { node: "n1".into() })
        .is_ok());
    assert!(state.volumes[&id].replicas.is_empty());
}

#[test]
fn a_failed_drive_takes_no_placement_and_clears_on_recovery() {
    let mut state = cluster();
    let set = |state: &mut ClusterState, node: &str, failed: bool| {
        state.apply(&Request::SetDriveFailed {
            node: node.into(),
            drive: "fast".into(),
            failed,
            reason: "io error".into(),
        })
    };
    assert!(set(&mut state, "n1", true).is_ok());
    assert!(!state.drive_ok("n1", "fast"));
    assert_eq!(
        state.drive_health["n1"]["fast"].state,
        DriveHealthState::Failed
    );
    assert_eq!(state.drive_health("n1", "fast").reason, "io error");
    assert!(state.drive_ok("n2", "fast"));
    let rejected = assign(&mut state, "n1", &["fast"]);
    assert!(rejected.error.unwrap().contains("has failed on node n1"));
    assert!(assign(&mut state, "n1", &[]).is_ok());

    assert!(set(&mut state, "n1", false).is_ok());
    assert!(state.drive_health.is_empty());
    assert!(assign(&mut state, "n1", &["fast"]).is_ok());
}

#[test]
fn drive_failure_is_only_tracked_for_known_nodes_and_cleared_on_removal() {
    let mut state = cluster();
    let ghost = state.apply(&Request::SetDriveFailed {
        node: "ghost".into(),
        drive: "fast".into(),
        failed: true,
        reason: "io error".into(),
    });
    assert!(ghost.error.unwrap().contains("unknown node ghost"));
    state.apply(&Request::SetDriveFailed {
        node: "n1".into(),
        drive: "fast".into(),
        failed: true,
        reason: "io error".into(),
    });
    state.apply(&Request::RemoveNode { node: "n1".into() });
    assert!(state.drive_health.is_empty());
}

fn watcher(state: &mut ClusterState, node: &str, health: DriveHealthState, since: u64) {
    let response = state.apply(&Request::SetDriveHealth {
        node: node.into(),
        drive: "fast".into(),
        state: health,
        reason: if health == DriveHealthState::Healthy {
            String::new()
        } else {
            "slow".into()
        },
        since,
    });
    assert!(response.is_ok(), "{:?}", response.error);
}

fn over(state: &mut ClusterState, node: &str, mode: Option<DriveOverride>, since: u64) {
    let response = state.apply(&Request::SetDriveOverride {
        node: node.into(),
        drive: "fast".into(),
        mode,
        since,
    });
    assert!(response.is_ok(), "{:?}", response.error);
}

#[test]
fn a_paused_drive_keeps_what_runs_on_it_but_takes_nothing_new() {
    let mut state = cluster();
    assert!(assign(&mut state, "n1", &["fast"]).is_ok());
    watcher(&mut state, "n1", DriveHealthState::Paused, 100);
    assert_eq!(state.drive_state("n1", "fast"), DriveHealthState::Paused);
    // Still usable (a sync source, a usable copy), but not healthy (no new placement or sync target).
    assert!(state.drive_ok("n1", "fast"));
    assert!(!state.drive_healthy("n1", "fast"));
    // The instance already there is re-assigned without trouble; a different one is refused.
    assert!(assign(&mut state, "n1", &["fast"]).is_ok());
    let other = state.apply(&Request::Assign {
        instance: InstanceId::new("other", "web", 0),
        node: "n1".into(),
        drives: drives(&["fast"]),
    });
    assert!(other.error.unwrap().contains("is paused on node n1"));
    // Moving something onto the paused node is refused too.
    assert!(assign(&mut state, "n2", &["fast"]).is_ok());
    let moved = state.apply(&Request::BeginMigration {
        instance: InstanceId::new("gitlab", "web", 0),
        to: "n1".into(),
        drives: drives(&["fast"]),
    });
    assert!(moved.error.unwrap().contains("is paused on node n1"));
}

#[test]
fn the_watcher_clock_only_restarts_when_the_state_changes() {
    let mut state = cluster();
    watcher(&mut state, "n1", DriveHealthState::Paused, 100);
    watcher(&mut state, "n1", DriveHealthState::Paused, 200);
    assert_eq!(state.drive_health("n1", "fast").since, 100);
    watcher(&mut state, "n1", DriveHealthState::Failed, 300);
    assert_eq!(state.drive_health("n1", "fast").since, 300);
    watcher(&mut state, "n1", DriveHealthState::Healthy, 400);
    assert!(state.drive_health.is_empty());
}

#[test]
fn an_override_wins_over_the_watcher_until_cleared() {
    let mut state = cluster();
    watcher(&mut state, "n1", DriveHealthState::Failed, 100);
    over(&mut state, "n1", Some(DriveOverride::ForceHealthy), 150);
    let effective = state.drive_health("n1", "fast");
    assert_eq!(effective.state, DriveHealthState::Healthy);
    assert_eq!(effective.source, DriveHealthSource::Operator);
    assert_eq!(effective.since, 150);
    assert!(
        effective.reason.contains("forced healthy"),
        "{}",
        effective.reason
    );
    assert!(effective.reason.contains("slow"), "{}", effective.reason);
    assert!(state.drive_ok("n1", "fast"));

    // The watcher keeps reporting; the override still decides.
    watcher(&mut state, "n1", DriveHealthState::Paused, 200);
    assert_eq!(state.drive_state("n1", "fast"), DriveHealthState::Healthy);

    over(&mut state, "n1", Some(DriveOverride::ForceFailed), 250);
    assert!(!state.drive_ok("n1", "fast"));
    over(&mut state, "n1", None, 300);
    let back = state.drive_health("n1", "fast");
    assert_eq!(back.state, DriveHealthState::Paused);
    assert_eq!(back.source, DriveHealthSource::Watcher);
}

#[test]
fn an_override_on_a_healthy_drive_is_kept_and_cleared_cleanly() {
    let mut state = cluster();
    over(&mut state, "n1", Some(DriveOverride::ForcePaused), 10);
    assert_eq!(state.drive_state("n1", "fast"), DriveHealthState::Paused);
    // The watcher saying healthy must not drop the record while an override is set.
    watcher(&mut state, "n1", DriveHealthState::Healthy, 20);
    assert_eq!(state.drive_state("n1", "fast"), DriveHealthState::Paused);
    over(&mut state, "n1", None, 30);
    assert!(state.drive_health.is_empty());
}

#[test]
fn an_override_needs_a_known_node_and_a_drive_it_implements() {
    let mut state = cluster();
    let ghost = state.apply(&Request::SetDriveOverride {
        node: "ghost".into(),
        drive: "fast".into(),
        mode: Some(DriveOverride::ForcePaused),
        since: 1,
    });
    assert!(ghost.error.unwrap().contains("unknown node ghost"));
    let missing = state.apply(&Request::SetDriveOverride {
        node: "n1".into(),
        drive: "nope".into(),
        mode: Some(DriveOverride::ForcePaused),
        since: 1,
    });
    assert!(missing
        .error
        .unwrap()
        .contains("does not implement drive nope"));
}
