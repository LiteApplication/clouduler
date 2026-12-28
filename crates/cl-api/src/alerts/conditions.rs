//! The standing conditions of the cluster, as [`Observed`] problems.
//!
//! Instance and update conditions come from the classifier the MCP `list_problems` tool uses. Backups, restores, certificates
//! and DNS are read from state here, with stable text between passes (a detail counting seconds would rewrite the alert every pass).

use std::collections::{BTreeMap, HashMap, HashSet};

use cl_alert::catalog;
use cl_alert::AlertSettings;
use cl_config::AlertSeverity;
use cl_raft::alerts::AlertLink;
use cl_raft::state::{BackupRunOutcome, ReconcileStatus, RestoreScope, RestoreStatus};
use cl_raft::{ClusterState, InstanceId, Role};

use super::lifecycle::Observed;
use crate::mcp::problems::{self, Problem};
use crate::routes::instances::InstanceSummary;

/// Derived from state every pass and resolved by the engine itself; the rest are opened and closed by signals.
const DERIVED: &[&str] = &[
    "cluster.emergency_mode",
    "node.unreachable",
    "node.drive_failed",
    "instance.crash_loop",
    "instance.exited",
    "instance.unhealthy",
    "instance.unplaceable",
    "instance.unreachable_by_proxy",
    "instance.pin_drift",
    "volume.sync_refused",
    "volume.migration_failed",
    "volume.empty",
    "volume.replica_error",
    "drive.served_conflict",
    "drive.failback_blocked",
    "drive.paused",
    "restore.failed",
    "backup.failed",
    "backup.overdue",
    "job.failed",
    "cert.expiring",
    "cert.issuance_failed",
    "dns.reconcile_failed",
    "network.container_router_missing",
    "network.container_router_down",
    "update.failed",
    "update.stuck",
    "stack.prioritized",
    "self_update.available",
];

pub fn is_derived(event: &str) -> bool {
    DERIVED.contains(&event)
}

/// Replicas are behind for a whole sync interval after every write, by design.
const REPLICA_LAG_SECS: i64 = 30 * 60;
const FAILED_RESTORE_KEEP_SECS: i64 = 3 * 24 * 3600;
const BACKUP_CRITICAL_SECS: i64 = 24 * 3600;

#[derive(Default)]
pub struct Derived {
    pub observed: Vec<Observed>,
    pub held_instances: HashSet<String>,
    pub min_age: HashMap<String, i64>,
}

fn link(label: &str, path: String) -> AlertLink {
    AlertLink {
        label: label.to_string(),
        path,
        method: None,
    }
}

/// The links of a drive alert (`subject` is `node/drive`): the drive's page, and the one-click
/// recovery the drive page offers, which re-learns the device baseline and verifies the drive.
fn drive_links(subject: &str) -> Vec<AlertLink> {
    let Some((node, drive)) = subject.split_once('/') else {
        return vec![link("Open storage", "/storage".into())];
    };
    vec![
        link("Open drive", format!("/storage/drives/{drive}")),
        AlertLink {
            label: "Recover".to_string(),
            path: format!("/api/drives/{drive}/nodes/{node}/recover"),
            method: Some("POST".to_string()),
        },
    ]
}

/// Links for a `drive/volume` subject.
fn volume_links(subject: &str) -> Vec<AlertLink> {
    vec![link("Open volume", format!("/storage/drives/{subject}"))]
}

fn instance_links(id: &str) -> Vec<AlertLink> {
    vec![
        link("Open instance", format!("/instances/{id}")),
        link("Logs", format!("/logs?instance={id}")),
    ]
}

struct Builder<'a> {
    out: BTreeMap<String, Observed>,
    min_age: HashMap<String, i64>,
    _state: &'a ClusterState,
}

impl Builder<'_> {
    fn add(&mut self, mut o: Observed) {
        if catalog::find(&o.event).is_none() {
            return;
        }
        o.dedupe = format!("{}:{}", o.event, o.subject);
        match self.out.get_mut(&o.dedupe) {
            Some(existing) => {
                if !existing.detail.contains(&o.detail) {
                    existing.detail = format!("{}; {}", existing.detail, o.detail);
                }
                existing.severity = existing.severity.max(o.severity);
            }
            None => {
                self.out.insert(o.dedupe.clone(), o);
            }
        }
    }
}

fn base(event: &str, subject: &str, title: String, detail: String) -> Observed {
    let def = catalog::find(event);
    Observed {
        event: event.to_string(),
        dedupe: String::new(),
        severity: def
            .map(|d| super::sev_back(d.severity))
            .unwrap_or(AlertSeverity::Warning),
        title,
        detail,
        subject: subject.to_string(),
        stack: None,
        instance: None,
        node: None,
        links: Vec::new(),
        excerpt: Vec::new(),
    }
}

pub(crate) fn derive(
    state: &ClusterState,
    summaries: &[InstanceSummary],
    now: i64,
    settings: &AlertSettings,
) -> Derived {
    let mut b = Builder {
        out: BTreeMap::new(),
        min_age: HashMap::new(),
        _state: state,
    };
    let mut held = HashSet::new();
    for s in summaries {
        // Unreadable (its node did not answer) is not the same as fine.
        if s.state == "unknown" {
            held.insert(s.id.clone());
        }
    }

    for p in problems::classify(state, summaries, now) {
        from_problem(&mut b, state, &p);
    }
    backups(&mut b, state, now);
    jobs(&mut b, state);
    restores(&mut b, state, now);
    certs(&mut b, state, now, settings);
    for stack in &state.prioritized {
        let mut o = base(
            "stack.prioritized",
            stack,
            format!("{stack} is prioritized"),
            "its instances start and its volumes sync ahead of every other stack until the priority is reset"
                .to_string(),
        );
        o.stack = Some(stack.clone());
        o.links = vec![
            link("Open stack", format!("/stacks/{stack}")),
            AlertLink {
                label: "Reset priority".to_string(),
                path: format!("/api/stacks/{stack}/prioritize"),
                method: Some("DELETE".to_string()),
            },
        ];
        b.add(o);
    }
    self_update_available(&mut b, state);
    for (fqdn, status) in &state.cert_status {
        if let ReconcileStatus::Error { message, .. } = status {
            let mut o = base(
                "cert.issuance_failed",
                fqdn,
                format!("Certificate for {fqdn} cannot be issued"),
                message.clone(),
            );
            o.links = vec![link("Open DNS and certificates", "/dns".into())];
            b.add(o);
        }
    }
    for (fqdn, status) in &state.dns_status {
        if let ReconcileStatus::Error { message, .. } = status {
            let mut o = base(
                "dns.reconcile_failed",
                fqdn,
                format!("DNS records for {fqdn} cannot be updated"),
                message.clone(),
            );
            o.links = vec![link("Open DNS and certificates", "/dns".into())];
            b.add(o);
        }
    }

    Derived {
        observed: b.out.into_values().collect(),
        held_instances: held,
        min_age: b.min_age,
    }
}

fn from_problem(b: &mut Builder, state: &ClusterState, p: &Problem) {
    let stack = p.stack.clone();
    let instance_id = p.subject.parse::<InstanceId>().ok();
    let mut o = match p.kind {
        "crash_loop" => base(
            "instance.crash_loop",
            &p.subject,
            format!("{} is crash looping", p.subject),
            p.detail.clone(),
        ),
        "exited" | "no_container" => base(
            "instance.exited",
            &p.subject,
            format!("{} is not running", p.subject),
            p.detail.clone(),
        ),
        "unhealthy" => base(
            "instance.unhealthy",
            &p.subject,
            format!("{} is failing its healthcheck", p.subject),
            p.detail.clone(),
        ),
        "pending_placement" => base(
            "instance.unplaceable",
            &p.subject,
            format!("No node can run {}", p.subject),
            p.detail.clone(),
        ),
        "proxy_check_failed" => base(
            "instance.unreachable_by_proxy",
            &p.subject,
            format!("The proxy cannot reach {}", p.subject),
            p.detail.clone(),
        ),
        "pin_drift" => base(
            "instance.pin_drift",
            &p.subject,
            format!("{} runs another image than its pin", p.subject),
            p.detail.clone(),
        ),
        "migration_failed" => base(
            "volume.migration_failed",
            &p.subject,
            format!("Moving {} failed", p.subject),
            p.detail.clone(),
        ),
        "update_failed" => base(
            "update.failed",
            &p.subject,
            format!("Update of {} failed", p.subject),
            p.detail.clone(),
        ),
        "update_stuck" => base(
            "update.stuck",
            &p.subject,
            format!("Update of {} is stuck", p.subject),
            "The update has made no progress for over 15 minutes".to_string(),
        ),
        "node_unreachable" if p.stack.is_none() => {
            let critical = state
                .nodes
                .get(&p.subject)
                .is_none_or(|n| n.role == Role::Manager);
            let mut o = base(
                "node.unreachable",
                &p.subject,
                format!("Node {} is unreachable", p.subject),
                "The leader has stopped hearing from it. Containers on it are rescheduled once the fence margin passes."
                    .to_string(),
            );
            o.severity = if critical {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            o.node = Some(p.subject.clone());
            o.links = vec![link("Open node", format!("/nodes/{}", p.subject))];
            o
        }
        "drive_failed" => {
            let mut o = base(
                "node.drive_failed",
                &p.subject,
                format!("Drive {} has failed", p.subject),
                p.detail.clone(),
            );
            o.node = p.subject.split('/').next().map(str::to_string);
            o.links = drive_links(&p.subject);
            o
        }
        "drive_paused" => {
            let mut o = base(
                "drive.paused",
                &p.subject,
                format!("Drive {} is paused", p.subject),
                p.detail.clone(),
            );
            o.node = p.subject.split('/').next().map(str::to_string);
            o.links = drive_links(&p.subject);
            o
        }
        "container_router_missing" | "container_router_down" => {
            let event = if p.kind == "container_router_missing" {
                "network.container_router_missing"
            } else {
                "network.container_router_down"
            };
            let title = if p.kind == "container_router_missing" {
                format!("Router of container network {} is missing", p.subject)
            } else {
                format!("Router of container network {} is down", p.subject)
            };
            let mut o = base(event, &p.subject, title, p.detail.clone());
            o.links = vec![link("Open network", format!("/networks/{}", p.subject))];
            o
        }
        "emergency_mode" => {
            let mut o = base(
                "cluster.emergency_mode",
                &p.subject,
                "Emergency mode is on".to_string(),
                p.detail.clone(),
            );
            o.links = vec![link("Open nodes", "/nodes".into())];
            o
        }
        "volume_sync_refused" => {
            let mut o = base(
                "volume.sync_refused",
                &p.subject,
                format!("Sync of {} refused", p.subject),
                p.detail.clone(),
            );
            o.links = volume_links(&p.subject);
            o
        }
        "served_conflict" => {
            let mut o = base(
                "drive.served_conflict",
                &p.subject,
                format!("Served drive {} has diverged copies", p.subject),
                p.detail.clone(),
            );
            o.links = vec![link("Open drive", format!("/storage/drives/{}", p.subject))];
            o
        }
        "served_failback_blocked" => {
            let mut o = base(
                "drive.failback_blocked",
                &p.subject,
                format!("Served drive {} did not go back", p.subject),
                p.detail.clone(),
            );
            o.links = vec![link("Open drive", format!("/storage/drives/{}", p.subject))];
            o
        }
        "volume_empty" => {
            let mut o = base(
                "volume.empty",
                &p.subject,
                format!("Volume {} is empty", p.subject),
                p.detail.clone(),
            );
            o.links = volume_links(&p.subject);
            o
        }
        "volume" => {
            let mut o = base(
                "volume.replica_error",
                &p.subject,
                format!("Volume {} has a replica problem", p.subject),
                p.detail.clone(),
            );
            o.links = volume_links(&p.subject);
            if p.detail.contains("behind the primary") {
                b.min_age.insert(
                    format!("volume.replica_error:{}", p.subject),
                    REPLICA_LAG_SECS,
                );
            }
            o
        }
        _ => return,
    };
    if o.stack.is_none() {
        o.stack = stack;
    }
    if o.event.starts_with("instance.")
        || o.event.starts_with("update.")
        || o.event == "volume.migration_failed"
    {
        if let Some(id) = instance_id {
            let text = id.to_string();
            o.links = instance_links(&text);
            o.instance = Some(text);
            o.node = state.assignments.get(&id).map(|a| a.node.clone());
        }
    }
    b.add(o);
}

fn backups(b: &mut Builder, state: &ClusterState, now: i64) {
    let mut by_target: BTreeMap<&str, Vec<&cl_raft::state::BackupRun>> = BTreeMap::new();
    for run in state.restic_runs.values() {
        by_target
            .entry(run.target_id.as_str())
            .or_default()
            .push(run);
    }
    for (target_id, mut runs) in by_target {
        runs.sort_by_key(|r| std::cmp::Reverse(r.started_at));
        let finished: Vec<_> = runs
            .iter()
            .filter(|r| !matches!(r.outcome, BackupRunOutcome::Running { .. }))
            .collect();
        let Some(latest) = finished.first() else {
            continue;
        };
        let links = vec![link("Open backups", "/storage/backups".into())];
        if let BackupRunOutcome::Failed { error } = &latest.outcome {
            let since = finished
                .iter()
                .take_while(|r| matches!(r.outcome, BackupRunOutcome::Failed { .. }))
                .last()
                .map(|r| r.started_at)
                .unwrap_or(latest.started_at);
            let mut o = base(
                "backup.failed",
                target_id,
                format!("Backup of {} failed", latest.drive),
                format!(
                    "Backup of {} to {}: {error}",
                    latest.drive, latest.destination_id
                ),
            );
            if now - since > BACKUP_CRITICAL_SECS {
                o.severity = AlertSeverity::Critical;
            }
            o.links = links.clone();
            b.add(o);
        }
        if let Some(target) = state.restic_targets.get(target_id) {
            let last_ok = finished
                .iter()
                .find(|r| matches!(r.outcome, BackupRunOutcome::Succeeded { .. }))
                .map(|r| r.started_at);
            let failing = matches!(latest.outcome, BackupRunOutcome::Failed { .. });
            let window = (target.frequency_secs as i64)
                .saturating_mul(2)
                .max(2 * 3600);
            if target.enabled && !failing {
                if let Some(last_ok) = last_ok {
                    if now - last_ok > window {
                        let mut o = base(
                            "backup.overdue",
                            target_id,
                            format!("Backup of {} is overdue", target.drive),
                            format!(
                                "No backup of {} to {} succeeded within twice its interval",
                                target.drive, target.destination_id
                            ),
                        );
                        o.links = links;
                        b.add(o);
                    }
                }
            }
        }
    }
}

/// A scheduled job whose latest finished run failed stays open until a run succeeds.
fn jobs(b: &mut Builder, state: &ClusterState) {
    for (key, job) in &state.jobs {
        let Some(latest) = job.latest_finished() else {
            continue;
        };
        if latest.status != cl_raft::state::JobRunStatus::Failed {
            continue;
        }
        let Some((stack, _)) = key.split_once('.') else {
            continue;
        };
        let mut o = base(
            "job.failed",
            key,
            format!("Scheduled job {key} failed"),
            if latest.message.is_empty() {
                "the run failed".to_string()
            } else {
                latest.message.clone()
            },
        );
        o.stack = Some(stack.to_string());
        o.links = vec![link("Open stack", format!("/stacks/{stack}"))];
        b.add(o);
    }
}

fn restores(b: &mut Builder, state: &ClusterState, now: i64) {
    for r in state.restore_requests.values() {
        if let RestoreStatus::Failed { error } = &r.status {
            let at = r.finished_at.unwrap_or(r.requested_at);
            if now - at > FAILED_RESTORE_KEEP_SECS {
                continue;
            }
            let what = match &r.scope {
                RestoreScope::Drive { drive } => format!("drive {drive}"),
                RestoreScope::Volume { volume } => format!("volume {volume}"),
                RestoreScope::Service { stack, service } => format!("service {stack}.{service}"),
            };
            let mut o = base(
                "restore.failed",
                &r.id,
                format!("Restore of {what} failed"),
                error.clone(),
            );
            o.links = vec![link("Open backups", "/storage/backups".into())];
            b.add(o);
        }
    }
}

/// Dotted numeric compare of a release tag (`v0.9.4`) against a running version (`0.9.4`): a missing or non-numeric part
/// counts as 0, like the web UI's `isNewer`.
fn tag_is_newer(tag: &str, version: &str) -> bool {
    let parts = |v: &str| -> Vec<u64> {
        v.trim_start_matches('v')
            .split(['.', '-'])
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    let (a, b) = (parts(tag), parts(version));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    false
}

/// Open while the leader's stored release check names a tag some node does not run yet. The tag is the subject, so the
/// alert fires once per new release, and it closes by itself when every node has caught up. A node that has not reported
/// a version is not evidence of anything.
fn self_update_available(b: &mut Builder, state: &ClusterState) {
    let Some(check) = state
        .configs
        .get(cl_update::plan::CHECK_CONFIG)
        .and_then(|e| e.decode().ok())
        .and_then(|raw| serde_json::from_slice::<cl_update::plan::UpdateCheck>(&raw).ok())
    else {
        return;
    };
    let Some(tag) = check.tag else {
        return;
    };
    let behind: Vec<&str> = state
        .nodes
        .iter()
        .filter(|(_, n)| !n.version.is_empty() && tag_is_newer(&tag, &n.version))
        .map(|(name, _)| name.as_str())
        .collect();
    if behind.is_empty() {
        return;
    }
    let running = cl_config::version();
    let mut o = base(
        "self_update.available",
        &tag,
        format!("Clouduler {tag} is available"),
        format!(
            "Running {running}; {} not on {tag} yet. Start the update from the Updates settings page.",
            if behind.len() == 1 {
                format!("node {}", behind[0])
            } else {
                format!("nodes {}", behind.join(", "))
            }
        ),
    );
    o.links = vec![link("Open updates", "/settings/self-update".into())];
    b.add(o);
}

fn certs(b: &mut Builder, state: &ClusterState, now: i64, settings: &AlertSettings) {
    let t = &settings.thresholds;
    for (fqdn, cert) in &state.certificates {
        let secs_left = cert.not_after - now;
        let days = secs_left.div_euclid(86_400);
        let severity = if days <= t.cert_critical_days as i64 {
            AlertSeverity::Critical
        } else if days <= t.cert_warning_days as i64 {
            AlertSeverity::Warning
        } else {
            continue;
        };
        let detail = if secs_left <= 0 {
            "The certificate has expired".to_string()
        } else {
            format!("The certificate expires in {days} days")
        };
        let mut o = base(
            "cert.expiring",
            fqdn,
            format!("Certificate for {fqdn} expires soon"),
            detail,
        );
        o.severity = severity;
        o.links = vec![link("Open DNS and certificates", "/dns".into())];
        b.add(o);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cl_raft::state::{BackupRun, BackupTrigger, CertificateState};
    use cl_raft::Request;

    #[test]
    fn a_prioritized_stack_raises_a_warning_with_a_reset_action() {
        let mut st = ClusterState::default();
        st.apply(&Request::DeployStack {
            name: "media".into(),
            spec: "services:\n  web:\n    image: nginx\n".into(),
            at: 0,
        });
        let none = derive(&st, &[], 0, &AlertSettings::default());
        assert!(none.observed.iter().all(|o| o.event != "stack.prioritized"));

        st.apply(&Request::SetPrioritized {
            stack: "media".into(),
            on: true,
        });
        let d = derive(&st, &[], 0, &AlertSettings::default());
        let alert = d
            .observed
            .iter()
            .find(|o| o.event == "stack.prioritized")
            .expect("alert while prioritized");
        assert_eq!(alert.severity, AlertSeverity::Warning);
        assert_eq!(alert.stack.as_deref(), Some("media"));
        let reset = alert.links.iter().find(|l| l.method.is_some()).unwrap();
        assert_eq!(reset.method.as_deref(), Some("DELETE"));
        assert_eq!(reset.path, "/api/stacks/media/prioritize");
        assert!(is_derived("stack.prioritized"));
    }

    #[test]
    fn a_paused_drive_and_a_failed_one_raise_their_own_alerts() {
        use cl_raft::state::DriveHealthState;
        let mut st = ClusterState::default();
        st.apply(&Request::UpsertNode(cl_raft::NodeState::new(
            "n1",
            uuid::Uuid::nil(),
            Role::Manager,
            "127.0.0.1:1".parse().unwrap(),
        )));
        let health = |st: &mut ClusterState, state: DriveHealthState| {
            st.apply(&Request::SetDriveHealth {
                node: "n1".into(),
                drive: "fast".into(),
                state,
                reason: "slow".into(),
                since: 1,
            });
        };
        let events = |st: &ClusterState| -> Vec<String> {
            derive(st, &[], 0, &AlertSettings::default())
                .observed
                .into_iter()
                .filter(|o| o.event.starts_with("drive.paused") || o.event == "node.drive_failed")
                .map(|o| o.dedupe)
                .collect()
        };
        assert!(events(&st).is_empty());
        health(&mut st, DriveHealthState::Paused);
        assert_eq!(events(&st), vec!["drive.paused:n1/fast"]);
        assert!(is_derived("drive.paused"));
        // A pause that escalates swaps the alert: the warning resolves, the critical one raises.
        health(&mut st, DriveHealthState::Failed);
        assert_eq!(events(&st), vec!["node.drive_failed:n1/fast"]);
        assert!(is_derived("node.drive_failed"));
        let failed = derive(&st, &[], 0, &AlertSettings::default())
            .observed
            .into_iter()
            .find(|o| o.event == "node.drive_failed")
            .unwrap();
        let recover = failed.links.iter().find(|l| l.method.is_some()).unwrap();
        assert_eq!(recover.method.as_deref(), Some("POST"));
        assert_eq!(recover.path, "/api/drives/fast/nodes/n1/recover");
        // Recovered: nothing observed any more, so both resolve.
        health(&mut st, DriveHealthState::Healthy);
        assert!(events(&st).is_empty());
    }

    #[test]
    fn tags_compare_like_the_web_ui() {
        assert!(tag_is_newer("v0.14.3", "0.14.2"));
        assert!(tag_is_newer("v0.15.0", "0.14.9"));
        assert!(!tag_is_newer("v0.14.2", "0.14.2"));
        assert!(!tag_is_newer("v0.9.10", "0.14.2"));
        assert!(tag_is_newer("v1.0", "0.99.9"));
    }

    #[test]
    fn a_new_release_raises_one_alert_per_tag_until_nodes_catch_up() {
        use cl_update::plan::{UpdateCheck, CHECK_CONFIG};
        let mut st = ClusterState::default();
        let check = |st: &mut ClusterState, tag: Option<&str>, rev: u64| {
            let content = cl_raft::base64_encode(
                &serde_json::to_vec(&UpdateCheck {
                    checked_at: 0,
                    tag: tag.map(String::from),
                    error: None,
                })
                .unwrap(),
            );
            st.apply(&Request::PutConfigCas {
                name: CHECK_CONFIG.into(),
                content,
                owner: None,
                expect_revision: rev,
            });
        };
        let open = |st: &ClusterState| -> Vec<String> {
            derive(st, &[], 0, &AlertSettings::default())
                .observed
                .into_iter()
                .filter(|o| o.event == "self_update.available")
                .map(|o| o.dedupe)
                .collect()
        };
        st.nodes.insert(
            "a".into(),
            cl_raft::NodeState {
                name: "a".into(),
                id: uuid::Uuid::nil(),
                role: Role::Manager,
                rpc_addr: "127.0.0.1:1".parse().unwrap(),
                drives: Default::default(),
                availability: cl_raft::Availability::Active,
                labels: Default::default(),
                last_resort: false,
                egress_networks: Default::default(),
                networks: Default::default(),
                open_ports: Default::default(),
                open_all_ports: Default::default(),
                arch: Default::default(),
                binary_hash: Default::default(),
                ui_hash: Default::default(),
                started_at: Default::default(),
                node_pubkey: Default::default(),
                memory_total_bytes: 0,
                version: "0.14.2".into(),
                gpus: Default::default(),
                images: Default::default(),
            },
        );
        check(&mut st, Some("v0.14.2"), 0);
        assert!(open(&st).is_empty(), "up to date");
        check(&mut st, Some("v0.14.3"), 1);
        assert_eq!(open(&st), vec!["self_update.available:v0.14.3"]);
        check(&mut st, Some("v0.15.0"), 2);
        assert_eq!(open(&st), vec!["self_update.available:v0.15.0"]);
        st.nodes.get_mut("a").unwrap().version = "0.15.0".into();
        assert!(open(&st).is_empty(), "closes once every node runs it");
        check(&mut st, None, 3);
        assert!(open(&st).is_empty());
        assert!(is_derived("self_update.available"));
    }

    #[test]
    fn expiring_certificates_escalate_with_the_thresholds() {
        let mut st = ClusterState::default();
        let mut put = |fqdn: &str, not_after: i64| {
            st.apply(&Request::StoreCertificate(CertificateState {
                fqdn: fqdn.into(),
                chain_pem: String::new(),
                key_pem: String::new(),
                not_after,
                issued_at: 0,
            }));
        };
        let day = 86_400;
        put("far.example.com", 60 * day);
        put("soon.example.com", 10 * day + 5);
        put("critical.example.com", 3 * day);
        let d = derive(&st, &[], 0, &AlertSettings::default());
        let get = |s: &str| d.observed.iter().find(|o| o.subject == s);
        assert!(get("far.example.com").is_none());
        assert_eq!(
            get("soon.example.com").unwrap().severity,
            AlertSeverity::Warning
        );
        assert_eq!(
            get("critical.example.com").unwrap().severity,
            AlertSeverity::Critical
        );
    }

    #[test]
    fn a_failed_scheduled_job_alerts_until_a_run_succeeds() {
        use cl_raft::state::{JobRunStatus, JobState};
        let run = |id: u64, status: JobRunStatus| cl_raft::state::JobRun {
            id,
            trigger: cl_raft::state::JobTrigger::Schedule,
            scheduled_at: 0,
            node: "n1".into(),
            status,
            queued_at: 0,
            started_at: None,
            finished_at: Some(10),
            exit_code: Some(1),
            message: "exit 1".into(),
        };
        let mut st = ClusterState::default();
        st.jobs.insert(
            "s.j".into(),
            JobState {
                runs: vec![run(1, JobRunStatus::Failed)],
                ..Default::default()
            },
        );
        let s = AlertSettings::default();
        let d = derive(&st, &[], 100, &s);
        assert_eq!(d.observed.len(), 1);
        assert_eq!(d.observed[0].event, "job.failed");
        st.jobs
            .get_mut("s.j")
            .unwrap()
            .runs
            .insert(0, run(2, JobRunStatus::Succeeded));
        assert!(derive(&st, &[], 100, &s).observed.is_empty());
    }

    #[test]
    fn a_long_failing_backup_turns_critical_and_recovery_clears_it() {
        let mut st = ClusterState::default();
        let run = |id: &str, at: i64, ok: bool| BackupRun {
            id: id.into(),
            target_id: "t1".into(),
            drive: "fast".into(),
            destination_id: "d1".into(),
            started_at: at,
            finished_at: Some(at + 1),
            outcome: if ok {
                BackupRunOutcome::Succeeded {
                    snapshot_id: "s".into(),
                    bytes: 1,
                    warning: None,
                }
            } else {
                BackupRunOutcome::Failed {
                    error: "boom".into(),
                }
            },
            triggered_by: BackupTrigger::Schedule,
        };
        let day = 86_400;
        for r in [
            run("a", 0, true),
            run("b", day, false),
            run("c", 3 * day / 2, false),
        ] {
            st.apply(&Request::RecordBackupRun(r));
        }
        let s = AlertSettings::default();
        let d = derive(&st, &[], day + 100, &s);
        assert_eq!(d.observed.len(), 1);
        assert_eq!(d.observed[0].severity, AlertSeverity::Warning);
        let d = derive(&st, &[], 2 * day + 100, &s);
        assert_eq!(d.observed[0].severity, AlertSeverity::Critical);
        st.apply(&Request::RecordBackupRun(run("d", 2 * day, true)));
        assert!(derive(&st, &[], 2 * day + 100, &s).observed.is_empty());
    }
}
