//! Every alert Clouduler can raise. The engine refuses to raise a key that is
//! not listed here, and the UI's Events tab is rendered from this list.

use serde::Serialize;

use crate::settings::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Cluster,
    Nodes,
    Workloads,
    Storage,
    Backups,
    Edge,
    Deployments,
    Security,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Cluster => "cluster",
            Category::Nodes => "nodes",
            Category::Workloads => "workloads",
            Category::Storage => "storage",
            Category::Backups => "backups",
            Category::Edge => "edge",
            Category::Deployments => "deployments",
            Category::Security => "security",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct EventDef {
    pub key: &'static str,
    pub category: Category,
    pub title: &'static str,
    /// Severity before any escalation rule or override.
    pub severity: Severity,
    /// When the severity changes on its own, in plain words.
    pub note: &'static str,
    /// Has an open and a resolved state, as opposed to a one-shot event.
    pub stateful: bool,
    /// Belongs to a stack, so `x-clouduler.alerts` can mute it.
    pub stack_scoped: bool,
}

/// One row per event, so each flag reads as a word instead of a bare
/// `true`/`false` in a seven-argument call. A macro (not a fn) is what lets
/// `stateful`/`oneshot` and `stack`/`global` be checked tokens that the
/// compiler rejects when mistyped.
macro_rules! events {
    (@state stateful) => { true };
    (@state oneshot) => { false };
    (@scope stack) => { true };
    (@scope global) => { false };
    ($($key:literal, $cat:ident, $sev:ident, $state:ident, $scope:ident,
       $title:literal, $note:literal;)*) => {
        &[$(EventDef {
            key: $key,
            category: Category::$cat,
            title: $title,
            severity: Severity::$sev,
            note: $note,
            stateful: events!(@state $state),
            stack_scoped: events!(@scope $scope),
        }),*]
    };
}

pub const EVENTS: &[EventDef] = events! {
    "cluster.quorum_lost", Cluster, Critical, stateful, global,
        "Quorum lost", "Sent directly by the managers, since nothing can be written to raft without quorum";
    "cluster.emergency_mode", Cluster, Critical, stateful, global,
        "Emergency mode is on", "";
    "cluster.leader_changed", Cluster, Info, oneshot, global,
        "Raft leader changed", "Warning if it happens more than 3 times in 10 minutes";
    "cluster.node_joined", Cluster, Info, oneshot, global,
        "Node joined", "";
    "cluster.node_removed", Cluster, Info, oneshot, global,
        "Node removed", "";
    "node.unreachable", Nodes, Critical, stateful, global,
        "Node unreachable", "Warning for a worker";
    "node.disk_low", Nodes, Warning, stateful, global,
        "Drive folder low on space", "Critical past the critical threshold";
    "node.drive_failed", Nodes, Critical, stateful, global,
        "Drive failed", "Raised when the node's health probe finds a drive dead (folder gone, I/O errors, read-only, volumes vanished); its instances move to the freshest healthy replica";
    "drive.paused", Nodes, Warning, stateful, global,
        "Drive paused", "Raised when the node's health probe finds a drive slow or flaky but not dead, or an operator pauses it; running instances keep running, nothing new is placed on it and instances with a volume on it are not started or restarted until it recovers";
    "node.cross_fs_volume", Storage, Warning, stateful, global,
        "Drive spans several filesystems", "Checked once when the node starts; resolved by a later start that finds nothing";
    "node.memory_pressure", Nodes, Warning, stateful, global,
        "Sustained memory pressure", "";
    "instance.crash_loop", Workloads, Critical, stateful, stack,
        "Container is crash looping", "";
    "instance.oom_killed", Workloads, Warning, oneshot, stack,
        "Container killed for using too much memory", "Critical if it happens 3 times within an hour";
    "instance.exited", Workloads, Warning, stateful, stack,
        "Container not in its desired state", "";
    "instance.unhealthy", Workloads, Warning, stateful, stack,
        "Container failing its healthcheck", "";
    "instance.unplaceable", Workloads, Warning, stateful, stack,
        "No node can run this container", "";
    "instance.unreachable_by_proxy", Workloads, Warning, stateful, stack,
        "The proxy cannot reach a container", "";
    "instance.pin_drift", Workloads, Info, stateful, stack,
        "Container runs on another node than its pin", "";
    "log.match", Workloads, Warning, oneshot, stack,
        "A watched line appeared in a container's logs", "Severity comes from the stack's log rule";
    "volume.sync_refused", Storage, Critical, stateful, stack,
        "Sync refused because it would wipe data", "";
    "volume.migration_failed", Storage, Critical, stateful, stack,
        "Volume migration failed", "";
    "volume.empty", Storage, Critical, stateful, stack,
        "A volume that should hold data is empty", "";
    "volume.replica_error", Storage, Warning, stateful, stack,
        "A replica has an error or is behind", "";
    "drive.served_conflict", Storage, Critical, stateful, stack,
        "A served drive's two copies were both written and need resolving", "";
    "drive.failback_blocked", Storage, Warning, stateful, stack,
        "A served drive could not go back to its preferred server", "";
    "volume.migration_completed", Storage, Info, oneshot, stack,
        "Volume migration completed", "";
    "restore.failed", Backups, Critical, stateful, global,
        "A restore failed", "";
    "backup.failed", Backups, Warning, stateful, global,
        "A backup failed", "Critical if it keeps failing past 24 hours";
    "backup.overdue", Backups, Warning, stateful, global,
        "No backup succeeded within twice its interval", "";
    "backup.succeeded_with_warning", Backups, Info, oneshot, global,
        "A backup succeeded with a warning", "";
    "cert.expiring", Edge, Warning, stateful, global,
        "Certificate expires soon", "Critical close to expiry";
    "cert.issuance_failed", Edge, Warning, stateful, global,
        "Certificate issuance failing", "";
    "dns.reconcile_failed", Edge, Warning, stateful, global,
        "DNS records could not be updated", "";
    "network.container_router_missing", Edge, Warning, stateful, global,
        "Container network router is not deployed", "";
    "network.container_router_down", Edge, Warning, stateful, global,
        "Container network router is down", "";
    "self_update.rolled_back", Deployments, Critical, oneshot, global,
        "A node went back to its previous binary", "It now runs a different version from the rest";
    "self_update.available", Deployments, Info, stateful, global,
        "A new Clouduler release is available", "";
    "self_update.completed", Deployments, Info, oneshot, global,
        "Clouduler updated on a node", "";
    "update.failed", Deployments, Warning, stateful, stack,
        "An image update failed", "";
    "update.stuck", Deployments, Warning, stateful, stack,
        "An image update is stuck", "";
    "terraform.failed", Deployments, Warning, oneshot, stack,
        "A terraform apply failed", "Not retried until the module or its inputs change, or someone requests a run";
    "stack.prioritized", Deployments, Warning, stateful, stack,
        "A stack is prioritized", "Open until `clouduler prioritize --reset` (or the alert's reset button)";
    "update.available", Deployments, Info, oneshot, stack,
        "A newer image is available", "";
    "update.completed", Deployments, Info, oneshot, stack,
        "An image update completed", "";
    "stack.deployed", Deployments, Info, oneshot, stack,
        "Stack deployed", "";
    "stack.removed", Deployments, Info, oneshot, stack,
        "Stack removed", "";
    "auth.api_key_created", Security, Info, oneshot, global,
        "API key created", "";
    "auth.api_key_revoked", Security, Info, oneshot, global,
        "API key revoked", "";
    "secret.rotated", Security, Info, oneshot, global,
        "A secret was overwritten", "";
    "test", Cluster, Info, oneshot, global,
        "Test message", "Sent from the Destinations tab";
};

pub fn find(key: &str) -> Option<&'static EventDef> {
    EVENTS.iter().find(|e| e.key == key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_unique() {
        let mut keys: Vec<_> = EVENTS.iter().map(|e| e.key).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), EVENTS.len());
    }
}
