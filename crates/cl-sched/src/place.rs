//! Placement: deciding which node each instance runs on. Pure over its inputs, so it is
//! unit testable without docker or a cluster; the output is raft commands for the caller.

use std::collections::{BTreeMap, BTreeSet};

use cl_raft::ids::{InstanceId, VolumeId};
use cl_raft::state::{ClusterState, DriveHealthState, NodeState, Request, Role, VolumeState};
use tracing::warn;

use crate::error::{Result, SchedError};
use crate::plan::{Desired, GpuNeeds};

/// What the scheduler wants changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Place { instance: InstanceId, node: String },
    Remove { instance: InstanceId },
}

impl Decision {
    pub fn instance(&self) -> &InstanceId {
        match self {
            Decision::Place { instance, .. } | Decision::Remove { instance } => instance,
        }
    }

    /// The raft command carrying out this decision.
    pub fn into_request(self, drives: BTreeSet<String>) -> Request {
        match self {
            Decision::Place { instance, node } => Request::Assign {
                instance,
                node,
                drives,
            },
            Decision::Remove { instance } => Request::Unassign { instance },
        }
    }
}

impl Decision {
    /// As `into_request`, but re-placing an instance with volumes off a still-reachable node
    /// (a drained one, say) becomes a migration (stop, final delta, verify, switch over) so
    /// recent writes are not lost. Unreachable nodes fail over with a plain `Assign`.
    ///
    /// `None` means leave it alone: a migration is in flight or failed awaiting the operator
    /// (`Assign` would silently abandon it).
    pub fn into_request_for(
        self,
        state: &ClusterState,
        drives: BTreeSet<String>,
    ) -> Option<Request> {
        let Decision::Place { instance, node } = &self else {
            return Some(self.into_request(drives));
        };
        let Some(current) = state.assignments.get(instance) else {
            return Some(self.into_request(drives));
        };
        if current.node == *node {
            return Some(self.into_request(drives));
        }
        if let Some(migration) = &current.migration {
            if !migration.phase.is_terminal()
                || matches!(
                    migration.phase,
                    cl_raft::state::MigrationPhase::Failed { .. }
                )
            {
                return None;
            }
        }
        let source_reachable =
            state.nodes.contains_key(&current.node) && !state.unreachable.contains(&current.node);
        // A failed drive on the source holds nothing readable to copy: fail over to the
        // freshest healthy replica instead of migrating (the copy would only fail).
        let source_drive_failed = drives.iter().any(|d| !state.drive_ok(&current.node, d));
        if drives.is_empty() || !source_reachable || source_drive_failed {
            return Some(self.into_request(drives));
        }
        Some(Request::BeginMigration {
            instance: instance.clone(),
            to: node.clone(),
            drives,
        })
    }
}

/// A parsed `deploy.placement` constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraint {
    pub key: String,
    pub equal: bool,
    pub value: String,
}

impl Constraint {
    /// Swarm syntax: `node.role == manager`, `node.hostname != n3`.
    pub fn parse(raw: &str) -> Result<Self> {
        let (op, equal) = if raw.contains("!=") {
            ("!=", false)
        } else if raw.contains("==") {
            ("==", true)
        } else {
            return Err(SchedError::BadConstraint(raw.to_string()));
        };

        let (key, value) = raw
            .split_once(op)
            .ok_or_else(|| SchedError::BadConstraint(raw.to_string()))?;
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() || value.is_empty() {
            return Err(SchedError::BadConstraint(raw.to_string()));
        }

        Ok(Constraint {
            key: key.to_string(),
            equal,
            value: value.to_string(),
        })
    }

    fn matches(&self, node: &NodeState) -> bool {
        // A label the node lacks is a real answer, not a missing one: `labels.fast == true`
        // excludes it and `!= true` includes it (None would make `!=` exclude every node).
        if let Some(key) = self.key.strip_prefix("node.labels.") {
            let actual = node.labels.get(key).map(String::as_str).unwrap_or("");
            return (actual == self.value) == self.equal;
        }

        let actual = match self.key.as_str() {
            "node.hostname" | "node.id" => Some(node.name.clone()),
            "node.role" => Some(
                match node.role {
                    Role::Manager => "manager",
                    Role::Worker => "worker",
                }
                .to_string(),
            ),
            // An unknown key never matches, so an equality constraint on it
            // excludes every node rather than silently passing.
            _ => None,
        };

        match actual {
            Some(actual) => (actual == self.value) == self.equal,
            None => false,
        }
    }
}

/// Whether `node` holds a copy of `record` an instance may start on. A current copy always
/// is. A behind copy is only once every node holding a current one is unreachable: the
/// generation is bumped when a primary takes over, before any sync, so a primary dying
/// within one `sync_interval` leaves every other copy behind for good. The freshest
/// reachable copy then takes over (losing writes since its last sync, as any failover
/// does); a non-freshest copy, or a node that never received the volume, never does.
///
/// A node whose copy sits on a failed drive (`ClusterState::drive_health`) holds nothing
/// usable (a paused drive's copy still counts): it neither counts as a current copy that blocks failover nor as a fresher copy
/// that would outrank the survivors, so the freshest healthy replica is allowed even when
/// it is behind.
fn holds_usable_copy(
    state: &ClusterState,
    volume: &VolumeId,
    record: &VolumeState,
    node: &str,
) -> bool {
    if !state.drive_ok(node, &volume.drive) {
        return false;
    }
    let Some(&held) = record.replicas.get(node) else {
        return false;
    };
    if held == record.generation {
        return true;
    }
    if held == 0 {
        return false;
    }
    let reachable =
        |name: &String| !state.unreachable.contains(name) && state.drive_ok(name, &volume.drive);
    let current_copy_reachable = record
        .replicas
        .iter()
        .any(|(name, generation)| *generation == record.generation && reachable(name));
    if current_copy_reachable {
        return false;
    }
    !record
        .replicas
        .iter()
        .any(|(name, generation)| *generation > held && reachable(name))
}

/// Why `node` cannot give an instance the GPUs and devices it asked for, as the tail of a
/// sentence; `None` when it can. A node that never reported has none.
fn gpu_shortfall(node: &NodeState, needs: &GpuNeeds) -> Option<String> {
    let gpus = &node.gpus;
    if !needs.nvidia.is_empty() {
        let wanted: usize = needs.nvidia.iter().map(|n| n.count).sum();
        if gpus.nvidia_count() == 0 {
            return Some("has no NVIDIA GPU".to_string());
        }
        if !gpus.nvidia_ready() {
            return Some(
                "has no NVIDIA container toolkit (no nvidia runtime in docker, no nvidia-container-runtime-hook or nvidia-container-cli)".to_string(),
            );
        }
        for id in needs.nvidia.iter().flat_map(|n| &n.device_ids) {
            if !gpus.has_nvidia_id(id) {
                return Some(format!("has no NVIDIA GPU with id {id}"));
            }
        }
        if gpus.nvidia_count() < wanted {
            return Some(format!(
                "has {} NVIDIA GPU(s), the service needs {wanted}",
                gpus.nvidia_count()
            ));
        }
    }
    for path in &needs.devices {
        if !gpus.has_device(path) {
            return Some(format!("has no host device {path}"));
        }
    }
    None
}

/// Warn once per instance and node that a pin overrides a GPU shortfall: the
/// scheduler passes every few seconds and the same line each time is noise.
fn warn_pinned_without_gpu(desired: &Desired, node: &NodeState, missing: &str) {
    use parking_lot::Mutex;
    use std::sync::OnceLock;
    static SEEN: OnceLock<Mutex<BTreeSet<(String, String)>>> = OnceLock::new();
    let key = (desired.id.to_string(), node.name.clone());
    let mut seen = SEEN.get_or_init(Default::default).lock();
    if seen.insert(key) {
        warn!(
            instance = %desired.id,
            node = %node.name,
            "node {missing}, placing there anyway because it is pinned"
        );
    }
}

/// Whether the operator named this node for the instance: `x-clouduler.node`,
/// or a `node.hostname == name` constraint.
fn is_explicitly_pinned(node: &NodeState, desired: &Desired, constraints: &[Constraint]) -> bool {
    desired.pinned_node.as_deref() == Some(node.name.as_str())
        || constraints.iter().any(|c| {
            c.equal && matches!(c.key.as_str(), "node.hostname" | "node.id") && c.value == node.name
        })
}

/// Whether the instance is already assigned to `node`: staying put never counts as a new placement.
fn already_here(state: &ClusterState, desired: &Desired, node: &str) -> bool {
    state
        .assignments
        .get(&desired.id)
        .is_some_and(|a| a.node == node)
}

/// Why a node was rejected, kept so the error can say what went wrong.
fn rejection(
    state: &ClusterState,
    node: &NodeState,
    desired: &Desired,
    constraints: &[Constraint],
    served_drives: &BTreeSet<String>,
    everywhere_networks: &BTreeSet<String>,
) -> Option<String> {
    if !node.schedulable() {
        return Some(format!("{} is {:?}", node.name, node.availability));
    }
    if state.unreachable.contains(&node.name) {
        return Some(format!("{} is unreachable", node.name));
    }
    if let Some(pin) = &desired.pinned_node {
        if &node.name != pin {
            return Some(format!("{} is not the pinned node {pin}", node.name));
        }
    }
    for drive in &desired.drives {
        // A served drive has one authoritative copy reachable over the internal network, so only
        // a replicated drive requires a local copy.
        if !served_drives.contains(drive) && !node.implements(drive) {
            return Some(format!("{} does not implement drive {drive}", node.name));
        }
        if !served_drives.contains(drive) {
            match state.drive_state(&node.name, drive) {
                DriveHealthState::Failed => {
                    return Some(format!("drive {drive} has failed on {}", node.name));
                }
                // A paused drive keeps the instances already on it (they are not rescheduled) but
                // takes nothing new: `check_placement` makes the same exception.
                DriveHealthState::Paused if !already_here(state, desired, &node.name) => {
                    return Some(format!("drive {drive} is paused on {}", node.name));
                }
                _ => {}
            }
        }
    }
    // Implementing a replicated drive says the node has the directory, not this volume's data.
    // Require a copy at the volume's current generation: a node that never received it (empty
    // mount) or is behind would make `run::volume_requests` promote that copy to primary and
    // the sync would push it over the good ones. The primary always clears the bar. See
    // `holds_usable_copy` for the one case a behind copy counts.
    for volume in &desired.volumes {
        if served_drives.contains(&volume.drive) {
            continue;
        }
        // No record yet means the volume is about to be created wherever this
        // lands (`run::volume_requests`), so there is nothing to disagree with.
        let Some(record) = state.volumes.get(volume) else {
            continue;
        };
        if !holds_usable_copy(state, volume, record, &node.name) {
            return Some(format!(
                "{} holds no current copy of volume {volume}",
                node.name
            ));
        }
    }
    if let Some(net) = &desired.egress_network {
        // A nat network declares no per-node interface, so it never narrows candidates.
        if !everywhere_networks.contains(net) && !node.implements_egress_network(net) {
            return Some(format!(
                "{} does not implement egress network {net}",
                node.name
            ));
        }
    }
    for net in &desired.networks {
        if !everywhere_networks.contains(net) && !node.implements_network(net) {
            return Some(format!("{} does not implement network {net}", node.name));
        }
    }
    for (net, proto, port) in &desired.bound_ports {
        if !node.opens_port(net, *proto, *port) {
            return Some(format!(
                "{} does not have {port}/{proto:?} open on network {net}",
                node.name
            ));
        }
    }
    if let Some(missing) = gpu_shortfall(node, &desired.gpu_needs) {
        // An explicit pin overrides what the node reported, so failed or missing detection can be
        // forced past (`candidates` logs the warning).
        if !is_explicitly_pinned(node, desired, constraints) {
            return Some(format!("{} {missing}", node.name));
        }
    }
    for constraint in constraints {
        if !constraint.matches(node) {
            return Some(format!(
                "{} fails constraint {} {} {}",
                node.name,
                constraint.key,
                if constraint.equal { "==" } else { "!=" },
                constraint.value
            ));
        }
    }
    None
}

/// An instance that could not be placed anywhere, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unplaceable {
    pub instance: InstanceId,
    pub reason: String,
}

/// What a pass decided: placements/removals to submit plus what could not be placed (which
/// never aborts the rest of the batch).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlaceOutcome {
    pub decisions: Vec<Decision>,
    pub unplaceable: Vec<Unplaceable>,
}

/// Nodes that could run this instance, with the reasons the others could not.
///
/// Deliberately does not prefer the node holding a replicated volume's primary: moving the
/// primary to the instance costs one raft entry and no downtime (`run::volume_requests`),
/// while dragging a healthy service to the primary does not. Placement only refuses nodes
/// whose copy is not current, which keeps that promotion safe.
/// A desired item's eligible nodes, and the rejection reason for each node
/// that was ruled out.
type Candidates<'a> = (Vec<&'a NodeState>, Vec<String>);

pub fn candidates<'a>(
    state: &'a ClusterState,
    desired: &Desired,
    served_drives: &BTreeSet<String>,
    everywhere_networks: &BTreeSet<String>,
) -> Result<Candidates<'a>> {
    let constraints: Vec<Constraint> = desired
        .constraints
        .iter()
        .map(|raw| Constraint::parse(raw))
        .collect::<Result<_>>()?;

    let mut eligible = Vec::new();
    let mut rejected = Vec::new();
    for node in state.nodes.values() {
        match rejection(
            state,
            node,
            desired,
            &constraints,
            served_drives,
            everywhere_networks,
        ) {
            None => {
                if let Some(missing) = gpu_shortfall(node, &desired.gpu_needs) {
                    warn_pinned_without_gpu(desired, node, &missing);
                }
                eligible.push(node)
            }
            Some(reason) => rejected.push(reason),
        }
    }

    Ok((eligible, rejected))
}

/// Decide where everything goes. Validly placed instances stay put (reshuffling means
/// needless downtime and volume transfers; moves are the operator's call). An instance with
/// no eligible node lands in `unplaceable` without aborting the pass.
pub fn place(
    state: &ClusterState,
    desired: &[Desired],
    served_drives: &BTreeSet<String>,
    everywhere_networks: &BTreeSet<String>,
) -> PlaceOutcome {
    let mut decisions = Vec::new();
    let mut unplaceable = Vec::new();
    let mut wanted: BTreeSet<InstanceId> = BTreeSet::new();
    // Where this pass put each instance, so `near` counts see decisions not yet in `state`.
    let mut pass_node: BTreeMap<InstanceId, String> = BTreeMap::new();
    let mut load: BTreeMap<String, usize> = state
        .nodes
        .keys()
        .map(|name| (name.clone(), state.assignments_on(name).count()))
        .collect();

    // Each item's candidate nodes, computed once and reused by every pass below.
    let per_item: Vec<std::result::Result<Candidates, String>> = desired
        .iter()
        .map(|item| {
            candidates(state, item, served_drives, everywhere_networks).map_err(|e| e.to_string())
        })
        .collect();

    // A co-located group (shared proxied hostname or `x-clouduler.colocate`) can only land on
    // a node every member can run on; otherwise the first member placed would anchor the group
    // using only its own requirements and leave a stricter sibling permanently unplaceable.
    let mut group_eligible: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (item, result) in desired.iter().zip(&per_item) {
        let Ok((eligible, _)) = result else { continue };
        let names: BTreeSet<&str> = eligible.iter().map(|n| n.name.as_str()).collect();
        for key in item.anchor_keys() {
            group_eligible
                .entry(key)
                .and_modify(|set| set.retain(|n| names.contains(n)))
                .or_insert_with(|| names.clone());
        }
    }

    // Anchor each proxied hostname / colocate group to the node that already validly hosts it,
    // seeded from existing assignments before new decisions so a running cluster stays put.
    // Valid means valid for every group member.
    let mut host_node: BTreeMap<&str, &str> = BTreeMap::new();
    for (item, result) in desired.iter().zip(&per_item) {
        let Some(current) = state.assignments.get(&item.id) else {
            continue;
        };
        let Ok((eligible, _)) = result else { continue };
        let validly_placed = eligible.iter().any(|n| n.name == current.node)
            && item.anchor_keys().all(|key| match group_eligible.get(key) {
                Some(set) => set.contains(current.node.as_str()),
                None => true,
            });
        if validly_placed {
            for key in item.anchor_keys() {
                host_node.entry(key).or_insert(&current.node);
            }
        }
    }

    for (item, result) in desired.iter().zip(per_item) {
        let (eligible, rejected) = match result {
            Ok(v) => v,
            Err(e) => {
                wanted.insert(item.id.clone());
                unplaceable.push(Unplaceable {
                    instance: item.id.clone(),
                    reason: e,
                });
                continue;
            }
        };

        if item.global {
            // One copy per eligible node. A node keeps the id it has (ids by list position would shift
            // when a node drops out or rejoins and recreate healthy containers); a node with none gets
            // the lowest unheld index.
            let existing: BTreeMap<u32, &str> = state
                .assignments
                .iter()
                .filter(|(id, _)| id.stack == item.id.stack && id.service == item.id.service)
                .map(|(id, a)| (id.index, a.node.as_str()))
                .collect();
            let mut taken: BTreeSet<u32> = existing.keys().copied().collect();
            let mut kept: BTreeMap<&str, u32> = BTreeMap::new();
            for (index, node) in &existing {
                // Lowest index first, so a node somehow holding two copies
                // keeps one and the other falls out of `wanted`.
                if eligible.iter().any(|n| n.name == *node) {
                    kept.entry(node).or_insert(*index);
                }
            }
            for node in &eligible {
                let index = match kept.get(node.name.as_str()) {
                    Some(index) => *index,
                    None => {
                        let index = (0u32..).find(|i| !taken.contains(i)).unwrap_or(u32::MAX);
                        taken.insert(index);
                        index
                    }
                };
                let id = InstanceId::new(&item.id.stack, &item.id.service, index);
                wanted.insert(id.clone());
                if state.assignments.get(&id).map(|a| a.node.as_str()) != Some(&node.name) {
                    pass_node.insert(id.clone(), node.name.clone());
                    decisions.push(Decision::Place {
                        instance: id,
                        node: node.name.clone(),
                    });
                }
            }
            continue;
        }

        wanted.insert(item.id.clone());

        // An instance sharing an anchor key with an anchored instance can only go where the key
        // lands. Keys anchored to different nodes leave nothing eligible: a conflict for the
        // operator, not a guess. With no anchor yet, narrow to `group_eligible` so the first member
        // processed only proposes a node every sibling can use.
        let anchors: BTreeSet<&str> = item
            .anchor_keys()
            .filter_map(|k| host_node.get(k))
            .copied()
            .collect();
        let eligible: Vec<&NodeState> = if !anchors.is_empty() {
            let mut it = anchors.iter();
            match (it.next(), it.next()) {
                (Some(&anchor), None) => {
                    eligible.into_iter().filter(|n| n.name == anchor).collect()
                }
                _ => Vec::new(),
            }
        } else {
            let mut names: Option<BTreeSet<&str>> = None;
            for key in item.anchor_keys() {
                if let Some(group) = group_eligible.get(key) {
                    if !group.is_empty() {
                        names = Some(match names {
                            None => group.clone(),
                            Some(existing) => {
                                let inter: BTreeSet<&str> =
                                    existing.intersection(group).copied().collect();
                                if inter.is_empty() {
                                    existing
                                } else {
                                    inter
                                }
                            }
                        });
                    }
                }
            }
            match names {
                Some(names) if !names.is_empty() => eligible
                    .into_iter()
                    .filter(|n| names.contains(n.name.as_str()))
                    .collect(),
                _ => eligible,
            }
        };

        // Leave a valid existing placement alone.
        if let Some(current) = state.assignments.get(&item.id) {
            if eligible.iter().any(|n| n.name == current.node) {
                for key in item.anchor_keys() {
                    host_node.entry(key).or_insert(&current.node);
                }
                continue;
            }
        }

        let users_on = |node: &str| -> usize {
            if item.near.is_empty() {
                return 0;
            }
            let near =
                |id: &InstanceId| item.near.contains(&(id.stack.clone(), id.service.clone()));
            let from_state = state
                .assignments
                .iter()
                .filter(|(id, a)| {
                    near(id) && pass_node.get(*id).map_or(a.node == node, |n| n == node)
                })
                .count();
            let new_in_pass = pass_node
                .iter()
                .filter(|(id, n)| {
                    n.as_str() == node && near(id) && !state.assignments.contains_key(*id)
                })
                .count();
            from_state + new_in_pass
        };
        // An instance already pinned to an image digest (a move or failover)
        // prefers a node that holds those bits, so it still starts when the
        // registry is down. Only pinned instances: ranking every instance by
        // who happens to hold the tag would pile replicas onto one node.
        let pinned_digest = state
            .assignments
            .get(&item.id)
            .and_then(|a| a.image_digest.as_deref());
        // Freshest copy of the instance's replicated volumes first (matters when a failed
        // drive left only behind copies; otherwise every eligible copy is current and ties).
        let freshness = |node: &str| -> u64 {
            item.volumes
                .iter()
                .filter(|v| !served_drives.contains(&v.drive))
                .filter_map(|v| state.volumes.get(v))
                .map(|r| r.replicas.get(node).copied().unwrap_or(0))
                .sum()
        };
        let target = eligible.iter().min_by_key(|&node| {
            (
                node.last_resort,
                std::cmp::Reverse(users_on(&node.name)),
                std::cmp::Reverse(freshness(&node.name)),
                pinned_digest.is_some_and(|d| !node.holds_image(&item.image, Some(d))),
                load.get(&node.name).copied().unwrap_or(0),
                &node.name,
            )
        });

        let Some(target) = target else {
            let keys: Vec<&str> = item.anchor_keys().collect();
            unplaceable.push(Unplaceable {
                instance: item.id.clone(),
                reason: if !anchors.is_empty() {
                    format!(
                        "must share a node with {} already placed on {}",
                        keys.join(", "),
                        anchors.into_iter().collect::<Vec<_>>().join(", ")
                    )
                } else if rejected.is_empty() {
                    "no nodes in the cluster".to_string()
                } else {
                    rejected.join("; ")
                },
            });
            continue;
        };

        *load.entry(target.name.clone()).or_insert(0) += 1;
        pass_node.insert(item.id.clone(), target.name.clone());
        for key in item.anchor_keys() {
            host_node.entry(key).or_insert(&target.name);
        }
        decisions.push(Decision::Place {
            instance: item.id.clone(),
            node: target.name.clone(),
        });
    }

    // Anything assigned but no longer wanted is removed. Emergency mode leaves other stacks out of
    // `desired` without wanting them gone: an Unassign would drop each one's image pin (and its
    // update record), so they would come back unpinned once emergency mode ends.
    for instance in state.assignments.keys() {
        if !wanted.contains(instance) && state.emergency_allows(&instance.stack) {
            decisions.push(Decision::Remove {
                instance: instance.clone(),
            });
        }
    }

    PlaceOutcome {
        decisions,
        unplaceable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cl_raft::ids::VolumeId;
    use cl_raft::state::{Availability, Request};
    use std::path::PathBuf;

    fn node(name: &str, role: Role, drives: &[&str]) -> NodeState {
        let mut node = NodeState::new(
            name,
            uuid::Uuid::new_v4(),
            role,
            "10.10.0.1:7373".parse().expect("addr"),
        );
        node.drives = drives
            .iter()
            .map(|d| (d.to_string(), PathBuf::from(format!("/srv/{d}"))))
            .collect();
        node
    }

    fn labelled(name: &str, labels: &[(&str, &str)]) -> NodeState {
        let mut node = node(name, Role::Worker, &[]);
        node.labels = labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        node
    }

    fn constraint(raw: &str) -> Constraint {
        Constraint::parse(raw).expect("parses")
    }

    fn no_served() -> BTreeSet<String> {
        BTreeSet::new()
    }

    fn no_everywhere() -> BTreeSet<String> {
        BTreeSet::new()
    }

    #[test]
    fn a_label_constraint_matches_the_nodes_carrying_it() {
        let fast = labelled("n1", &[("fast", "true")]);
        let slow = labelled("n2", &[]);
        let c = constraint("node.labels.fast == true");
        assert!(c.matches(&fast));
        assert!(!c.matches(&slow));
    }

    /// The trap: a node without the label has to *pass* the negative form.
    /// Treating an absent label as "no answer" would make `!=` exclude every
    /// node in the cluster, which is silently the opposite of what was asked.
    #[test]
    fn a_negated_label_constraint_includes_nodes_without_the_label() {
        let tagged = labelled("n1", &[("mail", "true")]);
        let untagged = labelled("n2", &[]);
        let c = constraint("node.labels.mail != true");
        assert!(!c.matches(&tagged));
        assert!(c.matches(&untagged));
    }

    #[test]
    fn a_label_with_a_different_value_does_not_match() {
        let node = labelled("n1", &[("tier", "cold")]);
        assert!(!constraint("node.labels.tier == hot").matches(&node));
        assert!(constraint("node.labels.tier == cold").matches(&node));
    }

    /// Dots are legal inside a label key, so only the first three segments are
    /// the prefix.
    #[test]
    fn a_dotted_label_key_is_matched_whole() {
        let node = labelled("n1", &[("storage.kind", "nvme")]);
        assert!(constraint("node.labels.storage.kind == nvme").matches(&node));
    }

    /// A key that is not a label and not one of the built-ins still matches
    /// nothing, rather than being read as an empty label.
    #[test]
    fn an_unknown_non_label_key_still_matches_nothing() {
        let node = labelled("n1", &[]);
        assert!(!constraint("node.platform.os == linux").matches(&node));
        assert!(!constraint("node.platform.os != linux").matches(&node));
    }

    fn cluster() -> ClusterState {
        let mut state = ClusterState::default();
        state.apply(&Request::UpsertNode(node(
            "n1",
            Role::Manager,
            &["fast", "bulk"],
        )));
        state.apply(&Request::UpsertNode(node("n2", Role::Manager, &["fast"])));
        state.apply(&Request::UpsertNode(node("n3", Role::Worker, &[])));
        state
    }

    fn gpu_node(name: &str, nvidia: usize, runtime: bool, devs: &[&str]) -> NodeState {
        let mut n = node(name, Role::Worker, &[]);
        n.gpus.nvidia = (0..nvidia)
            .map(|i| cl_raft::state::NvidiaGpu {
                index: i as u32,
                uuid: format!("GPU-{name}-{i}"),
                name: "RTX".into(),
            })
            .collect();
        n.gpus.nvidia_runtime = runtime;
        n.gpus.dev_paths = devs.iter().map(|d| d.to_string()).collect();
        n
    }

    fn wants_nvidia(count: usize, ids: &[&str]) -> Desired {
        let mut item = desired("ml", 0);
        item.gpu_needs.nvidia.push(crate::plan::NvidiaNeed {
            count,
            device_ids: ids.iter().map(|s| s.to_string()).collect(),
        });
        item
    }

    fn eligible_names(state: &ClusterState, item: &Desired) -> Vec<String> {
        let (eligible, _) =
            candidates(state, item, &no_served(), &no_everywhere()).expect("candidates");
        eligible.iter().map(|n| n.name.clone()).collect()
    }

    fn rejections(state: &ClusterState, item: &Desired) -> Vec<String> {
        candidates(state, item, &no_served(), &no_everywhere())
            .expect("candidates")
            .1
    }

    #[test]
    fn an_nvidia_request_needs_enough_gpus_and_the_runtime() {
        let mut state = ClusterState::default();
        state.apply(&Request::UpsertNode(gpu_node("none", 0, true, &[])));
        state.apply(&Request::UpsertNode(gpu_node("noruntime", 2, false, &[])));
        state.apply(&Request::UpsertNode(gpu_node("one", 1, true, &[])));
        state.apply(&Request::UpsertNode(gpu_node("two", 2, true, &[])));

        assert_eq!(
            eligible_names(&state, &wants_nvidia(1, &[])),
            ["one", "two"]
        );
        assert_eq!(eligible_names(&state, &wants_nvidia(2, &[])), ["two"]);
        assert!(eligible_names(&state, &wants_nvidia(3, &[])).is_empty());

        let why = rejections(&state, &wants_nvidia(2, &[]));
        assert!(
            why.contains(&"none has no NVIDIA GPU".to_string()),
            "{why:?}"
        );
        assert!(
            why.iter()
                .any(|r| r.starts_with("noruntime has no NVIDIA container toolkit")),
            "{why:?}"
        );
        assert!(
            why.contains(&"one has 1 NVIDIA GPU(s), the service needs 2".to_string()),
            "{why:?}"
        );
    }

    #[test]
    fn the_toolkit_hook_counts_without_a_registered_runtime() {
        let mut state = ClusterState::default();
        let mut hooked = gpu_node("hooked", 1, false, &[]);
        hooked.gpus.nvidia_hook = Some("/usr/bin/nvidia-container-runtime-hook".into());
        state.apply(&Request::UpsertNode(hooked));
        state.apply(&Request::UpsertNode(gpu_node("bare", 1, false, &[])));
        assert_eq!(eligible_names(&state, &wants_nvidia(1, &[])), ["hooked"]);
    }

    #[test]
    fn named_gpu_ids_must_exist_on_the_node() {
        let mut state = ClusterState::default();
        state.apply(&Request::UpsertNode(gpu_node("a", 1, true, &[])));
        state.apply(&Request::UpsertNode(gpu_node("b", 2, true, &[])));
        assert_eq!(eligible_names(&state, &wants_nvidia(1, &["1"])), ["b"]);
        assert_eq!(
            eligible_names(&state, &wants_nvidia(1, &["GPU-a-0"])),
            ["a"]
        );
    }

    #[test]
    fn host_devices_must_exist_on_the_node() {
        let mut state = ClusterState::default();
        state.apply(&Request::UpsertNode(gpu_node(
            "igpu",
            0,
            false,
            &["/dev/dri", "/dev/dri/renderD128"],
        )));
        state.apply(&Request::UpsertNode(gpu_node("plain", 0, false, &[])));
        let mut item = desired("jellyfin", 0);
        item.gpu_needs.devices = ["/dev/dri".to_string()].into();
        assert_eq!(eligible_names(&state, &item), ["igpu"]);
        assert_eq!(
            rejections(&state, &item),
            ["plain has no host device /dev/dri"]
        );
    }

    #[test]
    fn a_node_that_never_reported_has_no_gpus_unless_pinned_to() {
        let mut state = ClusterState::default();
        // `cluster()` nodes use the default, unreported `gpus`.
        state.apply(&Request::UpsertNode(node("old", Role::Worker, &[])));
        state.apply(&Request::UpsertNode(gpu_node("new", 1, true, &[])));
        let item = wants_nvidia(1, &[]);
        assert_eq!(eligible_names(&state, &item), ["new"]);

        let mut pinned = item.clone();
        pinned.pinned_node = Some("old".into());
        assert_eq!(eligible_names(&state, &pinned), ["old"]);

        let mut by_constraint = item.clone();
        by_constraint.constraints = vec!["node.hostname==old".into()];
        assert_eq!(eligible_names(&state, &by_constraint), ["old"]);

        // A negated or unrelated constraint is not a pin.
        let mut not_pin = item;
        not_pin.constraints = vec!["node.hostname!=new".into()];
        assert!(eligible_names(&state, &not_pin).is_empty());
    }

    #[test]
    fn a_service_without_gpu_needs_ignores_what_nodes_report() {
        let state = cluster();
        assert_eq!(eligible_names(&state, &desired("web", 0)).len(), 3);
    }

    fn desired(service: &str, index: u32) -> Desired {
        Desired {
            id: InstanceId::new("site", service, index),
            image: "nginx".into(),
            drives: BTreeSet::new(),
            volumes: BTreeSet::new(),
            constraints: Vec::new(),
            pinned_node: None,
            global: false,
            egress_network: None,
            networks: BTreeSet::new(),
            bound_ports: BTreeSet::new(),
            colocate_key: None,
            memory_bytes: None,
            gpu_needs: Default::default(),
            near: BTreeSet::new(),
        }
    }

    fn placed(decisions: &[Decision], service: &str, index: u32) -> Option<String> {
        decisions.iter().find_map(|d| match d {
            Decision::Place { instance, node }
                if instance.service == service && instance.index == index =>
            {
                Some(node.clone())
            }
            _ => None,
        })
    }

    #[test]
    fn constraints_parse_both_operators() {
        let c = Constraint::parse("node.role == manager").expect("parse");
        assert_eq!(c.key, "node.role");
        assert!(c.equal);
        assert_eq!(c.value, "manager");

        let c = Constraint::parse("node.hostname != n3").expect("parse");
        assert!(!c.equal);

        assert!(Constraint::parse("node.role manager").is_err());
        assert!(Constraint::parse("== manager").is_err());
    }

    #[test]
    fn drives_narrow_the_candidates() {
        let state = cluster();
        let mut item = desired("db", 0);
        item.drives = ["bulk".to_string()].into();

        let (eligible, rejected) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].name, "n1");
        assert!(rejected
            .iter()
            .any(|r| r.contains("n2 does not implement drive bulk")));
    }

    /// `fast/data`, primary n1, with n2 holding a synced replica.
    fn with_replicated_volume(replicated_to: Option<&str>) -> (ClusterState, Desired) {
        let mut state = cluster();
        let id = VolumeId::new("fast", "data");
        state.apply(&Request::UpsertVolume {
            id: id.clone(),
            primary: "n1".into(),
        });
        if let Some(node) = replicated_to {
            state.apply(&Request::SetVolumeReplica {
                id: id.clone(),
                node: node.into(),
                generation: 1,
            });
        }

        let mut item = desired("db", 0);
        item.drives = ["fast".to_string()].into();
        item.volumes = [id].into();
        (state, item)
    }

    /// A node whose copy is current can run the instance: the primary follows
    /// it afterwards (`run::volume_requests`), which is far cheaper than
    /// stopping a healthy service to move it onto the primary instead.
    #[test]
    fn a_node_holding_a_current_copy_is_a_candidate() {
        let (state, item) = with_replicated_volume(Some("n2"));

        let (eligible, _) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(
            eligible.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            ["n1", "n2"]
        );
    }

    /// And a healthy placement on such a node is left alone rather than
    /// dragged back onto the primary — moving the primary is the cheap half
    /// of restoring the invariant, moving the container is not.
    #[test]
    fn an_instance_running_off_its_primary_is_not_moved_back() {
        let (mut state, item) = with_replicated_volume(Some("n2"));
        state.apply(&Request::Assign {
            instance: InstanceId::new("site", "db", 0),
            node: "n2".into(),
            drives: ["fast".to_string()].into(),
        });

        let outcome = place(&state, &[item], &no_served(), &no_everywhere());
        assert_eq!(
            placed(&outcome.decisions, "db", 0),
            None,
            "should stay on n2"
        );
    }

    /// Running on a node that never received a copy is not failover: the
    /// volume comes up empty, and that empty copy then becomes the primary and
    /// is synced over everyone else's.
    #[test]
    fn a_node_holding_no_copy_is_never_a_candidate() {
        let (mut state, item) = with_replicated_volume(None);
        state.unreachable.insert("n1".into());

        let (eligible, rejected) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert!(
            eligible.is_empty(),
            "eligible: {:?}",
            eligible.iter().map(|n| &n.name).collect::<Vec<_>>()
        );
        assert!(
            rejected
                .iter()
                .any(|r| r.contains("n2 holds no current copy of volume fast/data")),
            "rejected: {rejected:?}"
        );
    }

    /// A copy that has fallen behind is no better than no copy: it is missing
    /// every write since the last handover, and promoting it would sync those
    /// away everywhere else.
    #[test]
    fn a_node_whose_copy_is_behind_is_never_a_candidate() {
        let (mut state, item) = with_replicated_volume(Some("n2"));
        // A handover bumps the generation; n2 has not caught up with it yet.
        state.apply(&Request::TouchVolume {
            id: VolumeId::new("fast", "data"),
            primary: "n1".into(),
        });

        let (eligible, rejected) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(
            eligible.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            ["n1"]
        );
        assert!(
            rejected
                .iter()
                .any(|r| r.contains("n2 holds no current copy of volume fast/data")),
            "rejected: {rejected:?}"
        );
    }

    /// The primary died right after taking over, before its first sync
    /// reached anyone: the replica is behind, but it is the best copy left, and
    /// refusing it would keep the service down until the primary is back.
    #[test]
    fn the_freshest_reachable_copy_takes_over_when_the_current_one_is_unreachable() {
        let (mut state, item) = with_replicated_volume(Some("n2"));
        state.apply(&Request::TouchVolume {
            id: VolumeId::new("fast", "data"),
            primary: "n1".into(),
        });
        state.unreachable.insert("n1".into());

        let (eligible, _) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(
            eligible.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            ["n2"]
        );
    }

    /// Only the freshest of the reachable copies: promoting an older one would
    /// sync the newer one's writes away.
    #[test]
    fn an_older_copy_does_not_take_over_from_a_fresher_reachable_one() {
        let (mut state, item) = with_replicated_volume(Some("n2"));
        let id = VolumeId::new("fast", "data");
        state.apply(&Request::TouchVolume {
            id: id.clone(),
            primary: "n1".into(),
        });
        state.apply(&Request::TouchVolume {
            id: id.clone(),
            primary: "n1".into(),
        });
        state.apply(&Request::SetVolumeReplica {
            id,
            node: "n3".into(),
            generation: 2,
        });
        state.unreachable.insert("n1".into());

        let (eligible, _) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert!(
            eligible.iter().all(|n| n.name != "n2"),
            "n2 holds generation 1, n3 holds 2"
        );
    }

    fn names(eligible: &[&NodeState]) -> Vec<String> {
        eligible.iter().map(|n| n.name.clone()).collect()
    }

    /// The primary's drive died: its copy is current but unusable, so the replica that
    /// is behind (the primary took over right before dying) is the best copy left.
    #[test]
    fn a_behind_replica_is_accepted_when_only_the_failed_drive_holds_the_current_copy() {
        let (mut state, item) = with_replicated_volume(Some("n2"));
        state.apply(&Request::TouchVolume {
            id: VolumeId::new("fast", "data"),
            primary: "n1".into(),
        });
        state.apply(&Request::SetDriveFailed {
            node: "n1".into(),
            drive: "fast".into(),
            failed: true,
            reason: "io error".into(),
        });

        let (eligible, rejected) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(names(&eligible), ["n2"]);
        assert!(
            rejected
                .iter()
                .any(|r| r.contains("drive fast has failed on n1")),
            "rejected: {rejected:?}"
        );
    }

    /// A paused drive takes no new placement, but the instance already on it stays eligible
    /// (so it is not rescheduled) and its copy still counts as a usable one.
    #[test]
    fn a_paused_drive_rejects_new_placements_but_keeps_its_instance() {
        let (mut state, item) = with_replicated_volume(Some("n2"));
        state.apply(&Request::SetDriveHealth {
            node: "n1".into(),
            drive: "fast".into(),
            state: DriveHealthState::Paused,
            reason: "slow".into(),
            since: 1,
        });

        let (eligible, rejected) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(names(&eligible), ["n2"]);
        assert!(
            rejected
                .iter()
                .any(|r| r.contains("drive fast is paused on n1")),
            "rejected: {rejected:?}"
        );

        // Assigned before the pause, the instance stays.
        let health = |state: &mut ClusterState, s: DriveHealthState| {
            state.apply(&Request::SetDriveHealth {
                node: "n1".into(),
                drive: "fast".into(),
                state: s,
                reason: String::new(),
                since: 2,
            });
        };
        health(&mut state, DriveHealthState::Healthy);
        let placed = state.apply(&Request::Assign {
            instance: item.id.clone(),
            node: "n1".into(),
            drives: ["fast".to_string()].into(),
        });
        assert!(placed.is_ok(), "{:?}", placed.error);
        health(&mut state, DriveHealthState::Paused);
        let (eligible, _) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(names(&eligible), ["n1", "n2"]);
    }

    /// With several healthy replicas the freshest wins and the older ones stay out.
    #[test]
    fn the_freshest_replica_wins_when_the_primarys_drive_failed() {
        let (mut state, item) = with_replicated_volume(Some("n2"));
        state.apply(&Request::UpsertNode(node("n3", Role::Worker, &["fast"])));
        let id = VolumeId::new("fast", "data");
        for _ in 0..2 {
            state.apply(&Request::TouchVolume {
                id: id.clone(),
                primary: "n1".into(),
            });
        }
        state.apply(&Request::SetVolumeReplica {
            id,
            node: "n3".into(),
            generation: 2,
        });
        state.apply(&Request::SetDriveFailed {
            node: "n1".into(),
            drive: "fast".into(),
            failed: true,
            reason: "io error".into(),
        });

        let (eligible, _) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(names(&eligible), ["n3"]);
    }

    /// A failed-drive node is not a "reachable current copy": it must not block a
    /// healthy node from taking over, while a failure on another drive changes nothing.
    #[test]
    fn a_failed_drive_does_not_block_failover_but_another_drive_does_not_matter() {
        let (mut state, item) = with_replicated_volume(Some("n2"));
        state.apply(&Request::TouchVolume {
            id: VolumeId::new("fast", "data"),
            primary: "n1".into(),
        });
        state.apply(&Request::SetDriveFailed {
            node: "n1".into(),
            drive: "other".into(),
            failed: true,
            reason: "io error".into(),
        });
        let (eligible, _) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(
            names(&eligible),
            ["n1"],
            "n1 still holds the only current copy"
        );

        state.apply(&Request::SetDriveFailed {
            node: "n1".into(),
            drive: "fast".into(),
            failed: true,
            reason: "io error".into(),
        });
        let (eligible, _) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(names(&eligible), ["n2"]);
    }

    /// A served drive's volumes have one copy the whole cluster reaches over
    /// the network, so its primary says where the data is served from, not
    /// where the instance has to run.
    #[test]
    fn a_served_volumes_primary_does_not_narrow_placement() {
        let (state, item) = with_replicated_volume(None);

        let served = ["fast".to_string()].into();
        let (eligible, _) =
            candidates(&state, &item, &served, &no_everywhere()).expect("candidates");
        assert!(
            eligible.iter().any(|n| n.name == "n2"),
            "n2 should still be eligible"
        );
    }

    /// A served drive has one authoritative copy any node can reach over the
    /// internal network, so a node that never declared it locally is still
    /// eligible — unlike a replicated drive, which has no such fallback.
    #[test]
    fn a_served_drive_does_not_require_the_node_to_implement_it() {
        let state = cluster();
        let mut item = desired("db", 0);
        item.drives = ["bulk".to_string()].into();
        let served = ["bulk".to_string()].into();

        let (eligible, _) =
            candidates(&state, &item, &served, &no_everywhere()).expect("candidates");
        let names: BTreeSet<_> = eligible.iter().map(|n| n.name.clone()).collect();
        assert_eq!(
            names,
            ["n1".to_string(), "n2".to_string(), "n3".to_string()].into()
        );
    }

    #[test]
    fn networks_narrow_the_candidates() {
        let mut state = cluster();
        state.nodes.get_mut("n1").unwrap().networks = ["wan".to_string()].into();
        let mut item = desired("db", 0);
        item.networks = ["wan".to_string()].into();

        let (eligible, rejected) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].name, "n1");
        assert!(rejected
            .iter()
            .any(|r| r.contains("n2 does not implement network wan")));
    }

    /// A nat network takes no per-node config at all, so it never narrows
    /// candidates the way an ordinary network (or an egress/wireguard
    /// interface) does: every node implements it identically.
    #[test]
    fn a_nat_network_does_not_narrow_the_candidates() {
        let state = cluster();
        let mut item = desired("db", 0);
        item.networks = ["home".to_string()].into();
        item.egress_network = Some("home".to_string());
        let everywhere = ["home".to_string()].into();

        let (eligible, _) =
            candidates(&state, &item, &no_served(), &everywhere).expect("candidates");
        let names: BTreeSet<_> = eligible.iter().map(|n| n.name.clone()).collect();
        assert_eq!(
            names,
            ["n1".to_string(), "n2".to_string(), "n3".to_string()].into()
        );
    }

    #[test]
    fn bound_ports_narrow_the_candidates() {
        let mut state = cluster();
        state.nodes.get_mut("n1").unwrap().open_ports = [(
            "wan".to_string(),
            [(cl_raft::state::PortProtocol::Tcp, 25)].into(),
        )]
        .into();
        let mut item = desired("mail", 0);
        item.bound_ports = [("wan".to_string(), cl_raft::state::PortProtocol::Tcp, 25)].into();

        let (eligible, rejected) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].name, "n1");
        assert!(rejected
            .iter()
            .any(|r| r.contains("n2 does not have 25/Tcp open on network wan")));
    }

    #[test]
    fn open_all_ports_pass_any_bound_port_on_that_network() {
        let mut state = cluster();
        state.nodes.get_mut("n1").unwrap().open_all_ports = ["wan".to_string()].into();
        let mut item = desired("mail", 0);
        item.bound_ports = [
            ("wan".to_string(), cl_raft::state::PortProtocol::Tcp, 25),
            ("wan".to_string(), cl_raft::state::PortProtocol::Udp, 53),
        ]
        .into();

        let (eligible, rejected) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].name, "n1");
        assert!(rejected
            .iter()
            .any(|r| r.contains("n2 does not have 25/Tcp open on network wan")));

        // Only on the network that declared it.
        item.bound_ports = [("other".to_string(), cl_raft::state::PortProtocol::Tcp, 25)].into();
        let (eligible, _) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert!(eligible.iter().all(|n| n.name != "n1"));
    }

    #[test]
    fn role_constraints_are_honoured() {
        let state = cluster();
        let mut item = desired("web", 0);
        item.constraints = vec!["node.role == worker".into()];

        let (eligible, _) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].name, "n3");
    }

    #[test]
    fn an_unknown_constraint_key_matches_nothing() {
        let state = cluster();
        let mut item = desired("web", 0);
        item.constraints = vec!["node.labels.zone == eu".into()];

        let (eligible, _) =
            candidates(&state, &item, &no_served(), &no_everywhere()).expect("candidates");
        assert!(eligible.is_empty());
    }

    /// A served drive must not pin every replica to the node that happens to
    /// serve it - any node can reach it over the internal network, so
    /// replicas spread across the cluster exactly like a driveless service.
    #[test]
    fn served_drive_replicas_spread_across_nodes_not_onto_the_server() {
        let state = cluster();
        let served = ["fast".to_string()].into();
        let mut items: Vec<_> = (0..3).map(|i| desired("db", i)).collect();
        for item in &mut items {
            item.drives = ["fast".to_string()].into();
        }

        let decisions = place(&state, &items, &served, &no_everywhere()).decisions;
        let nodes: BTreeSet<_> = decisions
            .iter()
            .filter_map(|d| match d {
                Decision::Place { node, .. } => Some(node.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            nodes.len(),
            3,
            "three replicas of a served-drive service should still land on three different nodes, not just n1 (the drive's server)"
        );
    }

    #[test]
    fn a_pin_overrides_the_spread() {
        let state = cluster();
        let mut item = desired("web", 0);
        item.pinned_node = Some("n3".into());

        let decisions = place(&state, &[item], &no_served(), &no_everywhere()).decisions;
        assert_eq!(placed(&decisions, "web", 0).as_deref(), Some("n3"));
    }

    #[test]
    fn replicas_spread_across_nodes() {
        let state = cluster();
        let items: Vec<_> = (0..3).map(|i| desired("web", i)).collect();
        let decisions = place(&state, &items, &no_served(), &no_everywhere()).decisions;

        let nodes: BTreeSet<_> = decisions
            .iter()
            .filter_map(|d| match d {
                Decision::Place { node, .. } => Some(node.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(nodes.len(), 3, "three replicas should land on three nodes");
    }

    #[test]
    fn existing_placements_are_left_alone() {
        let mut state = cluster();
        state.apply(&Request::Assign {
            instance: InstanceId::new("site", "web", 0),
            node: "n3".into(),
            drives: BTreeSet::new(),
        });

        // n3 is the emptiest node anyway, but the point is that no decision is
        // emitted at all for an instance that is already validly placed.
        let decisions =
            place(&state, &[desired("web", 0)], &no_served(), &no_everywhere()).decisions;
        assert!(decisions.is_empty());
    }

    #[test]
    fn a_drained_node_gives_its_instances_up() {
        let mut state = cluster();
        state.apply(&Request::Assign {
            instance: InstanceId::new("site", "web", 0),
            node: "n3".into(),
            drives: BTreeSet::new(),
        });
        state.apply(&Request::SetAvailability {
            node: "n3".into(),
            availability: Availability::Drain,
        });

        let decisions =
            place(&state, &[desired("web", 0)], &no_served(), &no_everywhere()).decisions;
        let target = placed(&decisions, "web", 0).expect("replacement node");
        assert_ne!(target, "n3");
    }

    fn drained_volume_instance() -> (ClusterState, BTreeSet<String>) {
        let mut state = cluster();
        let drives: BTreeSet<String> = ["fast".to_string()].into();
        state.apply(&Request::Assign {
            instance: InstanceId::new("site", "web", 0),
            node: "n3".into(),
            drives: BTreeSet::new(),
        });
        state.apply(&Request::SetAvailability {
            node: "n3".into(),
            availability: Availability::Drain,
        });
        (state, drives)
    }

    fn place_web(to: &str) -> Decision {
        Decision::Place {
            instance: InstanceId::new("site", "web", 0),
            node: to.into(),
        }
    }

    #[test]
    fn draining_an_instance_with_volumes_migrates_it_for_a_final_sync() {
        let (state, drives) = drained_volume_instance();
        let request = place_web("n1").into_request_for(&state, drives).unwrap();
        assert!(matches!(request, Request::BeginMigration { ref to, .. } if to == "n1"));
    }

    #[test]
    fn draining_an_instance_without_volumes_just_reassigns() {
        let (state, _) = drained_volume_instance();
        let request = place_web("n1")
            .into_request_for(&state, BTreeSet::new())
            .unwrap();
        assert!(matches!(request, Request::Assign { .. }));
    }

    #[test]
    fn an_unreachable_source_still_fails_over_with_assign() {
        let (mut state, drives) = drained_volume_instance();
        state.unreachable.insert("n3".into());
        let request = place_web("n1").into_request_for(&state, drives).unwrap();
        assert!(matches!(request, Request::Assign { .. }));
    }

    #[test]
    fn a_failed_source_drive_fails_over_with_assign_instead_of_migrating() {
        let (mut state, drives) = drained_volume_instance();
        state.apply(&Request::SetDriveFailed {
            node: "n3".into(),
            drive: "fast".into(),
            failed: true,
            reason: "read-only".into(),
        });
        let request = place_web("n1").into_request_for(&state, drives).unwrap();
        assert!(matches!(request, Request::Assign { .. }));
    }

    #[test]
    fn an_instance_already_migrating_is_left_alone() {
        let (mut state, drives) = drained_volume_instance();
        state.apply(&Request::BeginMigration {
            instance: InstanceId::new("site", "web", 0),
            to: "n2".into(),
            drives: drives.clone(),
        });
        assert!(place_web("n1").into_request_for(&state, drives).is_none());
    }

    #[test]
    fn an_unreachable_node_gives_its_instances_up() {
        let mut state = cluster();
        state.apply(&Request::Assign {
            instance: InstanceId::new("site", "web", 0),
            node: "n3".into(),
            drives: BTreeSet::new(),
        });
        state.apply(&Request::SetReachable {
            node: "n3".into(),
            reachable: false,
        });

        let decisions =
            place(&state, &[desired("web", 0)], &no_served(), &no_everywhere()).decisions;
        let target = placed(&decisions, "web", 0).expect("replacement node");
        assert_ne!(target, "n3");
    }

    #[test]
    fn a_recovered_node_becomes_a_candidate_again() {
        let mut state = cluster();
        state.apply(&Request::SetReachable {
            node: "n1".into(),
            reachable: false,
        });
        let (eligible, rejected) =
            candidates(&state, &desired("web", 0), &no_served(), &no_everywhere())
                .expect("candidates");
        assert!(!eligible.iter().any(|n| n.name == "n1"));
        assert!(rejected.iter().any(|r| r.contains("n1 is unreachable")));

        state.apply(&Request::SetReachable {
            node: "n1".into(),
            reachable: true,
        });
        let (eligible, _) = candidates(&state, &desired("web", 0), &no_served(), &no_everywhere())
            .expect("candidates");
        assert!(eligible.iter().any(|n| n.name == "n1"));
    }

    #[test]
    fn instances_no_longer_wanted_are_removed() {
        let mut state = cluster();
        state.apply(&Request::Assign {
            instance: InstanceId::new("site", "old", 0),
            node: "n1".into(),
            drives: BTreeSet::new(),
        });

        let decisions = place(&state, &[], &no_served(), &no_everywhere()).decisions;
        assert_eq!(
            decisions,
            vec![Decision::Remove {
                instance: InstanceId::new("site", "old", 0)
            }]
        );
    }

    #[test]
    fn global_services_land_on_every_eligible_node() {
        let state = cluster();
        let mut item = desired("agent", 0);
        item.global = true;

        let decisions = place(&state, &[item], &no_served(), &no_everywhere()).decisions;
        assert_eq!(decisions.len(), 3);
    }

    fn global_ids(state: &ClusterState) -> BTreeMap<String, u32> {
        state
            .assignments
            .values()
            .filter(|a| a.instance.service == "agent")
            .map(|a| (a.node.clone(), a.instance.index))
            .collect()
    }

    /// Run placement to a fixed point against `state`, applying each decision.
    fn settle(state: &mut ClusterState, item: &Desired) {
        let outcome = place(
            state,
            std::slice::from_ref(item),
            &no_served(),
            &no_everywhere(),
        );
        for decision in outcome.decisions {
            let request = decision.into_request(item.drives.clone());
            let response = state.apply(&request);
            assert!(response.error.is_none(), "{:?}", response.error);
        }
    }

    #[test]
    fn a_global_service_keeps_every_other_nodes_id_when_one_node_flaps() {
        let mut state = cluster();
        let mut item = desired("agent", 0);
        item.global = true;
        settle(&mut state, &item);
        let before = global_ids(&state);
        assert_eq!(before.len(), 3);
        let middle = before.iter().find(|(_, i)| **i == 1).unwrap().0.clone();

        // The node holding index 1 becomes ineligible.
        state.apply(&Request::SetAvailability {
            node: middle.clone(),
            availability: cl_raft::state::Availability::Drain,
        });
        settle(&mut state, &item);
        let during = global_ids(&state);
        assert!(!during.contains_key(&middle));
        for (node, index) in &before {
            if *node != middle {
                assert_eq!(during[node], *index, "{node} was renumbered");
            }
        }

        // And it returns: the others still keep their ids.
        state.apply(&Request::SetAvailability {
            node: middle.clone(),
            availability: cl_raft::state::Availability::Active,
        });
        settle(&mut state, &item);
        assert_eq!(global_ids(&state), before);
    }

    #[test]
    fn a_global_service_gives_a_new_node_the_lowest_unused_index() {
        let mut state = cluster();
        let mut item = desired("agent", 0);
        item.global = true;
        settle(&mut state, &item);
        state.apply(&Request::UpsertNode(node("n4", Role::Worker, &[])));
        settle(&mut state, &item);
        let ids = global_ids(&state);
        assert_eq!(ids.len(), 4);
        assert_eq!(ids["n4"], 3);
    }

    #[test]
    fn a_global_service_skips_nodes_missing_the_drive() {
        let state = cluster();
        let mut item = desired("agent", 0);
        item.global = true;
        item.drives = ["fast".to_string()].into();

        let decisions = place(&state, &[item], &no_served(), &no_everywhere()).decisions;
        assert_eq!(decisions.len(), 2, "only n1 and n2 implement fast");
    }

    #[test]
    fn a_last_resort_node_is_skipped_while_a_normal_node_is_eligible() {
        let mut state = cluster();
        let mut piosny = node("piosny", Role::Worker, &[]);
        piosny.last_resort = true;
        state.apply(&Request::UpsertNode(piosny));

        let decisions =
            place(&state, &[desired("web", 0)], &no_served(), &no_everywhere()).decisions;
        assert_ne!(placed(&decisions, "web", 0), Some("piosny".to_string()));
    }

    #[test]
    fn a_pinned_instance_moves_to_a_node_that_already_holds_its_image() {
        let mut state = cluster();
        let mut n3 = node("n3", Role::Worker, &[]);
        n3.images.insert("nginx@sha256:aaa".into());
        state.apply(&Request::UpsertNode(n3));
        let item = desired("web", 0);
        state.assignments.insert(
            item.id.clone(),
            cl_raft::state::Assignment {
                instance: item.id.clone(),
                node: "gone".into(),
                desired: cl_raft::state::DesiredState::Running,
                image_digest: Some("sha256:aaa".into()),
                migration: None,
            },
        );
        let decisions = place(&state, &[item], &no_served(), &no_everywhere()).decisions;
        assert_eq!(placed(&decisions, "web", 0), Some("n3".to_string()));
    }

    #[test]
    fn an_unpinned_instance_ignores_which_node_holds_its_tag() {
        // Otherwise replicas would pile onto the one node that has the image.
        let mut state = cluster();
        let mut n3 = node("n3", Role::Worker, &[]);
        n3.images.insert("nginx".into());
        state.apply(&Request::UpsertNode(n3));
        let decisions =
            place(&state, &[desired("web", 0)], &no_served(), &no_everywhere()).decisions;
        assert_eq!(placed(&decisions, "web", 0), Some("n1".to_string()));
    }

    #[test]
    fn a_last_resort_node_is_used_when_it_is_the_only_option() {
        let mut state = ClusterState::default();
        let mut piosny = node("piosny", Role::Worker, &[]);
        piosny.last_resort = true;
        state.apply(&Request::UpsertNode(piosny));

        let decisions =
            place(&state, &[desired("web", 0)], &no_served(), &no_everywhere()).decisions;
        assert_eq!(placed(&decisions, "web", 0), Some("piosny".to_string()));
    }

    #[test]
    fn an_unplaceable_instance_reports_why() {
        let state = cluster();
        let mut item = desired("db", 0);
        item.drives = ["missing".to_string()].into();

        let outcome = place(&state, &[item], &no_served(), &no_everywhere());
        assert!(outcome.decisions.is_empty());
        let unplaceable = &outcome.unplaceable[0];
        assert_eq!(unplaceable.instance, InstanceId::new("site", "db", 0));
        assert!(
            unplaceable
                .reason
                .contains("does not implement drive missing"),
            "{}",
            unplaceable.reason
        );
    }

    /// One instance with nowhere to go must not stop everything else in the
    /// same pass from placing: `place` used to abort the whole batch on the
    /// first unplaceable instance.
    #[test]
    fn an_unplaceable_instance_does_not_block_the_rest_of_the_batch() {
        let state = cluster();
        let mut broken = desired("db", 0);
        broken.drives = ["missing".to_string()].into();
        let fine = desired("web", 0);

        let outcome = place(&state, &[broken, fine], &no_served(), &no_everywhere());
        assert_eq!(outcome.unplaceable.len(), 1);
        assert_eq!(
            outcome.unplaceable[0].instance,
            InstanceId::new("site", "db", 0)
        );
        assert!(placed(&outcome.decisions, "web", 0).is_some());
    }

    /// When initial placement occurs for a colocation group, sibling constraints
    /// (such as drives/volumes) must constrain every member of the group, so that
    /// an unconstrained member scheduled first does not pick a node that cannot
    /// run the sibling.
    #[test]
    fn colocated_instances_respect_sibling_constraints_when_initially_placing() {
        let mut state = cluster();
        // n1 has drive "bulk", n2 and n3 do not ("fast" is n1 and n2 both, so
        // it would not actually narrow candidates to n1 alone).
        // n1 has 2 existing assignments, n2 and n3 have 0 (so lowest load would normally pick n2/n3).
        state.apply(&Request::Assign {
            instance: InstanceId::new("other", "a", 0),
            node: "n1".into(),
            drives: BTreeSet::new(),
        });
        state.apply(&Request::Assign {
            instance: InstanceId::new("other", "b", 0),
            node: "n1".into(),
            drives: BTreeSet::new(),
        });

        // Dashboard has no drive requirements and comes first in `desired`.
        let mut dashboard = desired("dashboard", 0);
        dashboard.colocate_key = Some("colocate:mem0.example.com".to_string());

        // API requires drive "bulk" which only n1 implements.
        let mut api = desired("api", 0);
        api.colocate_key = Some("colocate:mem0.example.com".to_string());
        api.drives = ["bulk".to_string()].into();

        let outcome = place(&state, &[dashboard, api], &no_served(), &no_everywhere());
        assert!(
            outcome.unplaceable.is_empty(),
            "unplaceable: {:?}",
            outcome.unplaceable
        );
        let dash_node = placed(&outcome.decisions, "dashboard", 0).expect("dashboard placed");
        let api_node = placed(&outcome.decisions, "api", 0).expect("api placed");
        assert_eq!(dash_node, "n1");
        assert_eq!(api_node, "n1");
    }

    /// `x-clouduler.colocate` uses the same anchor mechanism as a shared
    /// proxied hostname, just keyed by group instead of hostname.
    #[test]
    fn instances_in_a_colocate_group_are_placed_together() {
        let state = cluster();
        let mut app = desired("app", 0);
        app.colocate_key = Some("colocate:app,worker".to_string());
        let mut worker = desired("worker", 0);
        worker.colocate_key = Some("colocate:app,worker".to_string());

        let decisions = place(&state, &[app, worker], &no_served(), &no_everywhere()).decisions;
        let app_node = placed(&decisions, "app", 0).expect("app placed");
        let worker_node = placed(&decisions, "worker", 0).expect("worker placed");
        assert_eq!(app_node, worker_node);
    }

    /// A new instance sharing a hostname with one already running joins that
    /// node rather than spreading elsewhere, so a live cluster does not get
    /// reshuffled just because a second service started publishing the same
    /// hostname.
    #[test]
    fn a_new_instance_joins_an_already_placed_hostname() {
        let mut state = cluster();
        state.apply(&Request::Assign {
            instance: InstanceId::new("site", "web", 0),
            node: "n3".into(),
            drives: BTreeSet::new(),
        });

        let mut main = desired("web", 0);
        main.colocate_key = Some("colocate:app.example.com".to_string());
        let mut admin = desired("admin", 0);
        admin.colocate_key = Some("colocate:app.example.com".to_string());

        let decisions = place(&state, &[main, admin], &no_served(), &no_everywhere()).decisions;
        assert_eq!(placed(&decisions, "admin", 0).as_deref(), Some("n3"));
    }

    /// If the node already hosting a proxied hostname goes down, the whole
    /// co-located group must relocate together rather than being anchored
    /// forever to a node that will never answer again.
    #[test]
    fn a_colocated_group_relocates_when_its_anchor_node_goes_down() {
        let mut state = cluster();
        state.apply(&Request::Assign {
            instance: InstanceId::new("site", "web", 0),
            node: "n3".into(),
            drives: BTreeSet::new(),
        });
        state.apply(&Request::Assign {
            instance: InstanceId::new("site", "admin", 0),
            node: "n3".into(),
            drives: BTreeSet::new(),
        });
        state.apply(&Request::SetReachable {
            node: "n3".into(),
            reachable: false,
        });

        let mut main = desired("web", 0);
        main.colocate_key = Some("colocate:app.example.com".to_string());
        let mut admin = desired("admin", 0);
        admin.colocate_key = Some("colocate:app.example.com".to_string());

        let outcome = place(&state, &[main, admin], &no_served(), &no_everywhere());
        assert!(
            outcome.unplaceable.is_empty(),
            "should relocate rather than get stuck: {:?}",
            outcome.unplaceable
        );
        let main_node = placed(&outcome.decisions, "web", 0).expect("web placed");
        let admin_node = placed(&outcome.decisions, "admin", 0).expect("admin placed");
        assert_eq!(main_node, admin_node);
        assert_ne!(main_node, "n3");
    }

    /// The sole publisher of a hostname must not self-anchor to its own
    /// stale placement when that node is up but no longer implements what
    /// the instance needs (a network dropped from it, say) - otherwise it is
    /// permanently stuck pointing at a node it can never actually use.
    #[test]
    fn a_node_that_lost_a_needed_network_does_not_self_anchor_the_lone_hostname_owner() {
        let mut state = cluster();
        state.nodes.get_mut("n1").unwrap().networks = ["public".to_string()].into();
        state.apply(&Request::Assign {
            instance: InstanceId::new("site", "web", 0),
            node: "n3".into(),
            drives: BTreeSet::new(),
        });

        let mut item = desired("web", 0);
        item.colocate_key = Some("colocate:share.example.com".to_string());
        item.networks = ["public".to_string()].into();

        let outcome = place(&state, &[item], &no_served(), &no_everywhere());
        assert!(
            outcome.unplaceable.is_empty(),
            "should relocate to a node with the network rather than get stuck: {:?}",
            outcome.unplaceable
        );
        assert_eq!(placed(&outcome.decisions, "web", 0).as_deref(), Some("n1"));
    }

    /// A constraint that rules out the node the hostname is already anchored
    /// to is a real conflict, reported rather than silently placed elsewhere
    /// (which would split the hostname across two nodes).
    #[test]
    fn a_conflicting_constraint_makes_the_colocated_instance_unplaceable() {
        let state = cluster();
        let mut main = desired("web", 0);
        main.colocate_key = Some("colocate:app.example.com".to_string());
        main.constraints = vec!["node.hostname == n1".into()];
        let mut admin = desired("admin", 0);
        admin.colocate_key = Some("colocate:app.example.com".to_string());
        admin.constraints = vec!["node.hostname == n2".into()];

        let outcome = place(&state, &[main, admin], &no_served(), &no_everywhere());
        assert!(placed(&outcome.decisions, "web", 0).is_some());
        assert_eq!(outcome.unplaceable.len(), 1);
        assert_eq!(
            outcome.unplaceable[0].instance,
            InstanceId::new("site", "admin", 0)
        );
    }

    fn assign_to(state: &mut ClusterState, stack: &str, service: &str, index: u32, node: &str) {
        state.apply(&Request::Assign {
            instance: InstanceId::new(stack, service, index),
            node: node.into(),
            drives: BTreeSet::new(),
        });
    }

    fn router(near: &[(&str, &str)]) -> Desired {
        let mut r = desired("router", 0);
        r.id = InstanceId::new("rt", "router", 0);
        r.near = near
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        r
    }

    #[test]
    fn a_router_lands_where_most_of_its_clients_are() {
        let mut state = cluster();
        assign_to(&mut state, "site", "a", 0, "n2");
        assign_to(&mut state, "site", "a", 1, "n2");
        assign_to(&mut state, "site", "b", 0, "n1");
        let r = router(&[("site", "a"), ("site", "b")]);
        let decisions = place(&state, &[r], &no_served(), &no_everywhere()).decisions;
        assert_eq!(placed(&decisions, "router", 0).as_deref(), Some("n2"));
    }

    #[test]
    fn clients_placed_in_the_same_pass_count_for_the_router() {
        let state = cluster();
        let mut a0 = desired("a", 0);
        a0.pinned_node = Some("n3".into());
        let mut a1 = desired("a", 1);
        a1.pinned_node = Some("n3".into());
        let r = router(&[("site", "a")]);
        let decisions = place(&state, &[a0, a1, r], &no_served(), &no_everywhere()).decisions;
        assert_eq!(placed(&decisions, "router", 0).as_deref(), Some("n3"));
    }

    #[test]
    fn a_pin_and_last_resort_still_beat_the_client_preference() {
        let mut state = cluster();
        assign_to(&mut state, "site", "a", 0, "n2");
        let mut pinned = router(&[("site", "a")]);
        pinned.pinned_node = Some("n1".into());
        let decisions = place(&state, &[pinned], &no_served(), &no_everywhere()).decisions;
        assert_eq!(placed(&decisions, "router", 0).as_deref(), Some("n1"));

        let mut n2 = node("n2", Role::Manager, &["fast"]);
        n2.last_resort = true;
        state.apply(&Request::UpsertNode(n2));
        let r = router(&[("site", "a")]);
        let decisions = place(&state, &[r], &no_served(), &no_everywhere()).decisions;
        assert_ne!(placed(&decisions, "router", 0).as_deref(), Some("n2"));
    }

    #[test]
    fn an_already_placed_router_is_not_moved_towards_its_clients() {
        let mut state = cluster();
        assign_to(&mut state, "site", "a", 0, "n2");
        assign_to(&mut state, "rt", "router", 0, "n1");
        let r = router(&[("site", "a")]);
        let decisions = place(&state, &[r], &no_served(), &no_everywhere()).decisions;
        assert_eq!(placed(&decisions, "router", 0), None);
    }
}
