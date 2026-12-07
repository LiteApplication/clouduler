//! Node membership and availability handlers.

use super::*;

impl ClusterState {
    /// Records the watcher's verdict, leaving any operator override alone. `since` is only
    /// taken when the state changes, so a changing reason does not restart the clock.
    fn set_watcher_verdict(
        &mut self,
        node: &str,
        drive: &str,
        state: DriveHealthState,
        reason: &str,
        since: u64,
    ) -> Result<(), String> {
        if !self.nodes.contains_key(node) {
            return Err(format!("unknown node {node}"));
        }
        self.update_drive_health(node, drive, |record| {
            if record.state != state {
                record.since = since;
            }
            record.state = state;
            record.reason = if state == DriveHealthState::Healthy {
                String::new()
            } else {
                reason.to_string()
            };
        });
        Ok(())
    }

    /// Edits (creating if needed) one drive's record and drops it again once it says nothing.
    fn update_drive_health(
        &mut self,
        node: &str,
        drive: &str,
        edit: impl FnOnce(&mut DriveHealth),
    ) {
        let drives = self.drive_health.entry(node.to_string()).or_default();
        let record = drives.entry(drive.to_string()).or_default();
        edit(record);
        if record.is_clear() {
            drives.remove(drive);
        }
        if drives.is_empty() {
            self.drive_health.remove(node);
        }
    }

    pub(super) fn apply_node(&mut self, req: &Request) -> Result<(), String> {
        match req {
            Request::UpsertNode(node) => {
                self.removed.remove(&node.id);
                self.nodes.insert(node.name.clone(), node.clone());
                // A node that stopped implementing a drive (a replicated drive turned served, or
                // dropped from its config) is no replica of that drive's volumes any more: nothing
                // syncs there, so the entry would read as "behind" forever. The primary keeps its
                // own, which health reports instead.
                for volume in self.volumes.values_mut() {
                    if volume.primary != node.name && !node.implements(&volume.id.drive) {
                        volume.replicas.remove(&node.name);
                    }
                }
                Ok(())
            }

            Request::SetAvailability { node, availability } => {
                let entry = self
                    .nodes
                    .get_mut(node)
                    .ok_or_else(|| format!("unknown node {node}"))?;
                entry.availability = *availability;
                Ok(())
            }

            Request::SetReachable { node, reachable } => {
                if !self.nodes.contains_key(node) {
                    return Err(format!("unknown node {node}"));
                }
                if *reachable {
                    self.unreachable.remove(node);
                } else {
                    self.unreachable.insert(node.clone());
                }
                Ok(())
            }

            Request::SetDockerDown { node, down } => {
                if !self.nodes.contains_key(node) {
                    return Err(format!("unknown node {node}"));
                }
                if *down {
                    self.docker_down.insert(node.clone());
                } else {
                    self.docker_down.remove(node);
                }
                Ok(())
            }

            Request::SetDriveFailed {
                node,
                drive,
                failed,
                reason,
            } => {
                let state = if *failed {
                    DriveHealthState::Failed
                } else {
                    DriveHealthState::Healthy
                };
                self.set_watcher_verdict(node, drive, state, reason, 0)
            }

            Request::SetDriveHealth {
                node,
                drive,
                state,
                reason,
                since,
            } => self.set_watcher_verdict(node, drive, *state, reason, *since),

            Request::SetDriveOverride {
                node,
                drive,
                mode,
                since,
            } => {
                if !self.nodes.contains_key(node) {
                    return Err(format!("unknown node {node}"));
                }
                if !self.node_implements(node, drive) {
                    return Err(format!("node {node} does not implement drive {drive}"));
                }
                self.update_drive_health(node, drive, |record| {
                    record.override_mode = *mode;
                    record.override_since = if mode.is_some() { *since } else { 0 };
                });
                Ok(())
            }

            Request::RemoveNode { node } => {
                if let Some(inst) = self.assignments.values().find(|a| &a.node == node) {
                    return Err(format!("node {node} still runs {}", inst.instance));
                }
                let removed = self.nodes.remove(node);
                self.unreachable.remove(node);
                self.docker_down.remove(node);
                self.drive_health.remove(node);
                self.wrapped_keys.remove(node);
                if let Some(removed) = removed {
                    self.removed.insert(removed.id);
                }
                for volume in self.volumes.values_mut() {
                    volume.replicas.remove(node);
                    // A removed node must not stay a volume's primary: hand it to the replica
                    // furthest along (highest generation, BTree order for ties, so all nodes agree).
                    // Never refused over this (that would wedge removing a dead node); with no
                    // replica left it stays, which health reports as "primary not a member".
                    if volume.primary == *node {
                        let mut best: Option<(&String, u64)> = None;
                        for (candidate, generation) in &volume.replicas {
                            if best.is_none_or(|(_, g)| *generation > g) {
                                best = Some((candidate, *generation));
                            }
                        }
                        if let Some((candidate, _)) = best {
                            volume.primary = candidate.clone();
                        }
                    }
                }
                self.container_status
                    .retain(|_, status| &status.node != node);
                Ok(())
            }

            Request::RetireNodeId { id } => {
                self.removed.insert(*id);
                Ok(())
            }

            _ => unreachable!("apply_node was handed a request routed elsewhere"),
        }
    }
}
