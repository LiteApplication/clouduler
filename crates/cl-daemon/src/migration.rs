//! Running the migrations the api records.
//!
//! `POST /api/instances/<id>/move` writes a `Migration` into raft and returns.
//! Something then has to carry it through the phases in `docs/drives.md`, and
//! this is that something: a loop on every node that looks for migrations it
//! owns and hands each one to `cl_drive::migration::run`.
//!
//! Ownership is `migration.from`, not the assignment's node, because
//! `Switching` repoints the assignment at the target halfway through. Keying
//! off `from` means exactly one node drives a move for its whole life, and a
//! node that died mid-move recognises its own unfinished job when it comes
//! back and resumes from the recorded phase.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cl_config::{ClusterConfig, StackFile};
use cl_docker::Docker;
use cl_drive::{drive_port, DeltaEngine, InstanceControl, MigrationJob, TransferGate};
use cl_raft::ids::{InstanceId, VolumeId};
use cl_raft::node::ClusterNode;
use cl_raft::state::{ClusterState, MigrationPhase};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// How often to look for migrations to pick up. A move is started by hand and
/// then takes as long as the data takes, so there is nothing to gain from
/// looking more often than the scheduler sweeps.
const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Always spawned now, even for a node that implements no drives at boot:
/// one added to `node.drives` later becomes a usable migration source or
/// target as soon as the drive subsystem's live registry picks it up,
/// without a restart. A node with no registry yet simply claims nothing.
#[allow(clippy::too_many_arguments)]
pub fn start(
    config_rx: tokio::sync::watch::Receiver<Arc<ClusterConfig>>,
    node_name: &str,
    cluster: &Arc<ClusterNode>,
    docker: cl_docker::DockerHandle,
    registry: crate::drives::RegistryHandle,
    sync_progress: cl_drive::MigrationSyncTracker,
    keys: cl_raft::KeyWatch,
    transfer_gate: Arc<TransferGate>,
) -> JoinHandle<()> {
    let node_name = node_name.to_string();
    let cluster = cluster.clone();

    tokio::spawn(async move {
        let engine = Arc::new(DeltaEngine::new(keys.clone()));
        // A migration outlives many polls, so the loop has to know which ones
        // it already handed off or it would start a second run of each on
        // every tick.
        let running: Arc<Mutex<BTreeSet<InstanceId>>> = Arc::default();
        let mut ticker = tokio::time::interval(POLL_INTERVAL);
        loop {
            ticker.tick().await;
            let state = cluster.snapshot().await;

            let priorities = cl_sched::run::stack_priorities(&state);
            let mut new = Vec::new();
            for job in claimable(&state, &node_name) {
                // A move resumed or begun in `Syncing` has its instance down already.
                let priority = if job.down {
                    i32::MIN
                } else {
                    priorities.get(&job.instance.stack).copied().unwrap_or(0)
                };
                if !running.lock().await.insert(job.instance.clone()) {
                    transfer_gate.reprioritize(&job.instance, priority);
                    continue;
                }
                // Queued before any task below runs, so turns go by priority.
                if job.needs_gate {
                    transfer_gate.enqueue(&job.instance, priority);
                }
                new.push((priority, job));
            }
            new.sort_by_key(|(priority, _)| *priority);

            for (_, job) in new {
                let cfg = config_rx.borrow().clone();
                let Some(target_addr) = target_addr(&cfg, &job.target_node) else {
                    warn!(
                        instance = %job.instance,
                        target = %job.target_node,
                        "cannot migrate: the target has no address on the internal network",
                    );
                    transfer_gate.leave(&job.instance);
                    running.lock().await.remove(&job.instance);
                    continue;
                };
                // With no engine the containers on this node are not running, which is all
                // `Stopping` waits for, so the move goes ahead (see `DockerControl`).
                let docker = docker.get().await;
                // The registry is only needed to hand over volumes. An
                // instance that mounts none can live, and so move, on a node
                // that backs no drives at all — and that node's registry is
                // `None` permanently, not just mid-rebuild. Demanding one
                // regardless stranded exactly those moves: skipped on every
                // poll, forever, with the migration stuck in `Stopping`.
                let live_registry = registry.get().await;
                if live_registry.is_none() && !job.volumes.is_empty() {
                    warn!(
                        instance = %job.instance,
                        volumes = job.volumes.len(),
                        "cannot migrate yet: volumes to hand over but no drive registry on this node",
                    );
                    transfer_gate.leave(&job.instance);
                    running.lock().await.remove(&job.instance);
                    continue;
                }

                info!(
                    instance = %job.instance,
                    to = %job.target_node,
                    volumes = job.volumes.len(),
                    "picking up a migration",
                );

                // Handed off to its own task rather than awaited in line: with
                // the transfer gate serializing only the down-and-in-flight
                // span of each job, awaiting them one after another here would
                // still make every migration behind the first wait out that
                // first one's whole verify/switch/start/remove tail for
                // nothing.
                let cluster = cluster.clone();
                let running = running.clone();
                let engine = engine.clone();
                let transfer_gate = transfer_gate.clone();
                // Read live, like the sync scheduler, so a drive's limit change applies.
                let parallelism: cl_drive::migration::ParallelismFn = {
                    let config_rx = config_rx.clone();
                    Arc::new(move |drive: &str| {
                        config_rx
                            .borrow()
                            .drives
                            .get(drive)
                            .map_or(1, |d| d.max_parallel_syncs)
                    })
                };
                let sync_progress = sync_progress.clone();
                let keys = keys.clone();
                let node_name = node_name.clone();
                let stop_grace = cfg.failover.stop_grace;
                let instance = job.instance.clone();
                tokio::spawn(async move {
                    let control = DockerControl {
                        node: node_name,
                        docker,
                        stop_grace,
                    };
                    let migration = MigrationJob {
                        instance: job.instance,
                        source_node: job.source_node,
                        target_node: job.target_node,
                        target_addr,
                        volumes: job.volumes,
                        registry: live_registry.as_deref(),
                        engine: &*engine,
                        keys,
                        control: &control,
                        sync_progress: Some(sync_progress),
                        transfer_gate: transfer_gate.clone(),
                        parallelism: Some(parallelism),
                    };

                    match cl_drive::migration::run(&cluster, &migration).await {
                        Ok(()) => info!(instance = %migration.instance, "migration finished"),
                        // The phase is recorded as `Failed` by the time this
                        // returns, so the move is over rather than retried: the
                        // source still owns the data and someone has to say why
                        // before it is worth trying again.
                        Err(e) => {
                            warn!(instance = %migration.instance, error = %e, "migration failed")
                        }
                    }
                    transfer_gate.leave(&instance);
                    running.lock().await.remove(&instance);
                });
            }
        }
    })
}

struct Claim {
    instance: InstanceId,
    source_node: String,
    target_node: String,
    volumes: Vec<VolumeId>,
    /// Still has to stop the instance or move its data.
    needs_gate: bool,
    /// Past `Stopping`: the scheduler holds the instance stopped while it waits.
    down: bool,
}

fn claimable(state: &ClusterState, node: &str) -> Vec<Claim> {
    let mut claims = Vec::new();
    for assignment in state.assignments.values() {
        let Some(migration) = &assignment.migration else {
            continue;
        };
        if migration.from != node || migration.phase.is_terminal() {
            continue;
        }
        claims.push(Claim {
            instance: assignment.instance.clone(),
            source_node: migration.from.clone(),
            target_node: migration.to.clone(),
            volumes: volumes_of(state, &assignment.instance),
            needs_gate: matches!(
                migration.phase,
                MigrationPhase::Stopping | MigrationPhase::Syncing
            ),
            down: migration.phase == MigrationPhase::Syncing,
        });
    }
    claims
}

/// Read back out of the stack spec rather than the assignment, which records
/// where an instance runs but not what it holds.
fn volumes_of(state: &ClusterState, instance: &InstanceId) -> Vec<VolumeId> {
    let Some(stack) = state.stacks.get(&instance.stack) else {
        return Vec::new();
    };
    let Ok(file) = StackFile::parse(&stack.spec) else {
        return Vec::new();
    };
    let Some(service) = file.services.get(&instance.service) else {
        return Vec::new();
    };
    service
        .volumes
        .iter()
        .filter_map(|mount| Some(VolumeId::new(mount.drive.as_ref()?, mount.volume.as_ref()?)))
        .collect()
}

fn target_addr(cfg: &ClusterConfig, target: &str) -> Option<SocketAddr> {
    let node = cfg.node(target)?;
    Some(SocketAddr::new(
        cfg.internal_ip(node)?,
        drive_port(node.rpc_port),
    ))
}

struct DockerControl {
    node: String,
    /// `None` while dockerd is unreachable: then nothing runs here, so every container counts as stopped.
    docker: Option<Docker>,
    /// How long a container gets to stop cleanly before the migration takes
    /// its volumes (`failover.stop_grace`). The final sync cannot start until
    /// it has let go of them.
    stop_grace: Duration,
}

impl InstanceControl for DockerControl {
    fn stop_instance<'a>(
        &'a self,
        instance: &'a InstanceId,
        node: &'a str,
    ) -> cl_drive::BoxFuture<'a, cl_drive::Result<()>> {
        Box::pin(async move {
            if node != self.node {
                return Err(cl_drive::DriveError::Config(format!(
                    "asked to stop {instance} on {node}, but this is {}",
                    self.node
                )));
            }
            let name = instance.container_name();
            let Some(docker) = &self.docker else {
                info!(%instance, "docker is down on this node, so the container is not running");
                return Ok(());
            };
            match docker.stop(&name, self.stop_grace).await {
                // No container at all (never created here, or removed since
                // the node was last reconciled): nothing holds the volumes,
                // which is the state this step exists to reach.
                Ok(()) | Err(cl_docker::DockerError::NotFound(_)) => Ok(()),
                // dockerd can answer 500 "did not receive an exit event" for a
                // container that has in fact exited: believe the container.
                Err(e) => match docker.inspect(&name).await {
                    // The engine died after the handle was last refreshed: same as no engine.
                    Err(_) if docker.ping().await.is_err() => {
                        info!(%instance, "docker stopped answering, so the container is not running");
                        Ok(())
                    }
                    Ok(state) if Docker::is_down(state.as_ref()) => {
                        tracing::warn!(
                            %instance,
                            error = %e,
                            "stop reported an error but the container is down; continuing",
                        );
                        Ok(())
                    }
                    _ => Err(cl_drive::DriveError::Transfer {
                        message: format!("stopping {instance}: {e}"),
                    }),
                },
            }
        })
    }

    fn start_instance<'a>(
        &'a self,
        instance: &'a InstanceId,
        node: &'a str,
    ) -> cl_drive::BoxFuture<'a, cl_drive::Result<()>> {
        Box::pin(async move {
            if node == self.node {
                let Some(docker) = &self.docker else {
                    return Err(cl_drive::DriveError::Transfer {
                        message: format!("starting {instance}: docker is down"),
                    });
                };
                return docker.start(&instance.container_name()).await.map_err(|e| {
                    cl_drive::DriveError::Transfer {
                        message: format!("starting {instance}: {e}"),
                    }
                });
            }
            // The migration is driven by the source and the container never existed on
            // the target: `Switching` already pointed the assignment there, so the target's
            // own reconcile loop creates it. There is no rpc to start a remote container.
            info!(
                instance = %instance,
                node = %node,
                "handing the container to the target's reconcile loop",
            );
            Ok(())
        })
    }

    /// Takes the stopped container away on the source once the move is
    /// committed. The source's reconcile loop would eventually do this too —
    /// `reconcile::diff` emits `Remove` for any managed container this node
    /// is no longer assigned — but only on its next sweep, so without this a
    /// dead container sits in `Exited` for up to a full sweep interval,
    /// looking exactly like a crash to anyone reading `docker ps`.
    fn remove_instance<'a>(
        &'a self,
        instance: &'a InstanceId,
        node: &'a str,
    ) -> cl_drive::BoxFuture<'a, cl_drive::Result<()>> {
        Box::pin(async move {
            if node != self.node {
                return Err(cl_drive::DriveError::Config(format!(
                    "asked to remove {instance} on {node}, but this is {}",
                    self.node
                )));
            }
            let Some(docker) = &self.docker else {
                // Nothing to remove while the engine is gone; reconcile sweeps it once it is back.
                return Ok(());
            };
            match docker.remove(&instance.container_name(), true).await {
                // Already gone: reconcile beat us to it, which is the same
                // end state and so not a failure.
                Ok(()) | Err(cl_docker::DockerError::NotFound(_)) => Ok(()),
                Err(e) => Err(cl_drive::DriveError::Transfer {
                    message: format!("removing {instance}: {e}"),
                }),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cl_raft::state::{Assignment, DesiredState, Migration, StackState};

    fn state_with(phase: MigrationPhase, from: &str) -> ClusterState {
        let mut state = ClusterState::default();
        state.stacks.insert(
            "app".to_string(),
            StackState {
                name: "app".to_string(),
                spec: "services:\n  db:\n    image: postgres\n    volumes:\n      - fast/data:/var/lib\n"
                    .to_string(),
                revision: 1,
                configs: Default::default(),
                secrets: Default::default(),
                used_configs: Default::default(),
                used_secrets: Default::default(),
                deployed_at: 0,  previous_spec: None,
            },
        );
        let instance: InstanceId = "app.db.0".parse().expect("instance id");
        state.assignments.insert(
            instance.clone(),
            Assignment {
                instance,
                node: "n1".to_string(),
                desired: DesiredState::Running,
                image_digest: None,
                migration: Some(Migration {
                    from: from.to_string(),
                    to: "n2".to_string(),
                    phase,
                    skip_verify: false,
                }),
            },
        );
        state
    }

    #[test]
    fn a_node_claims_only_its_own_migrations() {
        let state = state_with(MigrationPhase::Syncing, "n1");
        assert_eq!(claimable(&state, "n1").len(), 1);
        assert!(claimable(&state, "n2").is_empty());
    }

    #[test]
    fn the_source_keeps_its_claim_after_the_switch() {
        // `Switching` repoints the assignment at n2, so a claim keyed off the
        // assignment would change hands halfway through the move.
        let state = state_with(MigrationPhase::Starting, "n1");
        assert_eq!(claimable(&state, "n1").len(), 1);
        assert!(claimable(&state, "n2").is_empty());
    }

    #[test]
    fn a_finished_migration_is_not_claimed() {
        let state = state_with(MigrationPhase::Done, "n1");
        assert!(claimable(&state, "n1").is_empty());

        let state = state_with(MigrationPhase::Failed { reason: "x".into() }, "n1");
        assert!(claimable(&state, "n1").is_empty());
    }

    #[test]
    fn a_claim_carries_the_volumes_the_instance_mounts() {
        let state = state_with(MigrationPhase::Stopping, "n1");
        let claims = claimable(&state, "n1");
        assert_eq!(claims[0].volumes, vec![VolumeId::new("fast", "data")]);
    }
}
