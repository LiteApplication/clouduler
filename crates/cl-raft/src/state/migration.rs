//! Instance migration handlers.

use super::*;

impl ClusterState {
    pub(super) fn apply_migration(&mut self, req: &Request) -> Result<(), String> {
        match req {
            Request::BeginMigration {
                instance,
                to,
                drives,
            } => {
                self.check_placement(to, drives, false)?;
                let assignment = self.assignment_mut(instance)?;
                if assignment.node == *to {
                    return Err(format!("{instance} already runs on {to}"));
                }
                if let Some(active) = &assignment.migration {
                    if !active.phase.is_terminal() {
                        return Err(format!("{instance} is already migrating to {}", active.to));
                    }
                }
                // A source the cluster cannot reach has nothing to stop that we could
                // wait for: start at the sync rather than sit in `Stopping`.
                let from = assignment.node.clone();
                let phase = if self.unreachable.contains(&from) {
                    MigrationPhase::Syncing
                } else {
                    MigrationPhase::Stopping
                };
                let assignment = self.assignment_mut(instance)?;
                assignment.migration = Some(Migration {
                    from,
                    to: to.clone(),
                    phase,
                    skip_verify: false,
                });
                Ok(())
            }

            Request::AdvanceMigration { instance, phase } => {
                let assignment = self.assignment_mut(instance)?;
                let migration = assignment
                    .migration
                    .as_mut()
                    .ok_or_else(|| format!("{instance} is not migrating"))?;

                // The phase already on record succeeds, so a driver retrying a submit it never
                // saw answered can tell "already done" from "not allowed".
                if &migration.phase == phase {
                    return Ok(());
                }

                // Failure can interrupt anywhere; forward progress must follow phase order so a stale message cannot rewind.
                let allowed = matches!(phase, MigrationPhase::Failed { .. })
                    || migration.phase.next().as_ref() == Some(phase);
                if !allowed {
                    return Err(format!(
                        "cannot advance {instance} from {:?} to {phase:?}",
                        migration.phase
                    ));
                }

                migration.phase = phase.clone();
                match phase {
                    // Switching is the point of no return: the target owns the instance.
                    MigrationPhase::Switching => assignment.node = migration.to.clone(),
                    MigrationPhase::Done => assignment.migration = None,
                    _ => {}
                }
                Ok(())
            }

            Request::SkipMigrationVerify { instance } => {
                let assignment = self.assignment_mut(instance)?;
                let migration = assignment
                    .migration
                    .as_mut()
                    .ok_or_else(|| format!("{instance} is not migrating"))?;
                match migration.phase {
                    MigrationPhase::Verifying => {
                        migration.skip_verify = true;
                        Ok(())
                    }
                    MigrationPhase::Stopping | MigrationPhase::Syncing => Err(format!(
                        "{instance} is still {}: its data has not landed on {} yet, so there is nothing to skip",
                        if migration.phase == MigrationPhase::Stopping { "stopping" } else { "syncing" },
                        migration.to
                    )),
                    _ => Err(format!(
                        "{instance} is not verifying (phase {:?})",
                        migration.phase
                    )),
                }
            }

            Request::CancelMigration { instance } => {
                let assignment = self.assignment_mut(instance)?;
                let migration = assignment
                    .migration
                    .as_ref()
                    .ok_or_else(|| format!("{instance} is not migrating"))?;
                match migration.phase {
                    // The record vanishes, no `Failed` problem is left behind. The assignment
                    // still names the source and says running, so its reconcile restarts it.
                    MigrationPhase::Stopping | MigrationPhase::Syncing | MigrationPhase::Verifying => {
                        assignment.migration = None;
                        Ok(())
                    }
                    MigrationPhase::Failed { .. } | MigrationPhase::Done => Err(format!(
                        "{instance}'s move is already over (phase {:?}); there is nothing to cancel",
                        migration.phase
                    )),
                    _ => Err(format!(
                        "{instance}'s move has passed the point of no return (phase {:?}) and cannot be cancelled",
                        migration.phase
                    )),
                }
            }

            Request::ClearMigration { instance } => {
                let assignment = self.assignment_mut(instance)?;
                match &assignment.migration {
                    Some(Migration {
                        phase: MigrationPhase::Failed { .. },
                        ..
                    }) => {
                        assignment.migration = None;
                        Ok(())
                    }
                    Some(_) => Err(format!("{instance} is still migrating")),
                    None => Err(format!("{instance} has no failed move to clear")),
                }
            }

            _ => unreachable!("apply_migration was handed a request routed elsewhere"),
        }
    }
}
