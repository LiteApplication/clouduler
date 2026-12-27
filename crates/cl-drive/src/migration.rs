//! The migration handoff: `stop -> final sync -> verify -> switch -> start -> done`.
//!
//! Every step is recorded through raft around its work, so `run` can be called
//! again after a crash and resumes from the recorded phase. This module never
//! touches docker: `InstanceControl` (implemented by the daemon over
//! `cl-docker`) starts and stops the container, keeping migration testable with
//! a fake.
//!
//! Concurrent migrations off one node should share one
//! `MigrationJob::transfer_gate`: `run` holds it only while the instance is down
//! and its volumes are in flight (`Stopping`/`Syncing`) and releases it once the
//! data has landed, so the next migration can start while this one verifies,
//! switches and tidies up. A queued instance keeps running until its turn: the
//! source's scheduler asks the gate who holds it. Turns go by stack priority.

use std::net::SocketAddr;
use std::sync::Arc;

use cl_raft::state::MigrationPhase;
use cl_raft::{ClusterNode, InstanceId, Request, VolumeId};
use tracing::warn;

use crate::delta::{BoxFuture, SyncEngine};
use crate::error::{DriveError, Result};
use crate::gate::TransferGate;
use crate::registry::DriveRegistry;
use crate::scan;
use crate::transport;

/// Starts and stops the container being moved. Implemented over `cl-docker`;
/// tests use a fake.
pub trait InstanceControl: Send + Sync {
    fn stop_instance<'a>(
        &'a self,
        instance: &'a InstanceId,
        node: &'a str,
    ) -> BoxFuture<'a, Result<()>>;
    fn start_instance<'a>(
        &'a self,
        instance: &'a InstanceId,
        node: &'a str,
    ) -> BoxFuture<'a, Result<()>>;
    /// Take the stopped container away on the node it was moved off. Must treat
    /// an already-absent container as success: the source's reconcile loop races
    /// this.
    fn remove_instance<'a>(
        &'a self,
        instance: &'a InstanceId,
        node: &'a str,
    ) -> BoxFuture<'a, Result<()>>;
}

/// Per volume, the files a sync wrote to the target: all verification hashes.
/// A volume missing here is verified by hashing everything.
/// A drive's name to how many of its volumes may be handled at once.
pub type ParallelismFn = Arc<dyn Fn(&str) -> usize + Send + Sync>;

type Touched = std::collections::BTreeMap<VolumeId, Vec<String>>;

pub struct MigrationJob<'a> {
    pub instance: InstanceId,
    pub source_node: String,
    pub target_node: String,
    pub target_addr: SocketAddr,
    pub volumes: Vec<VolumeId>,
    /// `None` on a node that backs no drive with a local directory. Optional
    /// because a source needs a registry only when it has volumes to hand over;
    /// requiring one stranded volume-less moves (stateless frontends) in
    /// `Stopping` forever.
    pub registry: Option<&'a DriveRegistry>,
    pub engine: &'a dyn SyncEngine,
    /// The cluster key for the verify step's own connection to the target.
    pub keys: cl_raft::KeyWatch,
    pub control: &'a dyn InstanceControl,
    /// Where to publish live sync progress for `job.instance`, if anyone watches.
    pub sync_progress: Option<crate::progress::MigrationSyncTracker>,
    /// Held while this instance is stopped and its volumes move
    /// (`Stopping`/`Syncing`), released once the data has landed. Concurrent
    /// jobs from one node share one so at most one instance is down at a time;
    /// a single-job caller can pass a default one.
    pub transfer_gate: Arc<TransferGate>,
    /// How many of a drive's volumes may be verified at once (the drive's
    /// parallel sync limit). `None` verifies one volume at a time.
    pub parallelism: Option<ParallelismFn>,
}

impl MigrationJob<'_> {
    /// For steps that need one; only reached with non-empty `volumes`.
    fn require_registry(&self) -> Result<&DriveRegistry> {
        self.registry.ok_or_else(|| DriveError::Transfer {
            message: format!(
                "{} has volumes to move but this node backs no drives",
                self.instance
            ),
        })
    }
}

/// Drive `instance`'s migration to `Done` or `Failed`, resuming from the phase
/// raft has recorded. A failure leaves the source assignment and volume primary
/// untouched, since `Switching` is only reached after every earlier step
/// succeeded.
///
/// An operator cancel (`Request::CancelMigration`) clears the record: the run polls for that
/// while stopping, syncing and verifying, drops the work in flight and returns `Ok` without
/// recording anything further. Data already copied to the target stays.
pub async fn run(node: &ClusterNode, job: &MigrationJob<'_>) -> Result<()> {
    match drive(node, job).await {
        // An advance or resume that finds no record raced a cancel (or a cleared move).
        Err(e) if record_gone(&e) => {
            cancelled(job);
            Ok(())
        }
        other => other,
    }
}

async fn drive(node: &ClusterNode, job: &MigrationJob<'_>) -> Result<()> {
    // Read once. `node.state()` lags an acknowledged write on non-leaders, so
    // re-reading per iteration returns the phase just left and reruns the step:
    // noisy for a stop, wrong for `Switching` (bumps every volume's generation).
    // The loop trusts the phase it just recorded; the read is for resuming only.
    let mut phase = recorded_phase(node, &job.instance).await?;
    let resumed_into_verifying = phase == MigrationPhase::Verifying;
    // What this run's sync wrote. Lost on a resume straight into `Verifying`,
    // which then hashes everything.
    let mut touched = Touched::new();

    // Gate held for `Stopping` and a resumed `Syncing` (stopped, data still
    // moving); later phases run with it released. Acquired up front so a
    // `Syncing` resume holds it without rerunning `Stopping`.
    let mut transfer_permit = match phase {
        MigrationPhase::Stopping | MigrationPhase::Syncing => tokio::select! {
            permit = job.transfer_gate.acquire(&job.instance) => Some(permit),
            () = cancel_requested(node, &job.instance) => {
                job.transfer_gate.leave(&job.instance);
                cancelled(job);
                return Ok(());
            }
        },
        _ => {
            job.transfer_gate.leave(&job.instance);
            None
        }
    };

    loop {
        match phase {
            MigrationPhase::Stopping => {
                let stopped = tokio::select! {
                    result = job.control.stop_instance(&job.instance, &job.source_node) => result,
                    () = cancel_requested(node, &job.instance) => {
                        cancelled(job);
                        return Ok(());
                    }
                };
                if let Err(e) = stopped {
                    return Err(fail(node, &job.instance, e).await);
                }
                phase = advance(node, &job.instance, MigrationPhase::Syncing).await?;
            }

            MigrationPhase::Syncing => {
                let synced = tokio::select! {
                    result = sync_all(node, job) => result,
                    () = cancel_requested(node, &job.instance) => {
                        cancelled(job);
                        return Ok(());
                    }
                };
                match synced {
                    Ok(written) => touched = written,
                    Err(e) => return Err(fail(node, &job.instance, e).await),
                }
                // Data landed: free the slot so the next queued migration can start.
                drop(transfer_permit.take());
                phase = advance(node, &job.instance, MigrationPhase::Verifying).await?;
            }

            MigrationPhase::Verifying => {
                // A resume straight into `Verifying` lost `touched`, but the phase
                // itself records that `Syncing` completed: the sync already judged
                // every file by size/mtime/mode, so compare just that rather than
                // hashing the whole volume.
                let mode = if resumed_into_verifying {
                    VerifyMode::Cheap
                } else {
                    VerifyMode::Normal
                };
                let skipped = tokio::select! {
                    result = verify_all(job, &touched, mode) => {
                        if let Err(e) = result {
                            return Err(fail(node, &job.instance, e).await);
                        }
                        false
                    }
                    () = skip_requested(node, &job.instance) => true,
                    () = cancel_requested(node, &job.instance) => {
                        cancelled(job);
                        return Ok(());
                    }
                };
                if skipped {
                    warn!(
                        instance = %job.instance,
                        to = %job.target_node,
                        "migration verification skipped by an operator: the target copy is unchecked",
                    );
                }
                phase = advance(node, &job.instance, MigrationPhase::Switching).await?;
            }

            MigrationPhase::Switching => {
                // Point of no return: every volume's primary moves to the target.
                for volume in &job.volumes {
                    node.submit(Request::TouchVolume {
                        id: volume.clone(),
                        primary: job.target_node.clone(),
                    })
                    .await
                    .map_err(|e| DriveError::Transfer {
                        message: e.to_string(),
                    })?;
                }
                phase = advance(node, &job.instance, MigrationPhase::Starting).await?;
            }

            MigrationPhase::Starting => {
                if let Err(e) = job
                    .control
                    .start_instance(&job.instance, &job.target_node)
                    .await
                {
                    return Err(fail(node, &job.instance, e).await);
                }
                // Best effort, not a failure: the move is already committed, so a
                // source that won't release a stopped container leaves clutter, and
                // reporting `Failed` would invite a retry of a move that succeeded.
                if let Err(e) = job
                    .control
                    .remove_instance(&job.instance, &job.source_node)
                    .await
                {
                    warn!(
                        instance = %job.instance,
                        node = %job.source_node,
                        error = %e,
                        "the move succeeded but the source container could not be removed",
                    );
                }
                advance(node, &job.instance, MigrationPhase::Done).await?;
                // `Done` clears the migration record (state.rs).
                return Ok(());
            }

            MigrationPhase::Done => return Ok(()),

            MigrationPhase::Failed { reason } => {
                return Err(DriveError::Transfer { message: reason })
            }
        }
    }
}

/// The recorded phase raft has for `instance`, where a resumed migration picks up.
async fn recorded_phase(node: &ClusterNode, instance: &InstanceId) -> Result<MigrationPhase> {
    let state = node.snapshot().await;
    let assignment = state
        .assignments
        .get(instance)
        .ok_or_else(|| DriveError::Config(format!("{instance} is not assigned")))?;
    assignment
        .migration
        .as_ref()
        .map(|migration| migration.phase.clone())
        .ok_or_else(|| DriveError::Config(format!("{instance} is not migrating")))
}

/// Builds the closure `sync_all` hands `ProgressSink` for one volume; the
/// index/count are fixed once its sync starts, so they're captured here.
fn migration_progress_writer(
    tracker: crate::progress::MigrationSyncTracker,
    instance: InstanceId,
    volume_index: u64,
    volume_count: u64,
) -> crate::progress::ProgressSink {
    crate::progress::ProgressSink::new(move |files_done, files_total| {
        tracker.write().insert(
            instance.clone(),
            crate::progress::MigrationSyncProgress {
                volume_index,
                volume_count,
                files_done,
                files_total,
            },
        );
    })
}

async fn sync_all(node: &ClusterNode, job: &MigrationJob<'_>) -> Result<Touched> {
    let result = sync_all_inner(node, job).await;
    finish_sync(job, result)
}

async fn sync_all_inner(node: &ClusterNode, job: &MigrationJob<'_>) -> Result<Touched> {
    let mut touched = Touched::new();
    let volume_count = job.volumes.len() as u64;
    for (idx, volume) in job.volumes.iter().enumerate() {
        // Scoped so the shared snapshot is not held across the long sync below.
        let generation = {
            let state = node.snapshot().await;
            state
                .volumes
                .get(volume)
                .ok_or_else(|| DriveError::VolumeNotFound {
                    volume: volume.clone(),
                })?
                .generation
        };

        let src_path = job.require_registry()?.volume_path(volume)?;
        // Nothing on the source to copy (never created here, or wiped): skip it
        // rather than fail the whole move. The target makes its own directory.
        if !src_path.is_dir() {
            warn!(
                instance = %job.instance,
                %volume,
                path = %src_path.display(),
                "the volume has no directory on the source, so there is nothing to sync",
            );
            continue;
        }
        let progress = match &job.sync_progress {
            Some(tracker) => migration_progress_writer(
                tracker.clone(),
                job.instance.clone(),
                idx as u64 + 1,
                volume_count,
            ),
            None => crate::progress::ProgressSink::none(),
        };
        // Cheap (no hashing) reading of the target before and after, so verify
        // can hash just what changed. Best effort: without it, hash everything.
        let before = transport::request_manifest(job.target_addr, volume, false, &job.keys)
            .await
            .ok();
        job.engine
            .sync(
                &src_path,
                job.target_addr,
                volume,
                generation,
                None,
                progress,
            )
            .await?;
        if let Some(before) = before {
            if let Ok(after) =
                transport::request_manifest(job.target_addr, volume, false, &job.keys).await
            {
                let diff = after.diff(&before);
                let mut written = diff.added;
                written.extend(diff.changed);
                touched.insert(volume.clone(), written);
            }
        }

        node.submit(Request::SetVolumeReplica {
            id: volume.clone(),
            node: job.target_node.clone(),
            generation,
        })
        .await
        .map_err(|e| DriveError::Transfer {
            message: e.to_string(),
        })?;
    }
    Ok(touched)
}

/// Clear `job.instance`'s progress entry whether `sync_all_inner` finished or
/// bailed. Called from one exit point so no `?` can leave a stale "still
/// syncing" entry for a failed migration.
fn finish_sync(job: &MigrationJob<'_>, result: Result<Touched>) -> Result<Touched> {
    if let Some(tracker) = &job.sync_progress {
        tracker.write().remove(&job.instance);
    }
    result
}

/// How thoroughly `verify_one` compares a volume whose written files are unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerifyMode {
    /// Hash everything when `touched` has no entry for the volume.
    Normal,
    /// Compare size, mtime, mode and owner only. For a resume into `Verifying`,
    /// where `Syncing` is already recorded as complete.
    Cheap,
}

/// How often a running verify checks raft for an operator's skip request.
const SKIP_POLL: std::time::Duration = std::time::Duration::from_secs(2);

/// Resolves once raft records a skip request for `instance`'s migration,
/// immediately if one is already there (a resume after the operator asked).
async fn skip_requested(node: &ClusterNode, instance: &InstanceId) {
    loop {
        let requested = node
            .snapshot()
            .await
            .assignments
            .get(instance)
            .and_then(|a| a.migration.as_ref())
            .is_some_and(|m| m.skip_verify);
        if requested {
            return;
        }
        tokio::time::sleep(SKIP_POLL).await;
    }
}

/// How often a running step checks raft for an operator's cancel.
const CANCEL_POLL: std::time::Duration = std::time::Duration::from_secs(1);

/// Resolves once `instance` has no migration record any more: an operator cancelled the move
/// (the only thing that clears an unfinished one besides this driver's own `Done`).
async fn cancel_requested(node: &ClusterNode, instance: &InstanceId) {
    loop {
        let gone = node
            .snapshot()
            .await
            .assignments
            .get(instance)
            .is_none_or(|a| a.migration.is_none());
        if gone {
            return;
        }
        tokio::time::sleep(CANCEL_POLL).await;
    }
}

/// Whether `err` is raft saying the move has no record: the move was cancelled under us.
fn record_gone(err: &DriveError) -> bool {
    match err {
        DriveError::Transfer { message } | DriveError::Config(message) => {
            message.contains(" is not migrating")
        }
        _ => false,
    }
}

/// Bookkeeping for a cancelled run: the sync's progress entry must not outlive it.
fn cancelled(job: &MigrationJob<'_>) {
    if let Some(tracker) = &job.sync_progress {
        tracker.write().remove(&job.instance);
    }
    tracing::info!(
        instance = %job.instance,
        to = %job.target_node,
        "migration cancelled by an operator; the instance stays on its source",
    );
}

/// Verify every volume, up to the drive's parallel limit at a time. Stops at
/// the first mismatch.
async fn verify_all(job: &MigrationJob<'_>, touched: &Touched, mode: VerifyMode) -> Result<()> {
    let mut pending: Vec<(i32, VolumeId)> = job.volumes.iter().cloned().map(|v| (0, v)).collect();
    while !pending.is_empty() {
        let width = job
            .parallelism
            .as_ref()
            .map_or(1, |limit| limit(&pending[0].1.drive))
            .max(1);
        let batch = crate::sync::take_batch(&mut pending, width);
        let results = futures::future::join_all(
            batch
                .iter()
                .map(|volume| verify_one(job, volume, touched, mode)),
        )
        .await;
        results.into_iter().collect::<Result<Vec<()>>>()?;
    }
    Ok(())
}

/// Compare one volume with the target. Both sides are read at once. Only the
/// files the sync wrote are content-hashed when known (the sync already judged
/// the rest identical by size, mtime, mode and owner, which this still
/// compares); otherwise everything is, unless `mode` is `Cheap`.
async fn verify_one(
    job: &MigrationJob<'_>,
    volume: &VolumeId,
    touched: &Touched,
    mode: VerifyMode,
) -> Result<()> {
    let src_path = job.require_registry()?.volume_path(volume)?;
    // Hashing is this crate's most expensive operation: never on a runtime thread.
    let (source, target) = match touched.get(volume) {
        Some(paths) => tokio::try_join!(
            scan::scan_hashing_off_runtime(src_path, paths.clone()),
            transport::request_partial_manifest(job.target_addr, volume, paths.clone(), &job.keys),
        )?,
        None => {
            let hash = mode == VerifyMode::Normal;
            tokio::try_join!(
                scan::scan_off_runtime(src_path, hash),
                transport::request_manifest(job.target_addr, volume, hash, &job.keys),
            )?
        }
    };

    let diff = source.diff(&target);
    if !diff.added.is_empty() || !diff.changed.is_empty() || !diff.removed.is_empty() {
        return Err(DriveError::Verify {
            message: format!(
                "{volume}: target differs after sync (added={:?} changed={:?} removed={:?})",
                diff.added, diff.changed, diff.removed
            ),
        });
    }
    Ok(())
}

/// Record `phase` and return it, so the caller continues from what it wrote, not a lagging read.
async fn advance(
    node: &ClusterNode,
    instance: &InstanceId,
    phase: MigrationPhase,
) -> Result<MigrationPhase> {
    let response = node
        .submit(Request::AdvanceMigration {
            instance: instance.clone(),
            phase: phase.clone(),
        })
        .await
        .map_err(|e| DriveError::Transfer {
            message: e.to_string(),
        })?;
    if let Some(err) = response.error {
        return Err(DriveError::Transfer { message: err });
    }
    Ok(phase)
}

/// Record the failure through raft (best effort) and return the original error.
///
/// Retried a few times, and a state-machine rejection counts as a failure to
/// record: a lost write leaves the phase non-terminal, so the migration would
/// sit in its old phase (`Stopping`) with nothing saying why. If it still cannot
/// be recorded the phase stays non-terminal and the daemon re-claims the job on
/// its next poll, which is a retry rather than a silent hang.
async fn fail(node: &ClusterNode, instance: &InstanceId, err: DriveError) -> DriveError {
    const ATTEMPTS: u32 = 4;
    for attempt in 1..=ATTEMPTS {
        let problem = match node
            .submit(Request::AdvanceMigration {
                instance: instance.clone(),
                phase: MigrationPhase::Failed {
                    reason: err.to_string(),
                },
            })
            .await
        {
            Ok(response) => match response.error {
                None => return err,
                Some(e) => e,
            },
            Err(e) => e.to_string(),
        };
        tracing::warn!(
            %instance,
            attempt,
            error = %problem,
            "could not record the migration failure",
        );
        if attempt < ATTEMPTS {
            tokio::time::sleep(std::time::Duration::from_secs(u64::from(attempt))).await;
        }
    }
    err
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    struct AlwaysOk;
    impl InstanceControl for AlwaysOk {
        fn stop_instance<'a>(
            &'a self,
            _i: &'a InstanceId,
            _n: &'a str,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn start_instance<'a>(
            &'a self,
            _i: &'a InstanceId,
            _n: &'a str,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn remove_instance<'a>(
            &'a self,
            _i: &'a InstanceId,
            _n: &'a str,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    // Full phase ordering needs raft and a transport listener (tests/migration.rs);
    // this checks the trait is object safe and easy to fake.
    #[test]
    fn instance_control_is_object_safe() {
        let _: Box<dyn InstanceControl> = Box::new(AlwaysOk);
    }

    #[test]
    fn migration_progress_writer_records_the_volume_position_and_file_counts() {
        let tracker: crate::progress::MigrationSyncTracker = Arc::default();
        let instance = InstanceId::new("site", "web", 0);
        let sink = migration_progress_writer(tracker.clone(), instance.clone(), 2, 3);

        sink.report(5, 12);

        let recorded = tracker.read().get(&instance).copied().unwrap();
        assert_eq!(recorded.volume_index, 2);
        assert_eq!(recorded.volume_count, 3);
        assert_eq!(recorded.files_done, 5);
        assert_eq!(recorded.files_total, 12);
    }

    #[test]
    fn a_later_report_overwrites_the_instance_s_entry() {
        let tracker: crate::progress::MigrationSyncTracker = Arc::default();
        let instance = InstanceId::new("site", "web", 0);
        let sink = migration_progress_writer(tracker.clone(), instance.clone(), 1, 1);

        sink.report(1, 4);
        sink.report(4, 4);

        assert_eq!(tracker.read().get(&instance).unwrap().files_done, 4);
    }

    struct UnusedEngine;
    impl SyncEngine for UnusedEngine {
        fn name(&self) -> &str {
            "unused"
        }
        fn sync<'a>(
            &'a self,
            _src: &'a std::path::Path,
            _peer: std::net::SocketAddr,
            _volume: &'a VolumeId,
            _generation: u64,
            _staging: Option<String>,
            _progress: crate::progress::ProgressSink,
        ) -> BoxFuture<'a, Result<crate::delta::SyncStats>> {
            unimplemented!("finish_sync tests never actually call sync")
        }
    }

    fn job_with_tracker(
        tracker: crate::progress::MigrationSyncTracker,
        instance: InstanceId,
    ) -> MigrationJob<'static> {
        MigrationJob {
            instance,
            source_node: "src".into(),
            target_node: "dst".into(),
            target_addr: "127.0.0.1:0".parse().unwrap(),
            volumes: Vec::new(),
            registry: None,
            engine: Box::leak(Box::new(UnusedEngine)),
            keys: cl_raft::throwaway_key(),
            control: Box::leak(Box::new(AlwaysOk)),
            sync_progress: Some(tracker),
            transfer_gate: Arc::default(),
            parallelism: None,
        }
    }

    // A `sync_all_inner` failure partway through must not leave the progress entry
    // stuck in the tracker (the web UI would show "still syncing" forever).
    #[test]
    fn finish_sync_clears_the_tracker_entry_on_success_and_on_failure() {
        let instance = InstanceId::new("site", "web", 0);

        let tracker: crate::progress::MigrationSyncTracker = Arc::default();
        tracker.write().insert(
            instance.clone(),
            crate::progress::MigrationSyncProgress {
                volume_index: 1,
                volume_count: 2,
                files_done: 0,
                files_total: 0,
            },
        );
        let job = job_with_tracker(tracker.clone(), instance.clone());
        let result = finish_sync(&job, Ok(Touched::new()));
        assert!(result.is_ok());
        assert!(
            tracker.read().get(&instance).is_none(),
            "success path must clear the tracker entry"
        );

        // Failure path: an early `?` must not skip the cleanup.
        let tracker: crate::progress::MigrationSyncTracker = Arc::default();
        tracker.write().insert(
            instance.clone(),
            crate::progress::MigrationSyncProgress {
                volume_index: 1,
                volume_count: 2,
                files_done: 0,
                files_total: 0,
            },
        );
        let job = job_with_tracker(tracker.clone(), instance.clone());
        let err = DriveError::VolumeNotFound {
            volume: VolumeId::new("drive", "missing"),
        };
        let result = finish_sync(&job, Err(err));
        assert!(
            result.is_err(),
            "finish_sync must hand back the original error"
        );
        assert!(
            tracker.read().get(&instance).is_none(),
            "failure path must also clear the tracker entry"
        );
    }
}
