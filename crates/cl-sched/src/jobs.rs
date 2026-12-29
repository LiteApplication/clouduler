//! Running a scheduled job's container (`x-clouduler.schedule` without `action`).
//!
//! The leader claims a run through raft (`Request::ClaimJobRun`) on the node holding the job's
//! instance. That node starts the container from the instance's normal target, waits for it to
//! exit and reports how it went. Everything is derived from the replicated run and from docker on
//! each pass, so a daemon restart in the middle of a run picks it up again.

use std::collections::BTreeSet;
use std::time::Duration;

use cl_config::Schedule;
use cl_docker::{ContainerState, Docker, RunState};
use cl_raft::node::ClusterNode;
use cl_raft::state::{ClusterState, DesiredState, JobRun, JobRunStatus, Request};
use tracing::{debug, info, warn};

use crate::progress::unix_now;
use crate::reconcile::{StepErrors, Target, LABEL_REVISION};

/// How long a stopped job container gets to shut down once its timeout passed.
const KILL_GRACE: Duration = Duration::from_secs(10);
/// How long a started run may have no container at all (an image pull, a slow create) before it
/// counts as vanished.
const MISSING_GRACE_SECS: i64 = 5 * 60;

/// What this node should do about one job instance right now.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// No run here: keep a finished run's container for its logs, create nothing.
    Idle,
    /// A claimed run: clear the last run's container and start.
    Begin { id: u64 },
    /// The run is going or is about to be created; leave the container as it is.
    Hold,
    /// The run is over. `kill` stops a container that outlived its timeout first.
    Finish {
        id: u64,
        ok: bool,
        exit_code: Option<i64>,
        message: String,
        kill: bool,
    },
}

/// The pure part: the run `job` has for this node, the container found for it and the
/// last step error decide the step.
pub(crate) fn decide(
    run: Option<&JobRun>,
    container: Option<&ContainerState>,
    step_error: Option<&str>,
    schedule: &Schedule,
    now: i64,
) -> Step {
    let Some(run) = run else {
        return Step::Idle;
    };
    if run.status == JobRunStatus::Pending {
        return Step::Begin { id: run.id };
    }
    let timeout = schedule.timeout();
    let timed_out = run
        .started_at
        .is_some_and(|at| now.saturating_sub(at) > timeout.as_secs() as i64);
    let timeout_message = || format!("timed out after {}", humantime::format_duration(timeout));
    let done = |ok, exit_code, message: String, kill| Step::Finish {
        id: run.id,
        ok,
        exit_code,
        message,
        kill,
    };
    match container {
        Some(c) if c.running || matches!(c.status, RunState::Restarting | RunState::Stopping) => {
            if timed_out {
                done(false, None, timeout_message(), true)
            } else {
                Step::Hold
            }
        }
        // Created but never started: the start failed or is still coming.
        Some(c) if c.status == RunState::Created => match (&c.error, timed_out) {
            (Some(e), _) => done(false, None, e.clone(), false),
            (None, true) => done(false, None, timeout_message(), false),
            _ => Step::Hold,
        },
        Some(c) => {
            let ok = c.exit_code == Some(0);
            let message = match (ok, c.exit_code, &c.error) {
                (true, ..) => String::new(),
                (_, _, Some(e)) if !e.is_empty() => e.clone(),
                (_, Some(code), _) if c.oom_killed => format!("exit code {code}, out of memory"),
                (_, Some(code), _) => format!("exit code {code}"),
                _ => "the container ended without an exit code".to_string(),
            };
            done(ok, c.exit_code, message, false)
        }
        None => {
            let vanished = run
                .started_at
                .is_some_and(|at| now.saturating_sub(at) > MISSING_GRACE_SECS);
            match (step_error, timed_out) {
                (Some(e), _) => done(false, None, e.to_string(), false),
                (None, true) => done(false, None, timeout_message(), false),
                (None, false) if vanished => {
                    done(false, None, "the container disappeared".to_string(), false)
                }
                _ => Step::Hold,
            }
        }
    }
}

/// Move this node's job instances along. `job_targets` are the targets of every job instance
/// assigned here; those that should exist go into `targets` (running while their run is going,
/// stopped otherwise), and `actual` loses a container that is about to be replaced.
pub(crate) struct Ctx<'a> {
    pub node: &'a str,
    pub cluster: &'a ClusterNode,
    pub docker: &'a Docker,
    pub step_errors: &'a StepErrors,
    pub state: &'a ClusterState,
    /// False while the node is fenced: nothing is started.
    pub open: bool,
}

pub(crate) async fn drive(
    ctx: &Ctx<'_>,
    job_targets: Vec<(Target, Schedule)>,
    actual: &mut Vec<ContainerState>,
    targets: &mut Vec<Target>,
) {
    let Ctx {
        node,
        cluster,
        docker,
        step_errors,
        state,
        open,
    } = *ctx;
    let now = unix_now();
    for (mut target, schedule) in job_targets {
        let id = target.assignment.instance.clone();
        let name = id.container_name();
        let run = state
            .job_of(&id)
            .and_then(|job| job.active())
            .filter(|run| run.node == node && run.status.is_active())
            // A fenced node starts nothing; its run is the leader's to fail.
            .filter(|_| open && target.assignment.desired == DesiredState::Running);
        let found = actual
            .iter()
            .find(|c| {
                c.labels.get(cl_docker::LABEL_INSTANCE).map(String::as_str) == Some(&id.to_string())
            })
            .cloned();
        // The listing carries no exit code, so an ended run's container is inspected.
        let found = match found {
            Some(c) if run.is_some() && !c.running => match docker.inspect(&name).await {
                Ok(full) => full,
                Err(e) => {
                    warn!(instance = %id, error = %e, "could not inspect the job container");
                    // Out of both lists, the diff leaves it alone until the next pass.
                    actual.retain(|a| a.id != c.id);
                    continue;
                }
            },
            other => other,
        };
        let step_error = step_errors.read().await.get(&id).cloned();
        let step = decide(run, found.as_ref(), step_error.as_deref(), &schedule, now);
        debug!(instance = %id, ?step, "job step");
        match step {
            Step::Idle => {
                target.assignment.desired = DesiredState::Stopped;
                if found.is_some() {
                    targets.push(target);
                }
            }
            Step::Begin { id: run_id } => {
                if found.is_some() {
                    if let Err(e) = docker.remove(&name, true).await {
                        warn!(instance = %id, error = %e, "could not clear the last job container");
                        continue;
                    }
                    actual.retain(|c| {
                        c.labels.get(cl_docker::LABEL_INSTANCE).map(String::as_str)
                            != Some(&id.to_string())
                    });
                }
                step_errors.write().await.remove(&id);
                let started = cluster
                    .submit(Request::StartJobRun {
                        stack: id.stack.clone(),
                        service: id.service.clone(),
                        id: run_id,
                        at: now,
                    })
                    .await;
                match started {
                    Ok(_) => {
                        info!(instance = %id, run = run_id, "starting a scheduled run");
                        target.assignment.desired = DesiredState::Running;
                        targets.push(target);
                    }
                    Err(e) => {
                        warn!(instance = %id, error = %e, "could not record the job run start")
                    }
                }
            }
            Step::Hold => {
                target.assignment.desired = DesiredState::Running;
                // A redeploy during a run must not recreate the container under it.
                if let Some(rev) = found
                    .as_ref()
                    .and_then(|c| c.labels.get(LABEL_REVISION))
                    .and_then(|r| r.parse().ok())
                {
                    target.revision = rev;
                }
                targets.push(target);
            }
            Step::Finish {
                id: run_id,
                ok,
                exit_code,
                message,
                kill,
            } => {
                if kill {
                    if let Err(e) = docker.stop(&name, KILL_GRACE).await {
                        warn!(instance = %id, error = %e, "could not stop a job that timed out");
                    }
                }
                let sent = cluster
                    .submit(Request::FinishJobRun {
                        stack: id.stack.clone(),
                        service: id.service.clone(),
                        id: run_id,
                        ok,
                        exit_code,
                        message,
                        at: now,
                    })
                    .await;
                if let Err(e) = sent {
                    warn!(instance = %id, error = %e, "could not record how the job run ended");
                }
                target.assignment.desired = DesiredState::Stopped;
                if found.is_some() {
                    targets.push(target);
                }
            }
        }
    }
}

/// Names of the containers a node keeps objects for even while a job is idle.
pub(crate) fn job_names(job_targets: &[(Target, Schedule)]) -> BTreeSet<String> {
    job_targets
        .iter()
        .map(|(t, _)| t.assignment.instance.container_name())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn schedule() -> Schedule {
        Schedule {
            cron: "@daily".into(),
            timezone: None,
            action: None,
            timeout: Some(Duration::from_secs(60)),
            catchup: None,
        }
    }

    fn run(status: JobRunStatus, started_at: Option<i64>) -> JobRun {
        JobRun {
            id: 4,
            trigger: cl_raft::state::JobTrigger::Schedule,
            scheduled_at: 0,
            node: "n1".into(),
            queued_at: 0,
            status,
            started_at,
            finished_at: None,
            exit_code: None,
            message: String::new(),
        }
    }

    fn container(status: RunState, exit_code: Option<i64>) -> ContainerState {
        ContainerState {
            id: "c".into(),
            image: "img".into(),
            image_digest: None,
            running: status == RunState::Running,
            status,
            health: None,
            exit_code,
            labels: HashMap::new(),
            started_at: None,
            networks: Default::default(),
            oom_killed: false,
            restart_count: 0,
            restart_limit: None,
            finished_at: None,
            memory_limit_bytes: None,
            error: None,
            health_window_secs: None,
        }
    }

    #[test]
    fn nothing_to_run_is_idle() {
        assert_eq!(decide(None, None, None, &schedule(), 100), Step::Idle);
    }

    #[test]
    fn a_claimed_run_begins() {
        let r = run(JobRunStatus::Pending, None);
        assert_eq!(
            decide(Some(&r), None, None, &schedule(), 100),
            Step::Begin { id: 4 }
        );
    }

    #[test]
    fn a_running_container_is_left_alone_until_its_timeout() {
        let r = run(JobRunStatus::Running, Some(100));
        let c = container(RunState::Running, None);
        assert_eq!(
            decide(Some(&r), Some(&c), None, &schedule(), 150),
            Step::Hold
        );
        let Step::Finish {
            ok, kill, message, ..
        } = decide(Some(&r), Some(&c), None, &schedule(), 161)
        else {
            panic!("expected a finish");
        };
        assert!(!ok && kill);
        assert_eq!(message, "timed out after 1m");
    }

    #[test]
    fn an_exited_container_decides_the_outcome() {
        let r = run(JobRunStatus::Running, Some(100));
        let ok = decide(
            Some(&r),
            Some(&container(RunState::Exited, Some(0))),
            None,
            &schedule(),
            110,
        );
        assert_eq!(
            ok,
            Step::Finish {
                id: 4,
                ok: true,
                exit_code: Some(0),
                message: String::new(),
                kill: false
            }
        );
        let bad = decide(
            Some(&r),
            Some(&container(RunState::Exited, Some(3))),
            None,
            &schedule(),
            110,
        );
        assert_eq!(
            bad,
            Step::Finish {
                id: 4,
                ok: false,
                exit_code: Some(3),
                message: "exit code 3".into(),
                kill: false
            }
        );
    }

    #[test]
    fn a_missing_container_waits_unless_a_step_failed_or_time_ran_out() {
        let r = run(JobRunStatus::Running, Some(100));
        assert_eq!(decide(Some(&r), None, None, &schedule(), 110), Step::Hold);
        let Step::Finish { message, ok, .. } =
            decide(Some(&r), None, Some("no such image"), &schedule(), 110)
        else {
            panic!("expected a finish");
        };
        assert!(!ok);
        assert_eq!(message, "no such image");
        assert!(matches!(
            decide(Some(&r), None, None, &schedule(), 400),
            Step::Finish { ok: false, .. }
        ));
    }

    #[test]
    fn a_container_that_vanished_mid_run_fails_the_run_without_waiting_for_the_timeout() {
        let r = run(JobRunStatus::Running, Some(100));
        let long = Schedule {
            timeout: Some(Duration::from_secs(3600)),
            ..schedule()
        };
        let Step::Finish { ok, message, .. } =
            decide(Some(&r), None, None, &long, 100 + MISSING_GRACE_SECS + 1)
        else {
            panic!("expected a finish");
        };
        assert!(!ok);
        assert!(message.contains("disappeared"));
    }
}
