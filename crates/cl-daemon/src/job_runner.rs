//! Scheduled jobs (`x-clouduler.schedule`).
//!
//! Two parts, both in one loop on every node:
//!
//! - The leader turns a due tick into a claimed run (`Request::ClaimJobRun`). The claim goes
//!   through raft and a tick at or behind the job's cursor is refused, so a leader change cannot
//!   fire a tick twice. Ticks the cluster slept through are dropped once older than the
//!   schedule's `catchup`, and several missed ticks collapse into one run. The leader also fails
//!   a run whose node vanished or never reported back.
//! - A schedule that names an `action` runs here: the node holding the service's first instance
//!   runs the action in its container. A job's own container is run by `cl_sched::jobs`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use cl_config::StackFile;
use cl_raft::node::ClusterNode;
use cl_raft::state::{job_key, ClusterState, DesiredState, JobRun, JobRunStatus, Request};
use tracing::{debug, info, warn};

const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// A claimed run its node did not start within this long is failed.
const PENDING_GRACE_SECS: i64 = 5 * 60;
/// A running job gets its `timeout` plus this before the leader gives up on a silent node.
const REPORT_GRACE_SECS: i64 = 2 * 60;
/// No action may run longer (see `cl_config::ServiceAction`), so a silent one is lost after this.
const ACTION_REPORT_SECS: i64 = 10 * 60;

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Every scheduled service of every deployed stack the cluster is allowed to run now.
fn scheduled(state: &ClusterState) -> Vec<(String, String, cl_config::Schedule)> {
    scheduled_in(state, true)
}

/// Like `scheduled`; `respect_emergency` false lists the stacks emergency mode holds back too.
fn scheduled_in(
    state: &ClusterState,
    respect_emergency: bool,
) -> Vec<(String, String, cl_config::Schedule)> {
    let mut out = Vec::new();
    for (name, stack) in &state.stacks {
        if respect_emergency && !state.emergency_allows(name) {
            continue;
        }
        let Ok(file) = StackFile::parse_shared(&stack.spec) else {
            continue;
        };
        for (service, svc) in &file.services {
            if let Some(schedule) = svc.schedule() {
                out.push((name.clone(), service.clone(), schedule.clone()));
            }
        }
    }
    out
}

/// What the leader submits now: claims for due ticks, failures for runs nobody is minding, and
/// cleanup for jobs whose schedule is gone.
pub(crate) fn leader_requests(state: &ClusterState, now: i64) -> Vec<Request> {
    let mut out = Vec::new();
    let jobs = scheduled(state);
    for (stack, service, schedule) in &jobs {
        let Ok(compiled) = schedule.compile() else {
            continue;
        };
        let Some(assignment) = state.job_runner(stack, service) else {
            continue;
        };
        // A stopped stack does not run its schedule; it resumes with the next tick.
        if assignment.desired != DesiredState::Running
            || state.unreachable.contains(&assignment.node)
            || state.docker_down.contains(&assignment.node)
        {
            continue;
        }
        let key = job_key(stack, service);
        let cursor = state.jobs.get(&key).map_or(0, |j| j.last_scheduled);
        let deployed = state.stacks.get(stack).map_or(0, |s| s.deployed_at);
        let from = cursor
            .max(deployed)
            .max(now - schedule.catchup().as_secs() as i64);
        if let Some(tick) = compiled.latest_in(from, now) {
            out.push(Request::ClaimJobRun {
                stack: stack.clone(),
                service: service.clone(),
                node: assignment.node.clone(),
                scheduled_at: tick,
                manual: false,
                at: now,
            });
        }
    }

    // Emergency mode holds other stacks back without changing their schedules: their history
    // and claimed ticks must survive it, or a tick could fire twice once it ends.
    let jobs = scheduled_in(state, false);
    for (key, job) in &state.jobs {
        let Some((stack, service)) = key.split_once('.') else {
            continue;
        };
        let schedule = jobs
            .iter()
            .find(|(s, v, _)| s == stack && v == service)
            .map(|(_, _, sch)| sch);
        let Some(schedule) = schedule else {
            // Only forget a job whose stack still parses: a broken deploy must not erase history.
            if state.stacks.contains_key(stack)
                && state
                    .stacks
                    .get(stack)
                    .is_some_and(|s| StackFile::parse_shared(&s.spec).is_ok())
            {
                out.push(Request::RemoveJob {
                    stack: stack.to_string(),
                    service: service.to_string(),
                });
            }
            continue;
        };
        for run in job.runs.iter().filter(|r| r.status.is_active()) {
            if let Some(message) = abandoned(state, run, schedule, now, stack, service) {
                out.push(Request::FinishJobRun {
                    stack: stack.to_string(),
                    service: service.to_string(),
                    id: run.id,
                    ok: false,
                    exit_code: None,
                    message,
                    at: now,
                });
            }
        }
    }
    out
}

/// Why nobody is going to finish this run, if so.
fn abandoned(
    state: &ClusterState,
    run: &JobRun,
    schedule: &cl_config::Schedule,
    now: i64,
    stack: &str,
    service: &str,
) -> Option<String> {
    if state.unreachable.contains(&run.node) || !state.nodes.contains_key(&run.node) {
        return Some(format!("node {} was lost during the run", run.node));
    }
    // The instance moved: the old node no longer minds the job and the new one was never asked.
    if let Some(now_on) = state.job_runner(stack, service).map(|a| &a.node) {
        if *now_on != run.node {
            return Some(format!(
                "the job moved from node {} to {} during the run",
                run.node, now_on
            ));
        }
    }
    match run.status {
        JobRunStatus::Pending if now - run.queued_at > PENDING_GRACE_SECS => Some(format!(
            "node {} did not start it within {} minutes",
            run.node,
            PENDING_GRACE_SECS / 60
        )),
        JobRunStatus::Running => {
            let limit = if schedule.action.is_some() {
                ACTION_REPORT_SECS
            } else {
                schedule.timeout().as_secs() as i64 + REPORT_GRACE_SECS
            };
            let started = run.started_at.unwrap_or(run.queued_at);
            (now - started > limit)
                .then(|| format!("node {} stopped reporting on the run", run.node))
        }
        _ => None,
    }
}

type InFlight = Arc<parking_lot::Mutex<BTreeSet<(String, u64)>>>;

/// Run on every node: the leader's part, and this node's scheduled actions.
pub async fn run(cluster: Arc<ClusterNode>, docker: cl_docker::DockerHandle, node: String) {
    let in_flight: InFlight = Default::default();
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        ticker.tick().await;
        let state = cluster.snapshot().await;
        let now = unix_now();
        if cluster.is_leader() {
            for request in leader_requests(&state, now) {
                if let Err(e) = cluster.submit(request).await {
                    warn!(error = %e, "could not record a scheduled job step");
                }
            }
        }
        run_actions(&cluster, &docker, &node, &state, &in_flight).await;
    }
}

/// Start the claimed action runs of this node, and fail the ones a restart orphaned.
async fn run_actions(
    cluster: &Arc<ClusterNode>,
    docker: &cl_docker::DockerHandle,
    node: &str,
    state: &ClusterState,
    in_flight: &InFlight,
) {
    let mine: Vec<(&str, &JobRun)> = state
        .jobs
        .iter()
        .flat_map(|(key, job)| job.runs.iter().map(move |r| (key.as_str(), r)))
        .filter(|(_, r)| r.status.is_active() && r.node == node)
        .collect();
    if mine.is_empty() {
        return;
    }
    let jobs = scheduled(state);
    for (key, run) in mine {
        let Some((stack, service)) = key.split_once('.') else {
            continue;
        };
        let Some((_, _, schedule)) = jobs.iter().find(|(s, v, _)| s == stack && v == service)
        else {
            continue;
        };
        // A job's own container is cl_sched's.
        let Some(action_name) = schedule.action.clone() else {
            continue;
        };
        let flight = (key.to_string(), run.id);
        if in_flight.lock().contains(&flight) {
            continue;
        }
        let finish = |ok: bool, message: String| Request::FinishJobRun {
            stack: stack.to_string(),
            service: service.to_string(),
            id: run.id,
            ok,
            exit_code: None,
            message,
            at: unix_now(),
        };
        if run.status == JobRunStatus::Running {
            // Started by a daemon that has since restarted.
            let _ = cluster
                .submit(finish(false, "interrupted by a restart of the node".into()))
                .await;
            continue;
        }
        let action = StackFile::parse(&state.stacks[stack].spec)
            .ok()
            .and_then(|f| f.services.get(service).cloned())
            .and_then(|s| s.x_clouduler)
            .and_then(|x| x.actions.get(&action_name).cloned());
        let Some(action) = action else {
            let _ = cluster
                .submit(finish(false, format!("no action {action_name:?}")))
                .await;
            continue;
        };
        let Some(instance) = state.job_runner(stack, service).map(|a| a.instance.clone()) else {
            continue;
        };
        in_flight.lock().insert(flight.clone());
        let started = cluster
            .submit(Request::StartJobRun {
                stack: stack.to_string(),
                service: service.to_string(),
                id: run.id,
                at: unix_now(),
            })
            .await;
        if started.is_err() {
            in_flight.lock().remove(&flight);
            continue;
        }
        info!(%instance, action = %action_name, "running a scheduled action");
        let cluster = cluster.clone();
        let docker = docker.clone();
        let in_flight = in_flight.clone();
        let (stack, service, id) = (stack.to_string(), service.to_string(), run.id);
        tokio::spawn(async move {
            let outcome = match docker.get().await {
                Some(docker) => {
                    cl_api::routes::instances::run_action_local(&docker, &instance, &action).await
                }
                None => Err("docker is not available on this node".to_string()),
            };
            debug!(%instance, ?outcome, "scheduled action ended");
            let (ok, message) = match outcome {
                Ok(()) => (true, String::new()),
                Err(e) => (false, e),
            };
            let sent = cluster
                .submit(Request::FinishJobRun {
                    stack,
                    service,
                    id,
                    ok,
                    exit_code: None,
                    message,
                    at: unix_now(),
                })
                .await;
            if let Err(e) = sent {
                warn!(error = %e, "could not record how a scheduled action ended");
            }
            in_flight.lock().remove(&flight);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cl_raft::ids::InstanceId;
    use cl_raft::state::{DesiredState, NodeState, Role};

    const SPEC: &str = "services:\n  j:\n    image: x\n    x-clouduler:\n      schedule:\n        cron: \"*/10 * * * *\"\n        catchup: 5m\n";

    fn state() -> ClusterState {
        let mut s = ClusterState::default();
        let node = NodeState::new(
            "n1",
            uuid::Uuid::new_v4(),
            Role::Manager,
            "10.0.0.1:7373".parse().unwrap(),
        );
        s.apply(&Request::UpsertNode(node));
        s.apply(&Request::DeployStack {
            name: "s".into(),
            spec: SPEC.into(),
            at: 1_000,
        });
        s.apply(&Request::Assign {
            instance: InstanceId::new("s", "j", 0),
            node: "n1".into(),
            drives: Default::default(),
        });
        s
    }

    fn claim_of(requests: &[Request]) -> Option<i64> {
        requests.iter().find_map(|r| match r {
            Request::ClaimJobRun { scheduled_at, .. } => Some(*scheduled_at),
            _ => None,
        })
    }

    #[test]
    fn a_due_tick_is_claimed_once_and_not_again() {
        let mut s = state();
        // 1_200 is a tick (multiple of 600); 1_230 is shortly after it.
        let first = leader_requests(&s, 1_230);
        assert_eq!(claim_of(&first), Some(1_200));
        for r in &first {
            assert!(s.apply(r).is_ok());
        }
        // A second leader pass, or a new leader, sees the claimed cursor and does nothing.
        assert_eq!(claim_of(&leader_requests(&s, 1_240)), None);
        assert_eq!(claim_of(&leader_requests(&s, 1_790)), None);
        assert_eq!(claim_of(&leader_requests(&s, 1_800)), Some(1_800));
    }

    #[test]
    fn ticks_missed_beyond_the_catch_up_window_are_dropped_and_recent_ones_collapse() {
        let s = state();
        // Down from 1_000 to 2_500: ticks 1_200, 1_800, 2_400. Only the latest within 5 minutes fires.
        assert_eq!(claim_of(&leader_requests(&s, 2_500)), Some(2_400));
        // Back after the window of the last tick: nothing fires until the next tick.
        assert_eq!(claim_of(&leader_requests(&s, 2_400 + 301)), None);
    }

    #[test]
    fn a_tick_before_the_stack_was_deployed_does_not_fire() {
        let s = state();
        // Deployed at 1_000: a tick at 600 never fires even inside the catch-up window.
        assert_eq!(claim_of(&leader_requests(&s, 1_050)), None);
    }

    #[test]
    fn a_stopped_stack_or_an_unreachable_node_holds_the_schedule() {
        let mut s = state();
        s.apply(&Request::SetDesiredState {
            instance: InstanceId::new("s", "j", 0),
            desired: DesiredState::Stopped,
        });
        assert!(leader_requests(&s, 1_230).is_empty());
        s.apply(&Request::SetDesiredState {
            instance: InstanceId::new("s", "j", 0),
            desired: DesiredState::Running,
        });
        s.apply(&Request::SetReachable {
            node: "n1".into(),
            reachable: false,
        });
        assert!(leader_requests(&s, 1_230).is_empty());
    }

    #[test]
    fn a_run_on_a_lost_node_or_one_that_never_started_is_failed() {
        let mut s = state();
        for r in leader_requests(&s, 1_230) {
            s.apply(&r);
        }
        // Pending, but not for long yet.
        assert!(leader_requests(&s, 1_300)
            .iter()
            .all(|r| !matches!(r, Request::FinishJobRun { .. })));
        let late = leader_requests(&s, 1_230 + PENDING_GRACE_SECS + 1);
        assert!(late
            .iter()
            .any(|r| matches!(r, Request::FinishJobRun { ok: false, .. })));
        // A lost node fails it at once.
        s.apply(&Request::SetReachable {
            node: "n1".into(),
            reachable: false,
        });
        let lost = leader_requests(&s, 1_300);
        assert!(lost.iter().any(
            |r| matches!(r, Request::FinishJobRun { message, .. } if message.contains("was lost"))
        ));
    }

    #[test]
    fn a_pending_run_is_failed_at_once_when_its_instance_moved() {
        let mut s = state();
        for r in leader_requests(&s, 1_230) {
            s.apply(&r);
        }
        let node = NodeState::new(
            "n2",
            uuid::Uuid::new_v4(),
            Role::Manager,
            "10.0.0.2:7373".parse().unwrap(),
        );
        s.apply(&Request::UpsertNode(node));
        s.apply(&Request::Assign {
            instance: InstanceId::new("s", "j", 0),
            node: "n2".into(),
            drives: Default::default(),
        });
        let moved = leader_requests(&s, 1_240);
        assert!(moved.iter().any(|r| matches!(
            r,
            Request::FinishJobRun { ok: false, message, .. } if message.contains("moved")
        )));
    }

    #[test]
    fn a_running_job_is_failed_after_its_timeout_and_the_report_grace() {
        let mut s = state();
        for r in leader_requests(&s, 1_230) {
            s.apply(&r);
        }
        s.apply(&Request::StartJobRun {
            stack: "s".into(),
            service: "j".into(),
            id: 0,
            at: 1_231,
        });
        let timeout = cl_config::DEFAULT_JOB_TIMEOUT.as_secs() as i64;
        let fine = leader_requests(&s, 1_231 + timeout);
        assert!(fine
            .iter()
            .all(|r| !matches!(r, Request::FinishJobRun { .. })));
        let stuck = leader_requests(&s, 1_231 + timeout + REPORT_GRACE_SECS + 1);
        assert!(stuck
            .iter()
            .any(|r| matches!(r, Request::FinishJobRun { ok: false, .. })));
    }

    #[test]
    fn emergency_mode_does_not_forget_the_history_of_held_back_stacks() {
        let mut s = state();
        for r in leader_requests(&s, 1_230) {
            s.apply(&r);
        }
        s.emergency_stacks = ["other".to_string()].into();
        assert!(leader_requests(&s, 1_300)
            .iter()
            .all(|r| !matches!(r, Request::RemoveJob { .. })));
    }

    #[test]
    fn the_history_of_a_job_that_lost_its_schedule_is_forgotten() {
        let mut s = state();
        for r in leader_requests(&s, 1_230) {
            s.apply(&r);
        }
        s.apply(&Request::DeployStack {
            name: "s".into(),
            spec: "services:\n  j:\n    image: x\n".into(),
            at: 2_000,
        });
        let requests = leader_requests(&s, 2_100);
        assert!(requests
            .iter()
            .any(|r| matches!(r, Request::RemoveJob { .. })));
    }
}
