//! Scheduled jobs (`x-clouduler.schedule`): which ticks were claimed and how each run went.
//!
//! The leader claims a tick through raft, so a leader change cannot fire it twice: the
//! cursor only moves forward and a claim at or behind it is refused. The node holding the
//! job's instance then starts and finishes the run.

use super::*;

/// How many runs of one job are kept, newest first.
pub const MAX_JOB_RUNS: usize = 10;
/// Longest `JobRun::message`, in characters.
pub const MAX_JOB_MESSAGE: usize = 400;

/// `stack.service`: how `ClusterState::jobs` is keyed.
pub fn job_key(stack: &str, service: &str) -> String {
    format!("{stack}.{service}")
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
pub struct JobState {
    /// The latest tick (unix seconds) a run was claimed for. Ticks at or before it never fire again.
    #[serde(default)]
    pub last_scheduled: i64,
    /// Id of the next run: ids only grow, so a late report cannot touch a newer run.
    #[serde(default)]
    pub next_id: u64,
    /// Newest first, at most `MAX_JOB_RUNS`.
    #[serde(default)]
    pub runs: Vec<JobRun>,
}

impl JobState {
    pub fn active(&self) -> Option<&JobRun> {
        self.runs.iter().find(|r| r.status.is_active())
    }

    pub fn latest_finished(&self) -> Option<&JobRun> {
        self.runs
            .iter()
            .find(|r| !r.status.is_active() && r.status != JobRunStatus::Skipped)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
pub struct JobRun {
    pub id: u64,
    pub trigger: JobTrigger,
    /// The tick this run is for; the time of the click for a manual run.
    pub scheduled_at: i64,
    /// The node that runs it: where the job's instance is placed.
    pub node: String,
    pub status: JobRunStatus,
    /// When the run was claimed. A catch-up run's `scheduled_at` can be much older.
    #[serde(default)]
    pub queued_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub exit_code: Option<i64>,
    /// Why it failed or was skipped; empty otherwise.
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum JobTrigger {
    Schedule,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum JobRunStatus {
    /// Claimed, not yet picked up by its node.
    Pending,
    Running,
    Succeeded,
    Failed,
    /// A tick that came while the previous run was still going.
    Skipped,
}

impl JobRunStatus {
    pub fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::Running)
    }
}

impl ClusterState {
    pub(super) fn apply_jobs(&mut self, req: &Request) -> Result<(), String> {
        match req {
            Request::ClaimJobRun {
                stack,
                service,
                node,
                scheduled_at,
                manual,
                at,
            } => {
                if !self.stacks.contains_key(stack) {
                    return Err(format!("unknown stack {stack}"));
                }
                if !self.nodes.contains_key(node) {
                    return Err(format!("unknown node {node}"));
                }
                let job = self.jobs.entry(job_key(stack, service)).or_default();
                if !manual {
                    if *scheduled_at <= job.last_scheduled {
                        return Err(format!("{stack}.{service} already claimed that tick"));
                    }
                    job.last_scheduled = *scheduled_at;
                }
                let mut run = JobRun {
                    id: job.next_id,
                    trigger: if *manual {
                        JobTrigger::Manual
                    } else {
                        JobTrigger::Schedule
                    },
                    scheduled_at: *scheduled_at,
                    node: node.clone(),
                    status: JobRunStatus::Pending,
                    queued_at: *at,
                    started_at: None,
                    finished_at: None,
                    exit_code: None,
                    message: String::new(),
                };
                if job.active().is_some() {
                    if *manual {
                        return Err("a run is already in progress".to_string());
                    }
                    run.status = JobRunStatus::Skipped;
                    run.finished_at = Some(*at);
                    run.message = "the previous run was still going".to_string();
                    // A run of skips would push every real run out of the list: keep one.
                    if job
                        .runs
                        .first()
                        .is_some_and(|r| r.status == JobRunStatus::Skipped)
                    {
                        job.runs.remove(0);
                    }
                }
                job.next_id += 1;
                job.runs.insert(0, run);
                job.runs.truncate(MAX_JOB_RUNS);
                Ok(())
            }

            Request::StartJobRun {
                stack,
                service,
                id,
                at,
            } => {
                let run = self.job_run_mut(stack, service, *id)?;
                if run.status == JobRunStatus::Pending {
                    run.status = JobRunStatus::Running;
                    run.started_at = Some(*at);
                }
                Ok(())
            }

            Request::FinishJobRun {
                stack,
                service,
                id,
                ok,
                exit_code,
                message,
                at,
            } => {
                let run = self.job_run_mut(stack, service, *id)?;
                // A second report (the node and the leader both noticed) changes nothing.
                if run.status.is_active() {
                    run.status = if *ok {
                        JobRunStatus::Succeeded
                    } else {
                        JobRunStatus::Failed
                    };
                    run.started_at.get_or_insert(*at);
                    run.finished_at = Some(*at);
                    run.exit_code = *exit_code;
                    run.message = message.chars().take(MAX_JOB_MESSAGE).collect();
                }
                Ok(())
            }

            Request::RemoveJob { stack, service } => {
                self.jobs.remove(&job_key(stack, service));
                Ok(())
            }

            _ => unreachable!("not a job request"),
        }
    }

    fn job_run_mut(&mut self, stack: &str, service: &str, id: u64) -> Result<&mut JobRun, String> {
        self.jobs
            .get_mut(&job_key(stack, service))
            .and_then(|j| j.runs.iter_mut().find(|r| r.id == id))
            .ok_or_else(|| format!("{stack}.{service} has no run {id}"))
    }

    /// The instance that runs a scheduled service: its lowest numbered one.
    pub fn job_runner(&self, stack: &str, service: &str) -> Option<&Assignment> {
        self.assignments
            .values()
            .filter(|a| a.instance.stack == stack && a.instance.service == service)
            .min_by_key(|a| a.instance.index)
    }

    /// The scheduled job of an instance, when it has run before.
    pub fn job_of(&self, instance: &InstanceId) -> Option<&JobState> {
        self.jobs.get(&job_key(&instance.stack, &instance.service))
    }
}
