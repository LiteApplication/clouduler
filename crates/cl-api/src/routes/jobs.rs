//! `/api/stacks/{name}/jobs`: the scheduled services of a stack and how their runs went.

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use cl_config::StackFile;
use cl_raft::state::{job_key, DesiredState, JobRun};
use cl_raft::Request as ClusterRequest;
use serde::Serialize;

use crate::auth::{Identity, RequireAdmin};
use crate::error::ApiError;
use crate::server::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/stacks/{name}/jobs", get(list))
        .route("/api/stacks/{name}/jobs/{service}/run", post(run_now))
}

#[derive(Serialize)]
struct JobSummary {
    service: String,
    cron: String,
    timezone: Option<String>,
    /// The action run on each tick; absent for a job that runs its own container.
    action: Option<String>,
    /// Unix seconds of the next tick, absent when the schedule never fires.
    next_run: Option<i64>,
    /// Newest first.
    runs: Vec<JobRun>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn list(
    _identity: Identity,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<Vec<JobSummary>>, ApiError> {
    let cluster = state.cluster.snapshot().await;
    let stack = cluster
        .stacks
        .get(&name)
        .ok_or_else(|| ApiError::NotFound(format!("no stack {name}")))?;
    let file = StackFile::parse(&stack.spec).map_err(|e| ApiError::Internal(e.to_string()))?;
    let at = now();
    let out = file
        .services
        .iter()
        .filter_map(|(service, svc)| Some((service, svc.schedule()?)))
        .map(|(service, schedule)| JobSummary {
            service: service.clone(),
            cron: schedule.cron.clone(),
            timezone: schedule.timezone.clone(),
            action: schedule.action.clone(),
            next_run: schedule.compile().ok().and_then(|c| c.next_after(at)),
            runs: cluster
                .jobs
                .get(&job_key(&name, service))
                .map(|j| j.runs.clone())
                .unwrap_or_default(),
        })
        .collect();
    Ok(Json(out))
}

/// Starts a run now, outside the schedule. Refused while one is going.
async fn run_now(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path((name, service)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let cluster = state.cluster.snapshot().await;
    let stack = cluster
        .stacks
        .get(&name)
        .ok_or_else(|| ApiError::NotFound(format!("no stack {name}")))?;
    let file = StackFile::parse(&stack.spec).map_err(|e| ApiError::Internal(e.to_string()))?;
    if file
        .services
        .get(&service)
        .and_then(|s| s.schedule())
        .is_none()
    {
        return Err(ApiError::NotFound(format!("{service} has no schedule")));
    }
    let runner = cluster
        .job_runner(&name, &service)
        .ok_or_else(|| ApiError::BadRequest(format!("{service} is not placed on a node yet")))?;
    if runner.desired != DesiredState::Running {
        return Err(ApiError::BadRequest(format!("{name} is stopped")));
    }
    let at = now();
    let response = state
        .cluster
        .submit(ClusterRequest::ClaimJobRun {
            stack: name,
            service,
            node: runner.node.clone(),
            scheduled_at: at,
            manual: true,
            at,
        })
        .await
        .map_err(ApiError::not_leader)?;
    match response.error {
        Some(e) => Err(ApiError::Conflict(e)),
        None => Ok(Json(serde_json::json!({ "ok": true }))),
    }
}
