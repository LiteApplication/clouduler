//! `/api/restic/*`: restic drive backups: destinations, per-drive schedules, run history, snapshots, restore.
//!
//! Manual runs are a plain `RecordBackupRun` submit; `clouduler`'s `backup_runner::start_runner` polls for
//! `Running` runs. Restore needs a real local drive/docker, which this crate never touches (see
//! `drives.rs`), so it submits a `RestoreRequest` through raft and `backup_restore::start_restore_watcher`
//! on the node holding the drive executes it. `/api/events` streams `restore_requests`/`restic_runs`, so the ui polls from there.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cl_raft::ids::VolumeId;
use cl_raft::state::{
    BackupDestination, BackupDestinationKind, BackupRun, BackupRunOutcome, BackupTrigger,
    DriveBackupTarget, RestoreRequest, RestoreScope, RestoreStatus,
};
use cl_raft::Request as ClusterRequest;
use cl_restic::restic::SnapshotInfo;
use cl_secret::Sealed;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::internal::InternalAuth;
use crate::auth::{Identity, RequireAdmin};
use crate::error::ApiError;
use crate::server::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/restic/destinations",
            get(list_destinations).put(put_destination),
        )
        .route(
            "/api/restic/destinations/{id}",
            axum::routing::delete(remove_destination),
        )
        .route("/api/restic/targets", get(list_targets).put(put_target))
        .route(
            "/api/restic/targets/{id}",
            axum::routing::delete(remove_target),
        )
        .route("/api/restic/targets/{id}/run", post(run_target))
        .route("/api/restic/runs", get(list_runs))
        .route(
            "/api/restic/destinations/{id}/snapshots",
            get(list_snapshots),
        )
        .route(
            "/api/restic/internal/destinations/{id}/snapshots",
            get(internal_snapshots),
        )
        .route(
            "/api/restic/internal/destinations/{id}/ls",
            get(internal_ls),
        )
        .route(
            "/api/restic/internal/destinations/{id}/cat",
            get(internal_cat),
        )
        .route("/api/restic/restore/drive", post(restore_drive))
        .route("/api/restic/restore/volume", post(restore_volume))
        .route("/api/restic/restore/service", post(restore_service))
        .route("/api/restic/restore-requests", get(list_restore_requests))
}

#[derive(Serialize)]
struct DestinationSummary {
    id: String,
    name: String,
    kind: BackupDestinationKind,
    has_credentials: bool,
}

async fn list_destinations(
    _identity: Identity,
    State(state): State<AppState>,
) -> Json<Vec<DestinationSummary>> {
    let cluster_state = state.cluster.snapshot().await;
    Json(
        cluster_state
            .restic_destinations
            .values()
            .map(|d| DestinationSummary {
                id: d.id.clone(),
                name: d.name.clone(),
                kind: d.kind.clone(),
                has_credentials: d.credentials_secret.is_some(),
            })
            .collect(),
    )
}

#[derive(Deserialize)]
struct PutDestinationRequest {
    id: String,
    name: String,
    kind: BackupDestinationKind,
    /// Omitted on an existing destination keeps the current one; required on creation.
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    ssh_private_key: Option<String>,
    #[serde(default)]
    s3_access_key_id: Option<String>,
    #[serde(default)]
    s3_secret_access_key: Option<String>,
}

async fn put_destination(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Json(body): Json<PutDestinationRequest>,
) -> Result<StatusCode, ApiError> {
    // Before anything is sealed: a rejected destination must not leave orphaned secrets. The state machine checks the same rules.
    let probe = BackupDestination {
        id: body.id.clone(),
        name: body.name.clone(),
        kind: body.kind.clone(),
        password_secret: String::new(),
        credentials_secret: None,
    };
    cl_raft::backup_validate::validate_destination(&probe).map_err(ApiError::BadRequest)?;

    let cluster_state = state.cluster.snapshot().await;
    let existing = cluster_state.restic_destinations.get(&body.id).cloned();

    let key_guard = state.key.read().await;
    let key = key_guard
        .as_ref()
        .ok_or_else(|| ApiError::Conflict("this node holds no cluster key".into()))?;

    let password_secret = cl_restic::secret_names::password_secret_name(&body.id);
    match body.password {
        Some(password) => {
            seal_and_submit(&state, key, &password_secret, password.as_bytes()).await?
        }
        None if existing.is_some() => {}
        None => {
            return Err(ApiError::BadRequest(
                "password is required for a new destination".into(),
            ))
        }
    }

    let credentials_secret_name = cl_restic::secret_names::credentials_secret_name(&body.id);
    let credentials_secret = match &body.kind {
        BackupDestinationKind::Ssh { .. } => match body.ssh_private_key {
            Some(pem) => {
                seal_and_submit(&state, key, &credentials_secret_name, pem.as_bytes()).await?;
                Some(credentials_secret_name)
            }
            None => existing.as_ref().and_then(|d| d.credentials_secret.clone()),
        },
        BackupDestinationKind::S3 { .. } => {
            match (body.s3_access_key_id, body.s3_secret_access_key) {
                (Some(access_key), Some(secret_key)) => {
                    let plaintext = format!("{access_key}\n{secret_key}");
                    seal_and_submit(&state, key, &credentials_secret_name, plaintext.as_bytes())
                        .await?;
                    Some(credentials_secret_name)
                }
                _ => existing.as_ref().and_then(|d| d.credentials_secret.clone()),
            }
        }
        BackupDestinationKind::NodeLocal { .. } => None,
    };

    let response = state
        .cluster
        .submit(ClusterRequest::PutBackupDestination(BackupDestination {
            id: body.id,
            name: body.name,
            kind: body.kind,
            password_secret,
            credentials_secret,
        }))
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::BadRequest(msg));
    }
    Ok(StatusCode::OK)
}

async fn seal_and_submit(
    state: &AppState,
    key: &cl_secret::ClusterKey,
    name: &str,
    plaintext: &[u8],
) -> Result<(), ApiError> {
    let sealed = Sealed::seal(key, name, plaintext).map_err(ApiError::internal)?;
    let response = state
        .cluster
        .submit(ClusterRequest::PutSecret {
            name: name.to_string(),
            sealed: sealed.blob,
            key_fingerprint: key.fingerprint(),
            owner: None,
        })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::BadRequest(msg));
    }
    Ok(())
}

async fn remove_destination(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let response = state
        .cluster
        .submit(ClusterRequest::RemoveBackupDestination { id })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_targets(
    _identity: Identity,
    State(state): State<AppState>,
) -> Json<Vec<DriveBackupTarget>> {
    let cluster_state = state.cluster.snapshot().await;
    Json(cluster_state.restic_targets.values().cloned().collect())
}

#[derive(Deserialize)]
struct PutTargetRequest {
    id: String,
    drive: String,
    destination_id: String,
    enabled: bool,
    frequency_secs: u64,
    #[serde(default)]
    time_of_day: Option<String>,
    #[serde(default)]
    keep_last: Option<u32>,
    #[serde(default)]
    keep_within_secs: Option<u64>,
    #[serde(default)]
    keep_daily: Option<u32>,
    #[serde(default)]
    keep_weekly: Option<u32>,
    #[serde(default)]
    keep_monthly: Option<u32>,
    #[serde(default)]
    keep_yearly: Option<u32>,
    #[serde(default)]
    stop_containers: Option<bool>,
}

async fn put_target(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Json(body): Json<PutTargetRequest>,
) -> Result<StatusCode, ApiError> {
    if body.frequency_secs == 0 {
        return Err(ApiError::BadRequest(
            "frequency_secs must be at least 1".into(),
        ));
    }
    let cluster_state = state.cluster.snapshot().await;
    let last_run = cluster_state
        .restic_targets
        .get(&body.id)
        .and_then(|t| t.last_run);

    let response = state
        .cluster
        .submit(ClusterRequest::PutBackupTarget(DriveBackupTarget {
            id: body.id,
            drive: body.drive,
            destination_id: body.destination_id,
            enabled: body.enabled,
            frequency_secs: body.frequency_secs,
            time_of_day: body.time_of_day,
            keep_last: body.keep_last,
            keep_within_secs: body.keep_within_secs,
            keep_daily: body.keep_daily,
            keep_weekly: body.keep_weekly,
            keep_monthly: body.keep_monthly,
            keep_yearly: body.keep_yearly,
            stop_containers: body.stop_containers,
            last_run,
        }))
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::BadRequest(msg));
    }
    Ok(StatusCode::OK)
}

async fn remove_target(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let response = state
        .cluster
        .submit(ClusterRequest::RemoveBackupTarget { id })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Outside its schedule; a plain submit, since the runner polls for `Running` runs.
async fn run_target(
    admin: RequireAdmin,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<String>, ApiError> {
    let cluster_state = state.cluster.snapshot().await;
    let target = cluster_state
        .restic_targets
        .get(&id)
        .ok_or_else(|| ApiError::NotFound(format!("no backup target {id}")))?;

    // The state machine rejects a second `Running` run too (authoritative); this just gives a friendlier error early.
    if cluster_state
        .restic_runs
        .values()
        .any(|r| r.target_id == id && matches!(r.outcome, BackupRunOutcome::Running { .. }))
    {
        return Err(ApiError::Conflict(format!(
            "a backup is already running for target {id}"
        )));
    }

    let run_id = Uuid::new_v4().to_string();
    let response = state
        .cluster
        .submit(ClusterRequest::RecordBackupRun(BackupRun {
            id: run_id.clone(),
            target_id: id,
            drive: target.drive.clone(),
            destination_id: target.destination_id.clone(),
            started_at: unix_now(),
            finished_at: None,
            outcome: BackupRunOutcome::Running { percent: None },
            triggered_by: BackupTrigger::Manual {
                by: admin.0.username,
            },
        }))
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    Ok(Json(run_id))
}

#[derive(Deserialize)]
struct RunsQuery {
    target: Option<String>,
}

async fn list_runs(
    _identity: Identity,
    State(state): State<AppState>,
    Query(query): Query<RunsQuery>,
) -> Json<Vec<BackupRun>> {
    let cluster_state = state.cluster.snapshot().await;
    let mut runs: Vec<BackupRun> = cluster_state
        .restic_runs
        .values()
        .filter(|r| query.target.as_deref().is_none_or(|t| r.target_id == t))
        .cloned()
        .collect();
    runs.sort_by_key(|r| std::cmp::Reverse(r.started_at));
    Json(runs)
}

async fn list_snapshots(
    _identity: Identity,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Vec<SnapshotInfo>>, ApiError> {
    let (repo, guards) = open_repo(&state, &id).await?;
    let list = tokio::task::spawn_blocking(move || {
        let result = repo.snapshots();
        drop(guards);
        result
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::Internal(format!("listing snapshots: {e}")))?;

    Ok(Json(list))
}

/// Node-to-node: lists a destination's snapshots from this node. The CLI asks the node that owns a
/// node-local destination, since restic can only read that directory there.
async fn internal_snapshots(
    _auth: InternalAuth,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Vec<SnapshotInfo>>, ApiError> {
    let (repo, guards) = open_repo(&state, &id).await?;
    let list = tokio::task::spawn_blocking(move || {
        let result = repo.snapshots();
        drop(guards);
        result
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::Internal(format!("listing snapshots: {e}")))?;
    Ok(Json(list))
}

#[derive(Deserialize)]
struct BrowseQuery {
    drive: String,
    #[serde(default)]
    snapshot: Option<String>,
    #[serde(default)]
    path: String,
    #[serde(default)]
    max_bytes: Option<u64>,
}

/// Node-to-node: the folder listing behind `clouduler backup ls`, run on this node.
async fn internal_ls(
    _auth: InternalAuth,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<BrowseQuery>,
) -> Result<Json<cl_restic::restore::Listing>, ApiError> {
    let (repo, guards) = open_repo(&state, &id).await?;
    let listing = tokio::task::spawn_blocking(move || {
        let result = cl_restic::restore::browse(
            &repo,
            &query.drive,
            query.snapshot.as_deref(),
            &query.path,
        );
        drop(guards);
        result
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(ApiError::Conflict)?;
    Ok(Json(listing))
}

/// Node-to-node: the file read behind `clouduler backup cat`, run on this node.
async fn internal_cat(
    _auth: InternalAuth,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<BrowseQuery>,
) -> Result<Vec<u8>, ApiError> {
    let (repo, guards) = open_repo(&state, &id).await?;
    let max_bytes = query.max_bytes.unwrap_or(1_048_576);
    tokio::task::spawn_blocking(move || {
        let result = cl_restic::restore::read(
            &repo,
            &query.drive,
            query.snapshot.as_deref(),
            &query.path,
            max_bytes,
        );
        drop(guards);
        result
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(ApiError::Conflict)
}

/// Opens destination `id`'s repository from this node. Keep the guards alive while the repo is used.
pub(crate) async fn open_repo(
    state: &AppState,
    id: &str,
) -> Result<
    (
        cl_restic::restic::ResticRepo,
        Vec<cl_restic::credentials::TempFileGuard>,
    ),
    ApiError,
> {
    let cluster_state = state.cluster.snapshot().await;
    let destination = cluster_state
        .restic_destinations
        .get(id)
        .ok_or_else(|| ApiError::NotFound(format!("no backup destination {id}")))?
        .clone();

    let key = {
        let key_guard = state.key.read().await;
        key_guard
            .as_ref()
            .ok_or_else(|| ApiError::Conflict("this node holds no cluster key".into()))?
            .clone()
    };

    // The runner/restore repository builder, so S3 keys and ssh identities are wired up; credentials are
    // staged under the data directory (0700, unique per call), never a predictable /tmp path.
    let cred_dir = state.data_dir.join("restic").join("creds").join(id);
    cl_restic::credentials::build_repo(&cluster_state, &key, &cred_dir, &destination)
        .map_err(|e| ApiError::Conflict(e.to_string()))
}

#[derive(Deserialize)]
struct RestoreDriveRequest {
    drive: String,
    destination_id: String,
    #[serde(default)]
    snapshot: Option<String>,
    /// Only these files or folders, relative to the drive root.
    #[serde(default)]
    paths: Vec<String>,
}

async fn restore_drive(
    admin: RequireAdmin,
    State(state): State<AppState>,
    Json(body): Json<RestoreDriveRequest>,
) -> Result<Json<String>, ApiError> {
    submit_restore(
        &state,
        RestoreScope::Drive { drive: body.drive },
        Some(body.destination_id),
        body.snapshot,
        body.paths,
        admin.0.username,
    )
    .await
}

#[derive(Deserialize)]
struct RestoreVolumeRequest {
    drive: String,
    volume: String,
    destination_id: String,
    #[serde(default)]
    snapshot: Option<String>,
    /// Only these files or folders, relative to the volume root.
    #[serde(default)]
    paths: Vec<String>,
}

async fn restore_volume(
    admin: RequireAdmin,
    State(state): State<AppState>,
    Json(body): Json<RestoreVolumeRequest>,
) -> Result<Json<String>, ApiError> {
    submit_restore(
        &state,
        RestoreScope::Volume {
            volume: VolumeId::new(body.drive, body.volume),
        },
        Some(body.destination_id),
        body.snapshot,
        body.paths,
        admin.0.username,
    )
    .await
}

#[derive(Deserialize)]
struct RestoreServiceRequest {
    stack: String,
    service: String,
    #[serde(default)]
    destination_id: Option<String>,
    #[serde(default)]
    snapshot: Option<String>,
}

async fn restore_service(
    admin: RequireAdmin,
    State(state): State<AppState>,
    Json(body): Json<RestoreServiceRequest>,
) -> Result<Json<String>, ApiError> {
    submit_restore(
        &state,
        RestoreScope::Service {
            stack: body.stack,
            service: body.service,
        },
        body.destination_id,
        body.snapshot,
        Vec::new(),
        admin.0.username,
    )
    .await
}

/// Submits a restore through raft and returns its request id. `paths` narrow a drive or volume restore; they
/// are cleaned here so the node that carries it out only ever sees plain relative paths.
pub(crate) async fn submit_restore(
    state: &AppState,
    scope: RestoreScope,
    destination_id: Option<String>,
    snapshot: Option<String>,
    paths: Vec<String>,
    requested_by: String,
) -> Result<Json<String>, ApiError> {
    if let Some(snapshot) = &snapshot {
        cl_restic::restore::validate_snapshot_id(snapshot).map_err(ApiError::BadRequest)?;
    }
    let paths = clean_restore_paths(&scope, paths).map_err(ApiError::BadRequest)?;
    let id = Uuid::new_v4().to_string();
    let response = state
        .cluster
        .submit(ClusterRequest::PutRestoreRequest(RestoreRequest {
            id: id.clone(),
            scope,
            destination_id,
            snapshot,
            paths,
            requested_at: unix_now(),
            finished_at: None,
            status: RestoreStatus::Pending,
            requested_by,
        }))
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::BadRequest(msg));
    }
    Ok(Json(id))
}

fn clean_restore_paths(scope: &RestoreScope, paths: Vec<String>) -> Result<Vec<String>, String> {
    if paths.is_empty() {
        return Ok(paths);
    }
    if matches!(scope, RestoreScope::Service { .. }) {
        return Err(
            "restoring only some files is not supported for a service; restore its volume instead"
                .into(),
        );
    }
    let mut cleaned: Vec<String> = Vec::new();
    for raw in &paths {
        let path = cl_restic::restore::normalize_rel_path(raw)?;
        if path.is_empty() {
            return Err(format!(
                "{raw:?} names the whole drive or volume; leave the paths out to restore all of it"
            ));
        }
        if !cleaned.contains(&path) {
            cleaned.push(path);
        }
    }
    Ok(cleaned)
}

async fn list_restore_requests(
    _identity: Identity,
    State(state): State<AppState>,
) -> Json<Vec<RestoreRequest>> {
    let cluster_state = state.cluster.snapshot().await;
    let mut requests: Vec<RestoreRequest> =
        cluster_state.restore_requests.values().cloned().collect();
    requests.sort_by_key(|r| std::cmp::Reverse(r.requested_at));
    Json(requests)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
