//! `/api/drives`, `/api/volumes`.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cl_raft::ids::VolumeId;
use cl_raft::state::{DriveHealthSource, DriveHealthState, DriveOverride};
use cl_raft::Request as ClusterRequest;
use serde::{Deserialize, Serialize};

use crate::auth::internal::{InternalAuth, InternalBodyAuth};
use crate::auth::{Identity, RequireAdmin};
use crate::drive_recovery::{self, RecoverOutcome};
use crate::error::ApiError;
use crate::internal_peer;
use crate::server::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/drives", get(list_drives))
        .route("/api/drives/{drive}/failback", post(request_failback))
        .route("/api/drives/{drive}/resolve", post(resolve_conflict))
        .route(
            "/api/drives/{drive}/nodes/{node}/override",
            post(set_drive_override).delete(clear_drive_override),
        )
        .route(
            "/api/drives/{drive}/nodes/{node}/recover",
            post(recover_drive),
        )
        // Node-to-node only, HMAC authenticated: what `recover_drive` forwards to the node holding the drive.
        .route(
            "/api/nodes/internal/{name}/drives/{drive}/recover",
            post(internal_recover_drive),
        )
        .route("/api/volumes", get(list_volumes))
        .route("/api/volumes/{drive}/{volume}/sync", post(sync_volume))
        .route("/api/volumes/{drive}/{volume}/inspect", get(inspect_volume))
        .route("/api/volumes/{drive}/{volume}/freeze", post(freeze_volume))
        .route(
            "/api/volumes/{drive}/{volume}/unfreeze",
            post(unfreeze_volume),
        )
        .route(
            "/api/volumes/{drive}/{volume}",
            axum::routing::delete(delete_volume),
        )
        .route(
            "/api/volumes/{drive}/{volume}/placeholder",
            post(create_placeholder),
        )
        // Node-to-node only, HMAC authenticated: what `create_placeholder` forwards to the source node.
        .route(
            "/api/nodes/internal/{name}/volumes/placeholder",
            post(internal_create_placeholder),
        )
}

#[derive(Serialize)]
struct DriveSummary {
    name: String,
    mode: cl_config::DriveMode,
    served_by: Vec<String>,
    /// The first reachable of `served_by`; `None` for a replicated drive or when none is reachable.
    active_server: Option<String>,
    sync_interval: String,
    failback: cl_config::Failback,
    /// `None` for a replicated drive and a served drive that never failed over.
    served: Option<ServedSummary>,
    nodes: Vec<DriveNodeStatus>,
}

#[derive(Serialize)]
struct ServedSummary {
    holder: String,
    epoch: u64,
    /// Nobody serves the drive until the handover ends.
    handover_to: Option<String>,
    /// Both copies were written while apart; replication is stopped until an operator resolves it.
    conflict: Option<ServedConflictSummary>,
    failback_blocked: Option<String>,
}

#[derive(Serialize)]
struct ServedConflictSummary {
    holder: String,
    other: String,
    reason: String,
}

#[derive(Serialize)]
struct DriveNodeStatus {
    node: String,
    reachable: bool,
    /// Why the drive counts as dead on this node (the watcher's verdict or an operator's); null unless it is failed.
    failed: Option<String>,
    /// What the cluster acts on: the operator override if one is set, else the node's watcher's verdict.
    state: DriveHealthState,
    /// Why the drive is paused or failed (or forced healthy over a watcher verdict); null while it is plainly healthy.
    reason: Option<String>,
    /// Unix seconds the effective state began; null while plainly healthy or when unknown.
    since: Option<u64>,
    /// Who decided `state`: the node's health watcher or an operator override.
    source: DriveHealthSource,
    /// The node's own watcher's verdict, which the override hides.
    watcher_state: DriveHealthState,
    /// The operator override in force, if any.
    override_mode: Option<DriveOverride>,
    /// Instances with a volume on this drive that are held back from starting while it is paused.
    held: Vec<HeldInstance>,
    /// Unix seconds a watcher-paused drive is escalated to failed if it has not recovered by then;
    /// null when it will not be (not paused, escalation off, or an operator override is set).
    escalates_at: Option<u64>,
}

#[derive(Serialize)]
struct HeldInstance {
    instance: String,
    reason: String,
}

async fn list_drives(
    _identity: Identity,
    State(state): State<AppState>,
) -> Json<Vec<DriveSummary>> {
    let cluster_config = state.cluster_config.read().await;
    let cluster_state = state.cluster.snapshot().await;
    let served_drives = cluster_config.served_drives();
    Json(
        cluster_config
            .drives
            .iter()
            .map(|(name, drive)| DriveSummary {
                name: name.clone(),
                mode: drive.mode,
                served_by: drive.served_by.clone(),
                active_server: cl_raft::served::choose_active_server(
                    &drive.served_by,
                    &cluster_state.unreachable,
                    cluster_state.served.get(name),
                )
                .map(str::to_string),
                sync_interval: humantime::format_duration(drive.sync_interval).to_string(),
                failback: drive.failback,
                served: cluster_state.served.get(name).map(|a| ServedSummary {
                    holder: a.holder.clone(),
                    epoch: a.epoch,
                    handover_to: a.handover.as_ref().map(|h| h.to.clone()),
                    conflict: a.conflict.as_ref().map(|c| ServedConflictSummary {
                        holder: c.holder.clone(),
                        other: c.other.clone(),
                        reason: c.reason.clone(),
                    }),
                    failback_blocked: a
                        .blocked
                        .as_ref()
                        .map(|b| format!("{}: {}", b.node, b.reason)),
                }),
                nodes: cluster_state
                    .nodes
                    .values()
                    .filter(|n| n.implements(name))
                    .map(|n| {
                        let health = cluster_state.drive_health(&n.name, name);
                        DriveNodeStatus {
                            node: n.name.clone(),
                            reachable: !cluster_state.unreachable.contains(&n.name),
                            failed: (health.state == DriveHealthState::Failed)
                                .then(|| health.reason.clone()),
                            state: health.state,
                            reason: (!health.reason.is_empty()).then(|| health.reason.clone()),
                            since: (health.since > 0).then_some(health.since),
                            source: health.source,
                            watcher_state: cluster_state.watcher_state(&n.name, name),
                            override_mode: cluster_state
                                .drive_health
                                .get(&n.name)
                                .and_then(|drives| drives.get(name))
                                .and_then(|record| record.override_mode),
                            held: held_instances(&cluster_state, &n.name, name, &served_drives),
                            escalates_at: cluster_state
                                .drive_health
                                .get(&n.name)
                                .and_then(|drives| drives.get(name))
                                .and_then(|record| {
                                    record.escalation_deadline(drive.pause_escalate_after)
                                }),
                        }
                    })
                    .collect(),
            })
            .collect(),
    )
}

/// The instances on `node` held back from starting because a volume of theirs sits on the paused `drive`.
fn held_instances(
    state: &cl_raft::ClusterState,
    node: &str,
    drive: &str,
    served_drives: &std::collections::BTreeSet<String>,
) -> Vec<HeldInstance> {
    if state.drive_state(node, drive) != DriveHealthState::Paused {
        return Vec::new();
    }
    state
        .assignments_on(node)
        .filter(|a| {
            cl_sched::run::held_by_paused_drive(state, a, served_drives).as_deref() == Some(drive)
        })
        .map(|a| HeldInstance {
            instance: a.instance.to_string(),
            reason: format!(
                "held: drive {drive} is paused on {node}, so it is not started or restarted until the drive recovers"
            ),
        })
        .collect()
}

#[derive(Deserialize)]
struct OverrideBody {
    mode: DriveOverride,
}

/// Sets (`Some`) or clears (`None`) the operator override on one node's drive; the node's watcher keeps reporting underneath.
async fn submit_override(
    state: &AppState,
    drive: String,
    node: String,
    mode: Option<DriveOverride>,
) -> Result<StatusCode, ApiError> {
    if !state
        .cluster_config
        .read()
        .await
        .drives
        .contains_key(&drive)
    {
        return Err(ApiError::NotFound(format!("no drive {drive}")));
    }
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let response = state
        .cluster
        .submit(ClusterRequest::SetDriveOverride {
            node,
            drive,
            mode,
            since,
        })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    Ok(StatusCode::OK)
}

async fn set_drive_override(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path((drive, node)): Path<(String, String)>,
    Json(body): Json<OverrideBody>,
) -> Result<StatusCode, ApiError> {
    submit_override(&state, drive, node, Some(body.mode)).await
}

async fn clear_drive_override(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path((drive, node)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    submit_override(&state, drive, node, None).await
}

/// Takes a failed or paused drive back on the node that holds it: that node's health watcher
/// re-learns the device baseline, verifies the drive with fresh probes and, if they pass, marks it
/// healthy (clearing any operator override). It then rejoins as a plain replica and the normal
/// stale-replica catch-up resyncs only the volumes that moved on meanwhile. A drive that fails
/// verification keeps its state; the answer says why.
async fn recover_drive(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path((drive, node)): Path<(String, String)>,
) -> Result<Json<RecoverOutcome>, ApiError> {
    let snapshot = state.cluster.snapshot().await;
    if !state
        .cluster_config
        .read()
        .await
        .drives
        .contains_key(&drive)
    {
        return Err(ApiError::NotFound(format!("no drive {drive}")));
    }
    let Some(target) = snapshot.nodes.get(&node) else {
        return Err(ApiError::NotFound(format!("no node {node}")));
    };
    if !target.implements(&drive) {
        return Err(ApiError::NotFound(format!(
            "node {node} does not implement drive {drive}"
        )));
    }
    if snapshot.unreachable.contains(&node) {
        return Err(ApiError::Unavailable(format!("node {node} is unreachable")));
    }
    drop(snapshot);
    if node == state.node_name {
        return Ok(Json(recover_here(&drive).await?));
    }
    let path = internal_recover_path(&node, &drive);
    Ok(Json(internal_peer::post_json(&state, &node, &path).await?))
}

async fn internal_recover_drive(
    _auth: InternalAuth,
    State(state): State<AppState>,
    Path((node, drive)): Path<(String, String)>,
) -> Result<Json<RecoverOutcome>, ApiError> {
    if node != state.node_name {
        return Err(ApiError::Conflict(format!(
            "this node is {}, not {node}",
            state.node_name
        )));
    }
    Ok(Json(recover_here(&drive).await?))
}

fn internal_recover_path(node: &str, drive: &str) -> String {
    format!("/api/nodes/internal/{node}/drives/{drive}/recover")
}

async fn recover_here(drive: &str) -> Result<RecoverOutcome, ApiError> {
    drive_recovery::recover(drive)
        .await
        .map_err(ApiError::Unavailable)
}

#[derive(Serialize)]
struct VolumeSummary {
    id: String,
    generation: u64,
    primary: String,
    replicas: Vec<ReplicaStatus>,
    looks_empty: bool,
    frozen: Option<FrozenSummary>,
    sync_refused: Option<cl_raft::state::SyncRefusal>,
}

#[derive(Serialize)]
struct FrozenSummary {
    node: String,
    stopped: Vec<String>,
}

#[derive(Serialize)]
struct ReplicaStatus {
    node: String,
    generation: u64,
    in_sync: bool,
}

async fn list_volumes(
    _identity: Identity,
    State(state): State<AppState>,
) -> Json<Vec<VolumeSummary>> {
    let cluster_state = state.cluster.snapshot().await;
    Json(
        cluster_state
            .volumes
            .values()
            .map(|v| VolumeSummary {
                id: v.id.to_string(),
                generation: v.generation,
                primary: v.primary.clone(),
                replicas: v
                    .replicas
                    .iter()
                    .map(|(node, gen)| ReplicaStatus {
                        node: node.clone(),
                        generation: *gen,
                        in_sync: *gen == v.generation,
                    })
                    .collect(),
                looks_empty: v.looks_empty,
                frozen: v.frozen.as_ref().map(|f| FrozenSummary {
                    node: f.node.clone(),
                    stopped: f.stopped.iter().map(|i| i.to_string()).collect(),
                }),
                sync_refused: v.sync_refused.clone(),
            })
            .collect(),
    )
}

async fn submit_served(
    state: &AppState,
    drive: String,
    op: cl_raft::served::ServedOp,
) -> Result<StatusCode, ApiError> {
    let response = state
        .cluster
        .submit(ClusterRequest::Served { drive, op })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    Ok(StatusCode::OK)
}

/// The holder still checks that the preferred server's copy can safely take over, and copies anything missing first.
async fn request_failback(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(drive): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !state
        .cluster_config
        .read()
        .await
        .drives
        .get(&drive)
        .is_some_and(|d| d.is_served())
    {
        return Err(ApiError::NotFound(format!("no served drive {drive}")));
    }
    submit_served(&state, drive, cl_raft::served::ServedOp::RequestFailback).await
}

#[derive(Deserialize)]
struct ResolveBody {
    keep: String,
}

async fn resolve_conflict(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(drive): Path<String>,
    Json(body): Json<ResolveBody>,
) -> Result<StatusCode, ApiError> {
    submit_served(
        &state,
        drive,
        cl_raft::served::ServedOp::Resolve { keep: body.keep },
    )
    .await
}

/// Not a raft command: `cl-drive` owns the sync loop. `TouchVolume` bumps the generation, which its next pass watches for.
async fn sync_volume(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path((drive, volume)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let id = VolumeId::new(drive, volume);
    let cluster_state = state.cluster.snapshot().await;
    let current = cluster_state
        .volumes
        .get(&id)
        .ok_or_else(|| ApiError::NotFound(format!("no volume {id}")))?;

    let response = state
        .cluster
        .submit(ClusterRequest::TouchVolume {
            id,
            primary: current.primary.clone(),
        })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    Ok(StatusCode::OK)
}

#[derive(Serialize, Deserialize)]
struct PlaceholderResult {
    /// The node the file was written on; replication takes it to the others.
    node: String,
}

/// Puts [`cl_drive::PLACEHOLDER_FILE`] in the source copy, so a volume meant to hold nothing yet
/// stops reading as empty. The sync guard ignores it, so it never lets a lost source wipe replicas.
async fn create_placeholder(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path((drive, volume)): Path<(String, String)>,
) -> Result<Json<PlaceholderResult>, ApiError> {
    let id = VolumeId::new(drive, volume);
    let cluster_state = state.cluster.snapshot().await;
    let record = cluster_state
        .volumes
        .get(&id)
        .ok_or_else(|| ApiError::NotFound(format!("no volume {id}")))?;
    let served_by = state
        .cluster_config
        .read()
        .await
        .drives
        .get(&id.drive)
        .filter(|d| d.is_served())
        .map(|d| d.served_by.clone());
    let source = match served_by {
        Some(candidates) => cl_raft::served::choose_active_server(
            &candidates,
            &cluster_state.unreachable,
            cluster_state.served.get(&id.drive),
        )
        .map(str::to_string)
        .ok_or_else(|| ApiError::Conflict(format!("no node is serving {}", id.drive)))?,
        None => record.primary.clone(),
    };
    if cluster_state.unreachable.contains(&source) {
        return Err(ApiError::Unavailable(format!(
            "node {source} is unreachable"
        )));
    }
    if !cluster_state.drive_healthy(&source, &id.drive) {
        return Err(ApiError::Conflict(format!(
            "drive {} is not healthy on {source}",
            id.drive
        )));
    }
    let primary = record.primary.clone();
    drop(cluster_state);

    if source == state.node_name {
        write_placeholder(&state, &id).await?;
    } else {
        let path = format!("/api/nodes/internal/{source}/volumes/placeholder");
        internal_peer::post_json_body::<_, PlaceholderResult>(&state, &source, &path, &id).await?;
    }
    // Bumps the generation so the next sync pass carries the file over.
    let response = state
        .cluster
        .submit(ClusterRequest::TouchVolume { id, primary })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    Ok(Json(PlaceholderResult { node: source }))
}

async fn internal_create_placeholder(
    auth: InternalBodyAuth,
    State(state): State<AppState>,
    Path(node): Path<String>,
    body: Bytes,
) -> Result<Json<PlaceholderResult>, ApiError> {
    auth.check(&body)?;
    let id: VolumeId = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("invalid placeholder request: {e}")))?;
    if node != state.node_name {
        return Err(ApiError::Conflict(format!(
            "this node is {}, not {node}",
            state.node_name
        )));
    }
    write_placeholder(&state, &id).await?;
    Ok(Json(PlaceholderResult { node }))
}

/// Writes the file in this node's copy. An existing one is left alone; the volume directory is
/// not created, so a drive that is not mounted does not get a stray tree.
async fn write_placeholder(state: &AppState, id: &VolumeId) -> Result<(), ApiError> {
    let registry = {
        let config = state.cluster_config.read().await;
        cl_drive::DriveRegistry::new(&config, &state.node_name)
    };
    let dir = registry
        .and_then(|r| r.volume_path(id))
        .map_err(|e| ApiError::Conflict(e.to_string()))?;
    // `create_new` never follows a symlink a container may have planted under that name.
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(cl_drive::PLACEHOLDER_FILE))
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(ApiError::Conflict(format!(
            "could not write the placeholder in {}: {e}",
            dir.display()
        ))),
    }
}

#[derive(Serialize)]
struct VolumeInspection {
    node: String,
    files: usize,
    bytes: u64,
    newest_file_at: Option<i64>,
}

#[derive(Deserialize)]
struct InspectQuery {
    node: Option<String>,
}

/// Read from the source node on demand (the cluster only records "looks empty"); `?node=` asks a replica to compare copies.
async fn inspect_volume(
    _identity: Identity,
    State(state): State<AppState>,
    Path((drive, volume)): Path<(String, String)>,
    Query(query): Query<InspectQuery>,
) -> Result<Json<VolumeInspection>, ApiError> {
    let id = VolumeId::new(drive, volume);
    let cluster_state = state.cluster.snapshot().await;
    let record = cluster_state
        .volumes
        .get(&id)
        .ok_or_else(|| ApiError::NotFound(format!("no volume {id}")))?;
    let served_by = state
        .cluster_config
        .read()
        .await
        .drives
        .get(&id.drive)
        .filter(|d| d.is_served())
        .map(|d| d.served_by.clone());
    let source = match (query.node, served_by) {
        (Some(node), _) => {
            if node != record.primary && !record.replicas.contains_key(&node) {
                return Err(ApiError::NotFound(format!("{node} holds no copy of {id}")));
            }
            node
        }
        (None, Some(candidates)) => candidates
            .into_iter()
            .find(|n| !cluster_state.unreachable.contains(n))
            .ok_or_else(|| ApiError::Conflict(format!("no node is serving {}", id.drive)))?,
        (None, None) => record.primary.clone(),
    };
    let addr = cluster_state
        .nodes
        .get(&source)
        .map(|n| n.rpc_addr)
        .ok_or_else(|| ApiError::NotFound(format!("node {source} is not in the cluster")))?;
    let key = state
        .key
        .read()
        .await
        .clone()
        .ok_or_else(|| ApiError::Conflict("this node does not hold the cluster key".into()))?;
    let peer = std::net::SocketAddr::new(addr.ip(), cl_drive::drive_port(addr.port()));
    let manifest =
        cl_drive::transport::request_manifest(peer, &id, false, &cl_raft::fixed_key(key))
            .await
            .map_err(|e| ApiError::Conflict(format!("asking {source} about {id}: {e}")))?;
    let regular = || manifest.files.values().filter(|f| !f.is_symlink);
    Ok(Json(VolumeInspection {
        node: source,
        files: manifest.files.len(),
        bytes: regular().map(|f| f.size).sum(),
        newest_file_at: regular()
            .map(|f| f.mtime_nanos.div_euclid(1_000_000_000))
            .max(),
    }))
}

async fn delete_volume(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path((drive, volume)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let id = VolumeId::new(drive, volume);
    let response = state
        .cluster
        .submit(ClusterRequest::RemoveVolume { id })
        .await
        .map_err(ApiError::not_leader)?;
    match response.error {
        Some(msg) => Err(ApiError::Conflict(msg)),
        None => Ok(StatusCode::NO_CONTENT),
    }
}

#[derive(Deserialize, Default)]
struct FreezeRequest {
    node: Option<String>,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize, Default)]
struct UnfreezeRequest {
    start_containers: Option<bool>,
}

/// Stopping containers on other nodes is requested but not waited for; the volume reads as frozen straight away.
async fn freeze_volume(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path((drive, volume)): Path<(String, String)>,
    body: Option<Json<FreezeRequest>>,
) -> Result<StatusCode, ApiError> {
    let id = VolumeId::new(drive, volume);
    let Json(body) = body.unwrap_or_default();
    crate::volume_ops::freeze(&state, &id, body.node, body.force, None)
        .await
        .map_err(ApiError::Conflict)?;
    Ok(StatusCode::ACCEPTED)
}

/// Returns at once; waiting for every node to receive the edited copy and restarting containers continues in the background.
async fn unfreeze_volume(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path((drive, volume)): Path<(String, String)>,
    body: Option<Json<UnfreezeRequest>>,
) -> Result<StatusCode, ApiError> {
    let id = VolumeId::new(drive, volume);
    let Json(body) = body.unwrap_or_default();
    let frozen = crate::volume_ops::begin_unfreeze(&state, &id)
        .await
        .map_err(ApiError::Conflict)?;
    let start = body.start_containers.unwrap_or(true);
    tokio::spawn(async move {
        let wait = crate::volume_ops::wait_of(None);
        match crate::volume_ops::finish_unfreeze(&state, &id, &frozen, start, wait).await {
            Ok(msg) => tracing::info!("{msg}"),
            Err(e) => tracing::warn!(volume = %id, error = %e, "finishing the unfreeze failed"),
        }
    });
    Ok(StatusCode::ACCEPTED)
}
