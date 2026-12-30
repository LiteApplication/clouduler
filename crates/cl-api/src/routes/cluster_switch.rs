//! Changing `cluster.network` on a running cluster.
//!
//! Raft commits an edit once a majority has it, so writing the new config straight away could
//! move some nodes to addresses the others cannot reach. Instead every node is first handed
//! the new config and listens on its new address next to the old one, then every node checks
//! that it reaches all the others there, and only then is the config committed. Raft
//! membership follows one node at a time (see `ClusterNode::readdress`).

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use cl_config::ClusterConfig;
use cl_raft::node_id;
use futures::future::join_all;
use serde::{Deserialize, Serialize};

use crate::auth::internal::InternalBodyAuth;
use crate::error::ApiError;
use crate::internal_peer;
use crate::server::AppState;

const LISTEN_PATH: &str = "/api/nodes/internal/cluster-network/listen";
const PROBE_PATH: &str = "/api/nodes/internal/cluster-network/probe";

/// A new address may take a moment to be bound.
const PROBE_ATTEMPTS: u32 = 5;
const PROBE_DELAY: Duration = Duration::from_secs(1);

pub fn router() -> Router<AppState> {
    Router::new()
        .route(LISTEN_PATH, post(listen))
        .route(PROBE_PATH, post(probe))
}

#[derive(Serialize, Deserialize)]
struct Proposed {
    yaml: String,
}

#[derive(Serialize, Deserialize)]
struct Done {}

#[derive(Serialize, Deserialize)]
struct Probed {
    /// Nodes that did not answer at their new address.
    silent: Vec<String>,
}

/// Get every node ready for `next`, or refuse. Nothing is committed here.
pub(super) async fn prepare(
    state: &AppState,
    current: &ClusterConfig,
    next: &ClusterConfig,
) -> Result<(), ApiError> {
    let unreachable = state.cluster.state().await.unreachable;
    if !unreachable.is_empty() {
        let names = unreachable.into_iter().collect::<Vec<_>>().join(", ");
        return Err(ApiError::Conflict(format!(
            "the cluster network cannot be changed while a node is unreachable: {names}"
        )));
    }

    let proposed = proposal(next)?;
    let nodes: Vec<&String> = next
        .nodes
        .keys()
        .filter(|name| current.nodes.contains_key(*name))
        .collect();

    let ready = async {
        let listening = join_all(nodes.iter().map(|name| ask_listen(state, name, &proposed))).await;
        for (name, result) in nodes.iter().zip(listening) {
            result.map_err(|e| {
                ApiError::Conflict(format!(
                    "node {name} could not take the new cluster network, nothing was changed: {e}"
                ))
            })?;
        }
        let probed = join_all(nodes.iter().map(|name| ask_probe(state, name, &proposed))).await;
        let mut failures = Vec::new();
        for (name, result) in nodes.iter().zip(probed) {
            match result {
                Ok(report) if report.silent.is_empty() => {}
                Ok(report) => {
                    failures.push(format!("{name} cannot reach {}", report.silent.join(", ")))
                }
                Err(e) => failures.push(format!("{name} did not report: {e}")),
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(ApiError::Conflict(format!(
                "the new cluster network does not connect every node, nothing was changed: {}",
                failures.join("; ")
            )))
        }
    }
    .await;

    if ready.is_err() {
        // Back to the addresses still in force.
        let previous = proposal(current)?;
        for (name, result) in nodes
            .iter()
            .zip(join_all(nodes.iter().map(|name| ask_listen(state, name, &previous))).await)
        {
            if let Err(e) = result {
                tracing::warn!(node = %name, error = %e, "could not restore the node's listen address");
            }
        }
    }
    ready
}

fn proposal(cfg: &ClusterConfig) -> Result<Proposed, ApiError> {
    Ok(Proposed {
        yaml: serde_yaml::to_string(cfg).map_err(ApiError::internal)?,
    })
}

async fn ask_listen(state: &AppState, node: &str, proposed: &Proposed) -> Result<(), ApiError> {
    if node == state.node_name {
        return listen_here(state, proposed);
    }
    internal_peer::post_json_body::<_, Done>(state, node, LISTEN_PATH, proposed)
        .await
        .map(|_| ())
}

async fn ask_probe(state: &AppState, node: &str, proposed: &Proposed) -> Result<Probed, ApiError> {
    if node == state.node_name {
        return probe_from_here(state, proposed).await;
    }
    internal_peer::post_json_body(state, node, PROBE_PATH, proposed).await
}

fn parse(proposed: &Proposed) -> Result<ClusterConfig, ApiError> {
    ClusterConfig::parse(&proposed.yaml).map_err(|e| ApiError::BadRequest(e.to_string()))
}

fn listen_here(state: &AppState, proposed: &Proposed) -> Result<(), ApiError> {
    let cfg = parse(proposed)?;
    let addr = cfg
        .node(&state.node_name)
        .and_then(|node| cfg.rpc_addr(node))
        .ok_or_else(|| {
            ApiError::Conflict(format!("{} has no address in this config", state.node_name))
        })?;
    state.cluster.set_rpc_addr(addr);
    Ok(())
}

async fn probe_from_here(state: &AppState, proposed: &Proposed) -> Result<Probed, ApiError> {
    let cfg = parse(proposed)?;
    let peers = cfg
        .nodes
        .iter()
        .filter(|(name, _)| **name != state.node_name)
        .map(|(name, node)| async {
            let Some(addr) = cfg.rpc_addr(node) else {
                return Some(name.clone());
            };
            for attempt in 0..PROBE_ATTEMPTS {
                if attempt > 0 {
                    tokio::time::sleep(PROBE_DELAY).await;
                }
                if state.cluster.answers_at(addr, node_id(node.id)).await {
                    return None;
                }
            }
            Some(name.clone())
        });
    Ok(Probed {
        silent: join_all(peers).await.into_iter().flatten().collect(),
    })
}

fn body_of(auth: &InternalBodyAuth, body: &Bytes) -> Result<Proposed, ApiError> {
    auth.check(body)?;
    serde_json::from_slice(body)
        .map_err(|e| ApiError::BadRequest(format!("invalid cluster network request: {e}")))
}

async fn listen(
    auth: InternalBodyAuth,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Done>, ApiError> {
    listen_here(&state, &body_of(&auth, &body)?)?;
    Ok(Json(Done {}))
}

async fn probe(
    auth: InternalBodyAuth,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Probed>, ApiError> {
    Ok(Json(
        probe_from_here(&state, &body_of(&auth, &body)?).await?,
    ))
}
