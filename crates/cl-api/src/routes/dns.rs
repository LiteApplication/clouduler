//! `/api/dns/zones/{zone}/secret`: setting the API token or TSIG key of a zone served by a provider other than Cloudflare.
//!
//! Write-only, like `/api/cloudflare/token`: sealed and stored as a cluster secret
//! (`cl_api::dns::dns_zone_secret_name`), only its presence is reported back. Settable whether or not the zone is in the
//! config yet, so a secret can be staged before the zone is added.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use cl_raft::Request as ClusterRequest;
use cl_secret::Sealed;
use serde::{Deserialize, Serialize};

use crate::auth::{Identity, RequireAdmin};
use crate::dns::dns_zone_secret_name;
use crate::error::ApiError;
use crate::server::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/api/dns/zones/{zone}/secret",
        get(secret_status).put(set_secret),
    )
}

#[derive(Serialize)]
struct SecretStatus {
    configured: bool,
}

/// The zone as it appears in the secret's name: plain letters, digits, dots and hyphens.
fn checked_zone(zone: &str) -> Result<String, ApiError> {
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    let ok = !zone.is_empty()
        && zone.len() <= 253
        && zone
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    if ok {
        Ok(zone)
    } else {
        Err(ApiError::BadRequest(format!("{zone:?} is not a zone name")))
    }
}

async fn secret_status(
    _identity: Identity,
    State(state): State<AppState>,
    Path(zone): Path<String>,
) -> Result<Json<SecretStatus>, ApiError> {
    let zone = checked_zone(&zone)?;
    let cluster_state = state.cluster.snapshot().await;
    Ok(Json(SecretStatus {
        configured: cluster_state
            .secrets
            .contains_key(&dns_zone_secret_name(&zone)),
    }))
}

#[derive(Deserialize)]
struct SetSecretRequest {
    secret: String,
}

/// Replacing is safe rotation: there is exactly one copy, replicated to every node.
async fn set_secret(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(zone): Path<String>,
    Json(body): Json<SetSecretRequest>,
) -> Result<StatusCode, ApiError> {
    let zone = checked_zone(&zone)?;
    let secret = body.secret.trim().to_string();
    if secret.is_empty() {
        return Err(ApiError::BadRequest("the secret is empty".into()));
    }

    let name = dns_zone_secret_name(&zone);
    let key_guard = state.key.read().await;
    let key = key_guard
        .as_ref()
        .ok_or_else(|| ApiError::Conflict("this node holds no cluster key".into()))?;
    let sealed = Sealed::seal(key, &name, secret.as_bytes()).map_err(ApiError::internal)?;
    let key_fingerprint = key.fingerprint();
    drop(key_guard);

    let response = state
        .cluster
        .submit(ClusterRequest::PutSecret {
            name,
            sealed: sealed.blob,
            key_fingerprint,
            owner: None,
        })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::BadRequest(msg));
    }
    Ok(StatusCode::NO_CONTENT)
}
