//! `/api/configs`, `/api/secrets`, and the cluster key endpoints.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use cl_raft::state::MAX_OBJECT_BYTES;
use cl_raft::Request as ClusterRequest;
use cl_secret::{ClusterKey, Sealed};
use serde::{Deserialize, Serialize};

use crate::auth::keys::API_KEYS_CONFIG;
use crate::auth::{Identity, RequireAdmin};
use crate::cloudflare::is_reserved_cloudflare_secret;
use crate::dns::is_reserved_dns_secret;
use crate::error::ApiError;
use crate::oidc::is_reserved_oidc_secret;
use crate::redirects::REDIRECTS_CONFIG;
use crate::secrets::{self, Charset};
use crate::server::AppState;
use crate::static_routes::STATIC_ROUTES_CONFIG;
use crate::wireguard::{is_reserved_wireguard_secret, WIREGUARD_INGRESS_CONFIG};

/// Reserved configs the ui reads live from `/api/state` (update and backup status); every other reserved one stays out of it.
pub(crate) fn is_state_visible(name: &str) -> bool {
    !is_reserved(name)
        || name == cl_update::plan::RUN_CONFIG
        || name == cl_update::plan::CHECK_CONFIG
        || name == cl_backup::status::LAST_EXPORT_CONFIG
        || name == cl_backup::status::LAST_PULL_CONFIG
}

/// `/api/state` and `/api/events` payload: secrets blanked and configs holding credential hashes or internal settings dropped.
pub(crate) fn public_state(state: &cl_raft::ClusterState) -> cl_raft::ClusterState {
    let mut copy = state.redacted();
    copy.configs.retain(|name, _| is_state_visible(name));
    copy
}

/// `pub(crate)` so `routes::git_backup`'s reverse sync skips these too: they have dedicated validated write paths a raw `PutConfig` must not overwrite.
pub(crate) fn is_reserved(name: &str) -> bool {
    name == API_KEYS_CONFIG
        || name == crate::auth::oauth::MCP_CLIENTS_CONFIG
        || name == REDIRECTS_CONFIG
        || name == STATIC_ROUTES_CONFIG
        || name == WIREGUARD_INGRESS_CONFIG
        || name == cl_alert::settings::SETTINGS_CONFIG
        || super::self_update::is_reserved_config(name)
        || super::git_backup::is_reserved_config(name)
}

pub(crate) fn is_reserved_secret(name: &str) -> bool {
    name.starts_with("_clouduler_alert_")
        || super::self_update::is_reserved_secret(name)
        || cl_sched::registries::is_registry_secret(name)
        || is_reserved_wireguard_secret(name)
        || is_reserved_cloudflare_secret(name)
        || is_reserved_dns_secret(name)
        || is_reserved_oidc_secret(name)
        || super::git_backup::is_reserved_secret(name)
        || super::stacks::is_reserved_webhook_secret(name)
        || cl_restic::secret_names::is_reserved_restic_secret(name)
}

/// Whether a terraform module output may not write this object: reserved names have dedicated,
/// validated write paths.
pub fn is_reserved_output_target(target: cl_config::TfOutputTarget<'_>) -> bool {
    match target {
        cl_config::TfOutputTarget::Secret(name) => is_reserved_secret(name),
        cl_config::TfOutputTarget::Config(name) => is_reserved(name),
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/configs", get(list_configs))
        .route(
            "/api/configs/{name}",
            get(get_config).put(put_config).delete(delete_config),
        )
        .route("/api/served/{filename}", get(serve_file))
        .route("/api/secrets", get(list_secrets))
        .route("/api/secrets/key", get(get_key).post(post_key))
        .route("/api/secrets/{name}", put(put_secret).delete(delete_secret))
}

#[derive(Serialize)]
struct ConfigSummary {
    name: String,
    size: usize,
    revision: u64,
    owner: Option<String>,
}

async fn list_configs(
    _identity: Identity,
    State(state): State<AppState>,
) -> Json<Vec<ConfigSummary>> {
    let cluster_state = state.cluster.snapshot().await;
    Json(
        cluster_state
            .configs
            .values()
            .filter(|c| !is_reserved(&c.name))
            .map(|c| ConfigSummary {
                name: c.name.clone(),
                size: c.len(),
                revision: c.revision,
                owner: c.owner.clone(),
            })
            .collect(),
    )
}

#[derive(Serialize)]
struct ConfigDetail {
    name: String,
    content: String,
    revision: u64,
    owner: Option<String>,
}

async fn get_config(
    identity: Identity,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<ConfigDetail>, ApiError> {
    if is_reserved(&name) {
        return Err(ApiError::NotFound(format!("no config {name}")));
    }
    let cluster_state = state.cluster.snapshot().await;
    let entry = cluster_state
        .configs
        .get(&name)
        .ok_or_else(|| ApiError::NotFound(format!("no config {name}")))?;
    let content = match crate::redact::for_identity(&state, &identity).await? {
        // The stored content is base64, so redact the decoded bytes and encode them again.
        Some(redactor) => {
            let bytes = entry
                .decode()
                .map_err(|e| ApiError::Internal(format!("config is corrupt: {e}")))?;
            cl_raft::base64_encode(&redactor.redact_bytes(&bytes))
        }
        None => entry.content.clone(),
    };
    Ok(Json(ConfigDetail {
        name: entry.name.clone(),
        content,
        revision: entry.revision,
        owner: entry.owner.clone(),
    }))
}

/// `/api/served/<file>`: the config `_clouduler_serve_<file>`, raw, for a signed-in user. Opting in
/// by name keeps every other config private; the headers stop an uploaded svg or html from
/// running script on the UI's origin.
async fn serve_file(
    identity: Identity,
    State(state): State<AppState>,
    Path(filename): Path<String>,
) -> Result<axum::response::Response, ApiError> {
    let name = format!("{}{filename}", cl_config::SERVED_PREFIX);
    let cluster_state = state.cluster.snapshot().await;
    let entry = cluster_state
        .configs
        .get(&name)
        .ok_or_else(|| ApiError::NotFound(format!("no served file {filename}")))?;
    let mut bytes = entry
        .decode()
        .map_err(|e| ApiError::Internal(format!("config is corrupt: {e}")))?;
    if let Some(redactor) = crate::redact::for_identity(&state, &identity).await? {
        bytes = redactor.redact_bytes(&bytes);
    }
    use axum::http::{header, HeaderValue};
    let mut response = axum::response::Response::new(axum::body::Body::from(bytes));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(served_content_type(&filename)),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; sandbox"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-cache"),
    );
    if let Ok(etag) = HeaderValue::from_str(&format!("\"{}\"", entry.revision)) {
        headers.insert(header::ETAG, etag);
    }
    Ok(response)
}

/// Images and a few text types by extension; anything else downloads as opaque bytes.
fn served_content_type(filename: &str) -> &'static str {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("avif") => "image/avif",
        Some("txt" | "md" | "conf" | "log") => "text/plain; charset=utf-8",
        Some("json") => "application/json",
        Some("css") => "text/css; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[derive(Deserialize)]
struct PutConfigRequest {
    content: String,
}

async fn put_config(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(body): Json<PutConfigRequest>,
) -> Result<StatusCode, ApiError> {
    if is_reserved(&name) {
        return Err(ApiError::BadRequest(format!("{name} is a reserved name")));
    }
    let response = state
        .cluster
        .submit(ClusterRequest::PutConfig {
            name,
            content: body.content,
            owner: None,
        })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::BadRequest(msg));
    }
    Ok(StatusCode::OK)
}

async fn delete_config(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    if is_reserved(&name) {
        return Err(ApiError::BadRequest(format!("{name} is a reserved name")));
    }
    let response = state
        .cluster
        .submit(ClusterRequest::RemoveConfig { name })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct SecretSummary {
    name: String,
    revision: u64,
    owner: Option<String>,
    key_fingerprint: String,
    used_by: Vec<super::secret_rotation::SecretUse>,
    stale: usize,
}

/// Never includes a value, at any role: a secret value leaves the sealing node once, at write time.
async fn list_secrets(
    _identity: Identity,
    State(state): State<AppState>,
) -> Json<Vec<SecretSummary>> {
    let cluster_state = state.cluster.snapshot().await;
    Json(
        cluster_state
            .secrets
            .values()
            .filter(|s| !is_reserved_secret(&s.name))
            .map(|s| {
                let used_by = super::secret_rotation::usage(&cluster_state, &s.name);
                let stale = used_by
                    .iter()
                    .filter(|u| u.freshness == super::secret_rotation::Freshness::Stale)
                    .count();
                SecretSummary {
                    name: s.name.clone(),
                    revision: s.revision,
                    owner: s.owner.clone(),
                    key_fingerprint: s.key_fingerprint.clone(),
                    used_by,
                    stale,
                }
            })
            .collect(),
    )
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum PutSecretRequest {
    Literal { value: String },
    File { content: String },
    Generate { generate: GenerateSpec },
}

#[derive(Deserialize)]
pub(crate) struct GenerateSpec {
    length: usize,
    charset: Charset,
}

async fn put_secret(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(body): Json<PutSecretRequest>,
) -> Result<StatusCode, ApiError> {
    if is_reserved_secret(&name) {
        return Err(ApiError::BadRequest(format!("{name} is a reserved name")));
    }
    store_secret(&state, &name, body, None).await?;
    Ok(StatusCode::OK)
}

/// The caller has already refused reserved names.
pub(crate) async fn store_secret(
    state: &AppState,
    name: &str,
    body: PutSecretRequest,
    owner: Option<String>,
) -> Result<u64, ApiError> {
    let plaintext = match body {
        PutSecretRequest::Literal { value } => value.into_bytes(),
        PutSecretRequest::File { content } => {
            cl_raft::base64_decode(&content).map_err(ApiError::BadRequest)?
        }
        PutSecretRequest::Generate { generate } => {
            secrets::generate(generate.length, generate.charset)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?
        }
    };
    if plaintext.len() > MAX_OBJECT_BYTES {
        return Err(ApiError::BadRequest(format!(
            "secret {name} is over the {MAX_OBJECT_BYTES} byte limit"
        )));
    }

    let key_guard = state.key.read().await;
    let key = key_guard
        .as_ref()
        .ok_or_else(|| ApiError::Conflict("this node holds no cluster key".into()))?;
    let sealed = Sealed::seal(key, name, &plaintext).map_err(ApiError::internal)?;
    let key_fingerprint = key.fingerprint();
    drop(key_guard);

    let response = state
        .cluster
        .submit(ClusterRequest::PutSecret {
            name: name.to_string(),
            sealed: sealed.blob,
            key_fingerprint,
            owner,
        })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::BadRequest(msg));
    }
    Ok(state
        .cluster
        .state()
        .await
        .secrets
        .get(name)
        .map(|s| s.revision)
        .unwrap_or(0))
}

async fn delete_secret(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    if is_reserved_secret(&name) {
        return Err(ApiError::BadRequest(format!("{name} is a reserved name")));
    }
    let response = state
        .cluster
        .submit(ClusterRequest::RemoveSecret { name })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct KeyStatus {
    held: bool,
    fingerprint: Option<String>,
}

async fn get_key(_identity: Identity, State(state): State<AppState>) -> Json<KeyStatus> {
    let key = state.key.read().await;
    Json(KeyStatus {
        held: key.is_some(),
        fingerprint: key.as_ref().map(|k| k.fingerprint()),
    })
}

#[derive(Deserialize)]
struct UploadKeyRequest {
    key: String,
}

async fn post_key(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Json(body): Json<UploadKeyRequest>,
) -> Result<StatusCode, ApiError> {
    let mut key_guard = state.key.write().await;
    if key_guard.is_some() {
        return Err(ApiError::Conflict(
            "this node already holds a cluster key; refusing to overwrite it".into(),
        ));
    }
    let key = ClusterKey::parse(&body.key).map_err(ApiError::BadRequest)?;
    key.save(&state.key_path).map_err(ApiError::internal)?;
    let key = std::sync::Arc::new(key);
    *key_guard = Some(key.clone());
    drop(key_guard);
    let _ = state.key_tx.send(Some(key));
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_self_update_run_config_is_excluded_from_the_generic_listing() {
        assert!(is_reserved(cl_update::plan::RUN_CONFIG));
        assert!(!is_reserved("a_users_config"));
    }

    #[test]
    fn the_self_update_deploy_key_is_excluded_from_the_generic_secret_listing() {
        assert!(is_reserved_secret(cl_update::plan::GITHUB_TOKEN_SECRET));
        assert!(!is_reserved_secret("db_password"));
    }

    #[test]
    fn the_git_backup_objects_are_excluded_from_the_generic_listings() {
        assert!(is_reserved(cl_backup::deploy_key::DEPLOY_KEY_PUBLIC_CONFIG));
        assert!(is_reserved(cl_backup::status::LAST_EXPORT_CONFIG));
        assert!(is_reserved_secret(
            cl_backup::deploy_key::DEPLOY_KEY_PRIVATE_SECRET
        ));
    }

    #[test]
    fn the_restic_destination_secrets_are_excluded_from_the_generic_secret_listing() {
        assert!(is_reserved_secret(
            &cl_restic::secret_names::password_secret_name("d1")
        ));
        assert!(is_reserved_secret(
            &cl_restic::secret_names::credentials_secret_name("d1")
        ));
    }
}
