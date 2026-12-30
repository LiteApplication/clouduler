//! `/api/stacks`.

use std::collections::BTreeMap;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cl_config::{validate_stack_name, StackFile, StackRequirements};
use cl_raft::Request as ClusterRequest;
use cl_secret::Sealed;
use serde::{Deserialize, Serialize};

use crate::auth::{Identity, RequireAdmin};
use crate::error::ApiError;
use crate::server::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/stacks", get(list))
        .route("/api/stacks/{name}", get(detail).put(deploy).delete(remove))
        .route("/api/stacks/{name}/validate", post(validate))
        .route(
            "/api/stacks/{name}/prioritize",
            axum::routing::put(prioritize).delete(unprioritize),
        )
        .route("/api/stacks/{name}/update-webhook", get(update_webhook_url))
        .route(
            "/api/stacks/{name}/update-webhook/regenerate",
            post(regenerate_update_webhook),
        )
        .route(
            "/api/stacks/{name}/update-webhook/{token}",
            post(update_webhook),
        )
}

#[derive(Serialize)]
struct StackSummary {
    name: String,
    revision: u64,
    deployed_at: i64,
}

async fn list(_identity: Identity, State(state): State<AppState>) -> Json<Vec<StackSummary>> {
    let cluster_state = state.cluster.snapshot().await;
    Json(
        cluster_state
            .stacks
            .values()
            .map(|s| StackSummary {
                name: s.name.clone(),
                revision: s.revision,
                deployed_at: s.deployed_at,
            })
            .collect(),
    )
}

#[derive(Serialize)]
pub(crate) struct StackDetail {
    pub(crate) name: String,
    pub(crate) spec: String,
    pub(crate) revision: u64,
    pub(crate) configs: Vec<String>,
    pub(crate) secrets: Vec<String>,
    pub(crate) used_configs: Vec<String>,
    pub(crate) used_secrets: Vec<String>,
    pub(crate) requirements: StackRequirements,
    pub(crate) deployed_at: i64,
    pub(crate) previous_spec: Option<String>,
}

async fn detail(
    _identity: Identity,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<StackDetail>, ApiError> {
    Ok(Json(stack_detail(&state, &name).await?))
}

/// The spec is verbatim; it holds secret *names* only.
pub(crate) async fn stack_detail(state: &AppState, name: &str) -> Result<StackDetail, ApiError> {
    let cluster_state = state.cluster.snapshot().await;
    let stack = cluster_state
        .stacks
        .get(name)
        .ok_or_else(|| ApiError::NotFound(format!("no stack {name}")))?;
    // Validated at deploy time, so a parse failure means corrupted state.
    let requirements = match StackFile::parse(&stack.spec) {
        Ok(parsed) => {
            let mut r = parsed.requirements();
            let cfg = state.cluster_config.read().await;
            r.hosts = parsed.hosts(&cfg);
            r
        }
        Err(_) => StackRequirements::default(),
    };
    Ok(StackDetail {
        name: stack.name.clone(),
        spec: stack.spec.clone(),
        revision: stack.revision,
        configs: stack.configs.iter().cloned().collect(),
        secrets: stack.secrets.iter().cloned().collect(),
        used_configs: stack.used_configs.iter().cloned().collect(),
        used_secrets: stack.used_secrets.iter().cloned().collect(),
        requirements,
        deployed_at: stack.deployed_at,
        previous_spec: stack.previous_spec.clone(),
    })
}

#[derive(Deserialize)]
struct DeployRequest {
    spec: String,
    #[serde(default)]
    configs: BTreeMap<String, String>,
    /// Secret name to base64 plaintext; sealed here before anything reaches the log.
    #[serde(default)]
    secrets: BTreeMap<String, String>,
    /// Service name to OpenTofu module text. Absent keeps the stack's modules; present replaces them.
    #[serde(default)]
    terraform: Option<BTreeMap<String, String>>,
}

/// Refuse a deploy whose overlay would share a network, subnet and bridge with another stack's
/// (`cl_sched::run::overlay_collision`). Checked here, not in raft apply, which has no cluster config.
async fn check_overlay_collision(
    state: &AppState,
    name: &str,
    parsed: &StackFile,
) -> Result<(), ApiError> {
    let cfg = state.cluster_config.read().await.clone();
    let cluster_state = state.cluster.snapshot().await;
    let others: Vec<(&str, StackFile)> = cluster_state
        .stacks
        .iter()
        .filter(|(other, _)| other.as_str() != name)
        .filter_map(|(other, s)| Some((other.as_str(), StackFile::parse(&s.spec).ok()?)))
        .collect();
    let all = others
        .iter()
        .map(|(n, f)| (*n, f))
        .chain(std::iter::once((name, parsed)));
    let all: Vec<(&str, &StackFile)> = all.collect();
    if let Some((subnet, a, b)) = cl_sched::run::overlay_subnet_collision(&cfg, all.iter().copied())
    {
        return Err(ApiError::Conflict(format!(
            "stacks {a} and {b} both pin overlay subnets overlapping {subnet}: \
             give them distinct, non-overlapping subnets"
        )));
    }
    match cl_sched::run::overlay_collision(&cfg, all) {
        Some((overlay, a, b)) => Err(ApiError::Conflict(format!(
            "stacks {a} and {b} would both use the overlay network {overlay} \
             (`<stack>_<network>`), which would break isolation between them: \
             rename one of the stacks or networks"
        ))),
        None => Ok(()),
    }
}

/// One stack owns each proxy route (hostname + path prefix): refuse a spec whose routes take the
/// dashboard or a login portal, a route another stack already serves, or one a redirect or static route already uses.
/// The message names the owner.
fn proxy_host_conflict(
    name: &str,
    parsed: &StackFile,
    cfg: &cl_config::ClusterConfig,
    cluster_state: &cl_raft::ClusterState,
) -> Option<String> {
    let mine = parsed.proxy_hosts(cfg);
    let my_claims = parsed.proxy_claims(cfg);
    if mine.is_empty() {
        return None;
    }
    for (host, owner) in cfg.reserved_proxy_hosts() {
        if mine.contains(&host) {
            return Some(format!(
                "proxy host {host} is the hostname of {owner}: a stack route cannot take it"
            ));
        }
    }
    for (other, stack) in &cluster_state.stacks {
        if other.as_str() == name {
            continue;
        }
        let Ok(file) = StackFile::parse(&stack.spec) else {
            continue;
        };
        if let Some((host, prefix)) = file
            .proxy_claims(cfg)
            .into_iter()
            .find(|c| my_claims.contains(c))
        {
            let what = prefix.map_or(host.clone(), |p| format!("{host}{p}"));
            return Some(format!(
                "proxy route {what} is already served by stack {other}: a hostname can be shared only on different path prefixes, pick another host or prefix"
            ));
        }
    }
    let qualified = |host: &str, network: &str| {
        cl_config::qualify(
            host,
            cfg.networks.get(network).and_then(|n| n.domain.as_deref()),
        )
    };
    for rule in crate::redirects::RedirectStore::load(cluster_state).rules {
        let host = qualified(&rule.host, &rule.network);
        if mine.contains(&host) {
            return Some(format!(
                "proxy host {host} is already used by a redirect rule: remove the redirect or pick another host"
            ));
        }
    }
    for rule in crate::static_routes::StaticRouteStore::load(cluster_state).routes {
        let host = qualified(&rule.host, &rule.network);
        if mine.contains(&host) {
            return Some(format!(
                "proxy host {host} is already used by a static route: remove the route or pick another host"
            ));
        }
    }
    None
}

async fn check_proxy_hosts(
    state: &AppState,
    name: &str,
    parsed: &StackFile,
) -> Result<(), ApiError> {
    let cfg = state.cluster_config.read().await.clone();
    let cluster_state = state.cluster.snapshot().await;
    match proxy_host_conflict(name, parsed, &cfg, &cluster_state) {
        Some(msg) => Err(ApiError::Conflict(msg)),
        None => Ok(()),
    }
}

/// Refuse a name unsafe in container names, overlay networks and the git export (`validate_stack_name`).
/// An existing stack under exactly this name passes with a warning so it stays redeployable; not in
/// raft apply, which must keep replaying old logs.
pub(crate) async fn check_stack_name(state: &AppState, name: &str) -> Result<(), ApiError> {
    let Err(reason) = validate_stack_name(name) else {
        return Ok(());
    };
    if state.cluster.read(|s| s.stacks.contains_key(name)).await {
        tracing::warn!(stack = %name, %reason, "redeploying a stack whose name would no longer be accepted");
        return Ok(());
    }
    Err(ApiError::BadRequest(reason))
}

async fn deploy(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(body): Json<DeployRequest>,
) -> Result<StatusCode, ApiError> {
    let decode = |m: BTreeMap<String, String>| -> Result<BTreeMap<String, Vec<u8>>, ApiError> {
        m.into_iter()
            .map(|(k, v)| Ok((k, cl_raft::base64_decode(&v).map_err(ApiError::BadRequest)?)))
            .collect()
    };
    let configs = decode(body.configs)?;
    let secrets = decode(body.secrets)?;
    deploy_stack(&state, &name, body.spec, configs, secrets, body.terraform).await?;
    Ok(StatusCode::OK)
}

/// The cluster-aware half of validation, the same check the CLI runs; every `deploy_stack` caller goes through it.
async fn validate_against_cluster(
    state: &AppState,
    name: &str,
    parsed: &StackFile,
) -> Result<(), ApiError> {
    let cfg = state.cluster_config.read().await;
    cluster_check(name, parsed, &cfg)
}

fn cluster_check(
    name: &str,
    parsed: &StackFile,
    cfg: &cl_config::ClusterConfig,
) -> Result<(), ApiError> {
    parsed
        .validate_named(name, cfg)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    check_no_reserved_secrets(&parsed.requirements()).map_err(ApiError::BadRequest)?;
    super::terraform::check_output_targets(parsed)
}

/// Reserved secrets are the cluster's own credentials (git deploy key, registry logins, tokens): no
/// workload may mount them, and a stack may not claim one by bundling a `file:` secret under its name.
pub(crate) fn check_no_reserved_secrets(r: &StackRequirements) -> Result<(), String> {
    let bad: Vec<&str> = r
        .secrets
        .iter()
        .chain(&r.file_secrets)
        .map(String::as_str)
        .filter(|n| super::objects::is_reserved_secret(n))
        .collect();
    if bad.is_empty() {
        return Ok(());
    }
    Err(format!(
        "secret(s) {} are reserved for the cluster's own use and cannot be used by a stack",
        bad.join(", ")
    ))
}

/// `terraform` (service to module text) is validated and replaces the stack's modules after the deploy; `None` keeps them.
/// Validates, seals and stores the plaintext `secrets` the spec owns (others are ignored), then
/// hands the rest to `deploy_from_files`. Inputs are already decoded from base64.
pub(crate) async fn deploy_stack(
    state: &AppState,
    name: &str,
    spec: String,
    configs: BTreeMap<String, Vec<u8>>,
    secrets: BTreeMap<String, Vec<u8>>,
    terraform: Option<BTreeMap<String, String>>,
) -> Result<(), ApiError> {
    check_stack_name(state, name).await?;
    if let Some(modules) = &terraform {
        super::terraform::validate_modules(modules)?;
    }
    let secrets_to_write = {
        let parsed = StackFile::parse(&spec).map_err(|e| ApiError::BadRequest(e.to_string()))?;
        if let Some(modules) = &terraform {
            for service in modules.keys() {
                if !parsed.services.contains_key(service) {
                    return Err(ApiError::BadRequest(format!(
                        "terraform module for {service}: the spec has no service {service}"
                    )));
                }
            }
        }
        check_overlay_collision(state, name, &parsed).await?;
        validate_against_cluster(state, name, &parsed).await?;
        let requirements = parsed.requirements();
        let cluster_state = state.cluster.snapshot().await;
        for config_name in &requirements.file_configs {
            if !configs.contains_key(config_name)
                && !cluster_state.configs.contains_key(config_name)
            {
                return Err(ApiError::BadRequest(format!(
                    "config {config_name} needs content: it has no existing value to keep"
                )));
            }
        }
        for secret_name in &requirements.file_secrets {
            if !secrets.contains_key(secret_name)
                && !cluster_state.secrets.contains_key(secret_name)
            {
                return Err(ApiError::BadRequest(format!(
                    "secret {secret_name} needs content: it has no existing value to keep"
                )));
            }
        }
        secrets
            .into_iter()
            .filter(|(k, _)| requirements.file_secrets.contains(k))
            .collect::<BTreeMap<_, _>>()
    };

    if !secrets_to_write.is_empty() {
        let key_guard = state.key.read().await;
        let key = key_guard
            .as_ref()
            .ok_or_else(|| ApiError::Conflict("this node holds no cluster key".into()))?;
        for (secret_name, plaintext) in &secrets_to_write {
            let sealed = Sealed::seal(key, secret_name, plaintext).map_err(ApiError::internal)?;
            let response = state
                .cluster
                .submit(ClusterRequest::PutSecret {
                    name: secret_name.clone(),
                    sealed: sealed.blob,
                    key_fingerprint: key.fingerprint(),
                    owner: Some(name.to_string()),
                })
                .await
                .map_err(ApiError::not_leader)?;
            if let Some(msg) = response.error {
                return Err(ApiError::BadRequest(msg));
            }
        }
    }

    deploy_from_files(state, name, spec, configs).await?;
    if let Some(modules) = terraform {
        super::terraform::set_stack_modules(state, name, modules).await?;
        state.nudges.terraform.notify_one();
    }
    Ok(())
}

/// Parses, validates, submits, then writes the configs the stack owns. Shared with
/// `routes::git_backup`'s git -> cluster sync, which has no secret content (git-mirrored secrets are
/// age-encrypted for the admin, not this cluster's key).
pub(crate) async fn deploy_from_files(
    state: &AppState,
    name: &str,
    spec: String,
    configs: BTreeMap<String, Vec<u8>>,
) -> Result<(), ApiError> {
    check_stack_name(state, name).await?;
    let parsed = StackFile::parse(&spec).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    check_overlay_collision(state, name, &parsed).await?;
    check_proxy_hosts(state, name, &parsed).await?;
    let requirements = parsed.requirements();
    check_no_reserved_secrets(&requirements).map_err(ApiError::BadRequest)?;

    // Owned names come from the stack's own spec, not this request: a redeploy that omits an unchanged
    // config must keep its claim, and a config renamed out of the spec must not linger.
    let cluster_state = state.cluster.snapshot().await;
    for config_name in &requirements.file_configs {
        if !configs.contains_key(config_name) && !cluster_state.configs.contains_key(config_name) {
            return Err(ApiError::BadRequest(format!(
                "config {config_name} needs content: it has no existing value to keep"
            )));
        }
    }

    let response = state
        .cluster
        .submit(ClusterRequest::DeployStack {
            name: name.to_string(),
            spec,
            at: crate::auth::oauth::now_secs(),
        })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::BadRequest(msg));
    }

    for config_name in &requirements.file_configs {
        let Some(content) = configs.get(config_name) else {
            continue;
        };
        let response = state
            .cluster
            .submit(ClusterRequest::PutConfig {
                name: config_name.clone(),
                content: cl_backup::tree::encode_config_content(content),
                owner: Some(name.to_string()),
            })
            .await
            .map_err(ApiError::not_leader)?;
        if let Some(msg) = response.error {
            return Err(ApiError::BadRequest(msg));
        }
    }

    let response = state
        .cluster
        .submit(ClusterRequest::SetStackObjects {
            name: name.to_string(),
            configs: requirements.file_configs,
            secrets: requirements.file_secrets,
            used_configs: requirements.configs,
            used_secrets: requirements.secrets,
        })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::BadRequest(msg));
    }

    Ok(())
}

async fn remove(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    remove_stack(&state, name).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn remove_stack(state: &AppState, name: String) -> Result<(), ApiError> {
    let secret = webhook_secret_name(&name);
    let response = state
        .cluster
        .submit(ClusterRequest::RemoveStack { name })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    // Best effort: a leftover token would revive the old URL if a same-named stack were deployed.
    let _ = state
        .cluster
        .submit(ClusterRequest::RemoveSecret { name: secret })
        .await;
    Ok(())
}

async fn prioritize(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    set_prioritized(&state, name, true).await
}

async fn unprioritize(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    set_prioritized(&state, name, false).await
}

async fn set_prioritized(
    state: &AppState,
    stack: String,
    on: bool,
) -> Result<StatusCode, ApiError> {
    let response = state
        .cluster
        .submit(ClusterRequest::SetPrioritized { stack, on })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::Conflict(msg));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ValidateRequest {
    spec: String,
}

#[derive(Serialize)]
pub(crate) struct ValidationError {
    pub(crate) path: String,
    pub(crate) message: String,
}

#[derive(Serialize)]
pub(crate) struct ValidateResponse {
    pub(crate) valid: bool,
    pub(crate) errors: Vec<ValidationError>,
    pub(crate) requirements: Option<StackRequirements>,
    /// One entry per service, so the ui can show a placement table per container.
    pub(crate) per_service: BTreeMap<String, StackRequirements>,
}

async fn validate(
    _identity: Identity,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(body): Json<ValidateRequest>,
) -> Json<ValidateResponse> {
    Json(validate_stack(&state, &name, &body.spec).await)
}

/// Never fails: a bad spec or name is reported in the body.
pub(crate) async fn validate_stack(state: &AppState, name: &str, spec: &str) -> ValidateResponse {
    if let Err(e) = check_stack_name(state, name).await {
        return ValidateResponse {
            valid: false,
            errors: vec![ValidationError {
                path: String::new(),
                message: e.to_string(),
            }],
            requirements: None,
            per_service: BTreeMap::new(),
        };
    }
    match StackFile::parse(spec) {
        Ok(parsed) if !crate::alerts::settings::stack_key_errors(&parsed).is_empty() => {
            ValidateResponse {
                valid: false,
                errors: crate::alerts::settings::stack_key_errors(&parsed)
                    .into_iter()
                    .map(|message| ValidationError {
                        path: String::new(),
                        message,
                    })
                    .collect(),
                requirements: None,
                per_service: BTreeMap::new(),
            }
        }
        Ok(parsed) => {
            let cfg = state.cluster_config.read().await;
            if let Err(e) = parsed.validate_named(name, &cfg) {
                return ValidateResponse {
                    valid: false,
                    errors: vec![ValidationError {
                        path: String::new(),
                        message: e.to_string(),
                    }],
                    requirements: None,
                    per_service: BTreeMap::new(),
                };
            }
            let mut requirements = parsed.requirements();
            if let Err(message) = check_no_reserved_secrets(&requirements) {
                return ValidateResponse {
                    valid: false,
                    errors: vec![ValidationError {
                        path: String::new(),
                        message,
                    }],
                    requirements: None,
                    per_service: BTreeMap::new(),
                };
            }
            requirements.hosts = parsed.hosts(&cfg);
            ValidateResponse {
                valid: true,
                errors: Vec::new(),
                requirements: Some(requirements),
                per_service: parsed.service_requirements(),
            }
        }
        Err(e) => ValidateResponse {
            valid: false,
            errors: vec![ValidationError {
                path: String::new(),
                message: e.to_string(),
            }],
            requirements: None,
            per_service: BTreeMap::new(),
        },
    }
}

const WEBHOOK_SECRET_PREFIX: &str = "_clouduler_stack_webhook_";

fn webhook_secret_name(stack: &str) -> String {
    format!("{WEBHOOK_SECRET_PREFIX}{stack}")
}

pub(crate) fn is_reserved_webhook_secret(name: &str) -> bool {
    name.starts_with(WEBHOOK_SECRET_PREFIX)
}

async fn read_webhook_token(state: &AppState, stack: &str) -> Option<String> {
    let secret = webhook_secret_name(stack);
    let entry = state
        .cluster
        .read(|s| s.secrets.get(&secret).cloned())
        .await?;
    let key_guard = state.key.read().await;
    let key = key_guard.as_ref()?;
    let opened = Sealed::from_blob(entry.sealed).open(key, &secret).ok()?;
    std::str::from_utf8(&opened).ok().map(str::to_owned)
}

async fn issue_webhook_token(state: &AppState, stack: &str) -> Result<String, ApiError> {
    let mut buf = [0u8; 24];
    rand::fill(&mut buf);
    let token: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    let secret = webhook_secret_name(stack);

    let key_guard = state.key.read().await;
    let key = key_guard
        .as_ref()
        .ok_or_else(|| ApiError::Conflict("this node holds no cluster key".into()))?;
    let sealed = Sealed::seal(key, &secret, token.as_bytes()).map_err(ApiError::internal)?;
    let key_fingerprint = key.fingerprint();
    drop(key_guard);

    let response = state
        .cluster
        .submit(ClusterRequest::PutSecret {
            name: secret,
            sealed: sealed.blob,
            key_fingerprint,
            owner: None,
        })
        .await
        .map_err(ApiError::not_leader)?;
    if let Some(msg) = response.error {
        return Err(ApiError::BadRequest(msg));
    }
    Ok(token)
}

#[derive(Serialize)]
struct UpdateWebhook {
    path: String,
}

fn webhook_path(stack: &str, token: &str) -> UpdateWebhook {
    UpdateWebhook {
        path: format!("/api/stacks/{stack}/update-webhook/{token}"),
    }
}

async fn update_webhook_url(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<UpdateWebhook>, ApiError> {
    if !state.cluster.read(|s| s.stacks.contains_key(&name)).await {
        return Err(ApiError::NotFound(format!("no stack {name}")));
    }
    let token = match read_webhook_token(&state, &name).await {
        Some(token) => token,
        None => issue_webhook_token(&state, &name).await?,
    };
    Ok(Json(webhook_path(&name, &token)))
}

async fn regenerate_update_webhook(
    _admin: RequireAdmin,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<UpdateWebhook>, ApiError> {
    if !state.cluster.read(|s| s.stacks.contains_key(&name)).await {
        return Err(ApiError::NotFound(format!("no stack {name}")));
    }
    let token = issue_webhook_token(&state, &name).await?;
    Ok(Json(webhook_path(&name, &token)))
}

/// The same rolling update as the Updates view; answers 202 once queued.
async fn update_webhook(
    State(state): State<AppState>,
    peer: Option<axum::Extension<ConnectInfo<std::net::SocketAddr>>>,
    headers: axum::http::HeaderMap,
    Path((name, token)): Path<(String, String)>,
) -> Result<(StatusCode, Json<super::updates::Accepted>), ApiError> {
    let ip =
        crate::webhook_guard::client_ip(&headers, peer.map(|axum::Extension(ConnectInfo(a))| a));
    state.webhook_failures.check(ip)?;
    let ok = read_webhook_token(&state, &name)
        .await
        .is_some_and(|expected| {
            crate::webhook_guard::constant_time_eq(expected.as_bytes(), token.as_bytes())
        });
    if !ok {
        state.webhook_failures.record_failure(ip);
        return Err(ApiError::Unauthenticated("bad webhook token".into()));
    }
    let cluster_state = state.cluster.snapshot().await;
    if !cluster_state.stacks.contains_key(&name) {
        return Err(ApiError::NotFound(format!("no stack {name}")));
    }
    let instances: Vec<String> = cluster_state
        .assignments
        .keys()
        .filter(|i| i.stack == name)
        .map(|i| i.to_string())
        .collect();
    drop(cluster_state);
    if instances.is_empty() {
        return Err(ApiError::NotFound(format!("stack {name} has no instances")));
    }
    Ok(
        super::updates::apply_selection(&state, super::updates::InstanceSelection { instances })
            .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLUSTER: &str = "\
cluster:
  name: t
  network: cluster
networks:
  cluster:
    type: private
    subnet: 10.10.0.0/24
    domain: cl.test
nodes:
  n1:
    id: 3b0f6c4a-3d3f-4a8e-9b8b-2c1e6a2a9f01
    role: manager
    network:
      cluster: 10.10.0.1
web:
  address: api
  network: cluster
  port: 8443
";

    #[test]
    fn stacks_cannot_use_reserved_secrets() {
        let cfg = cl_config::ClusterConfig::parse(CLUSTER).unwrap();
        for name in [
            "_clouduler_git_backup_webhook_secret",
            "_clouduler_stack_webhook_x",
            "_clouduler_registry_ghcr",
        ] {
            let spec = format!(
                "services:\n  a:\n    image: x\n    secrets:\n      - {name}\nsecrets:\n  {name}: {{}}\n"
            );
            let parsed = StackFile::parse(&spec).unwrap();
            let r = cluster_check("a", &parsed, &cfg);
            assert!(
                r.is_err() && format!("{r:?}").contains("reserved"),
                "{name}: {r:?}"
            );
        }
        let ok = StackFile::parse(
            "services:\n  a:\n    image: x\n    secrets:\n      - db\nsecrets:\n  db: {}\n",
        )
        .unwrap();
        assert!(cluster_check("a", &ok, &cfg).is_ok());
    }

    #[test]
    fn deploy_checks_the_spec_against_the_cluster() {
        let cfg = cl_config::ClusterConfig::parse(CLUSTER).unwrap();
        let ok = StackFile::parse("services:\n  a:\n    image: x\n").unwrap();
        assert!(cluster_check("a", &ok, &cfg).is_ok());
        let bad = StackFile::parse(
            "services:\n  a:\n    image: x\n    volumes:\n      - nodrive/vol:/data\n",
        )
        .unwrap();
        assert!(cluster_check("a", &bad, &cfg).is_err());
    }

    fn proxied(host: &str) -> String {
        format!(
            "networks:\n  cluster: {{}}\nservices:\n  web:\n    image: x\n    networks: [cluster]\n    x-clouduler:\n      proxy:\n        - host: {host}\n          network: cluster\n          port: 80\n"
        )
    }

    fn state_with(stacks: &[(&str, String)]) -> cl_raft::ClusterState {
        let mut state = cl_raft::ClusterState::default();
        for (name, spec) in stacks {
            state.stacks.insert(
                name.to_string(),
                serde_json::from_value(serde_json::json!({
                    "name": name, "spec": spec, "revision": 1
                }))
                .unwrap(),
            );
        }
        state
    }

    #[test]
    fn a_proxy_host_belongs_to_one_stack() {
        let cfg = cl_config::ClusterConfig::parse(CLUSTER).unwrap();
        let state = state_with(&[("owner", proxied("shop"))]);
        let mine = |host: &str| StackFile::parse(&proxied(host)).unwrap();

        let msg = proxy_host_conflict("thief", &mine("shop.cl.test"), &cfg, &state).unwrap();
        assert!(
            msg.contains("shop.cl.test") && msg.contains("owner"),
            "{msg}"
        );
        // The owner may redeploy, and another host is free.
        assert!(proxy_host_conflict("owner", &mine("shop"), &cfg, &state).is_none());
        assert!(proxy_host_conflict("thief", &mine("other"), &cfg, &state).is_none());
    }

    #[test]
    fn a_proxy_host_can_be_shared_on_another_path_prefix() {
        let cfg = cl_config::ClusterConfig::parse(CLUSTER).unwrap();
        let state = state_with(&[("owner", proxied("shop"))]);
        let prefixed = |prefix: &str| {
            StackFile::parse(&proxied("shop").replace(
                "          port: 80\n",
                &format!("          port: 80\n          path_prefix: {prefix}\n"),
            ))
            .unwrap()
        };
        // The owner holds the whole host, so a prefix under it is a different route.
        assert!(proxy_host_conflict("other", &prefixed("/admin"), &cfg, &state).is_none());

        // The same prefix, with or without a trailing slash, is still taken.
        let spec = proxied("shop").replace(
            "          port: 80\n",
            "          port: 80\n          path_prefix: /admin\n",
        );
        let state = state_with(&[("owner", spec)]);
        assert!(proxy_host_conflict("other", &prefixed("/admin/"), &cfg, &state).is_some());
        assert!(proxy_host_conflict("other", &prefixed("/other"), &cfg, &state).is_none());
    }

    #[test]
    fn a_proxy_host_cannot_be_the_dashboard() {
        let cfg = cl_config::ClusterConfig::parse(CLUSTER).unwrap();
        let spec = StackFile::parse(&proxied("api")).unwrap();
        let msg = proxy_host_conflict("a", &spec, &cfg, &state_with(&[])).unwrap();
        assert!(msg.contains("dashboard"), "{msg}");
    }
}
