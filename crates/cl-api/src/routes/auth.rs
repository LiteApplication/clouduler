//! `/auth/*`: identity, logout, and the OIDC redirect dance.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;

use crate::auth::keys::{self, ApiKeyStore};
use crate::auth::middleware::check_csrf;
use crate::auth::oidc::{check_state_cookie, LOGIN_TIMEOUT, STATE_COOKIE_NAME, STATE_COOKIE_PATH};
use crate::auth::session::COOKIE_NAME;
use crate::auth::{Identity, Role};
use crate::error::ApiError;
use crate::server::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/me", get(me))
        .route("/auth/login", post(login_with_key))
        .route("/auth/logout", post(logout))
        .route("/auth/oidc/login", get(login))
        .route("/auth/oidc/callback", get(callback))
}

#[derive(serde::Serialize)]
struct MeResponse {
    #[serde(flatten)]
    identity: Identity,
    mcp_enabled: bool,
}

async fn me(identity: Identity, State(state): State<AppState>) -> impl IntoResponse {
    let mcp_enabled = crate::auth::oauth::mcp_enabled(&*state.cluster_config.read().await);
    Json(MeResponse {
        identity,
        mcp_enabled,
    })
}

async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
    method: axum::http::Method,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    check_csrf(&method, &headers)?;
    if let Some(cookie) = jar.get(COOKIE_NAME) {
        state.sessions.remove(cookie.value()).await;
    }
    let cleared = Cookie::build((COOKIE_NAME, ""))
        .path("/")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .build();
    Ok((jar.remove(cleared), StatusCode::OK))
}

#[derive(Deserialize)]
struct LoginParams {
    key: String,
}

/// `EventSource` cannot carry an Authorization header, so SSE endpoints are invisible to bearer auth. Exchanging the
/// key once for the OIDC session cookie authenticates the streams and keeps the key out of browser storage.
async fn login_with_key(
    State(state): State<AppState>,
    jar: CookieJar,
    method: axum::http::Method,
    headers: axum::http::HeaderMap,
    extensions: axum::http::Extensions,
    Json(params): Json<LoginParams>,
) -> Result<impl IntoResponse, ApiError> {
    check_csrf(&method, &headers)?;
    // Behind the node-local reverse proxy every login arrives from loopback; key on the client it forwarded for.
    let source = extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| crate::webhook_guard::client_ip(&headers, Some(c.0)));
    if let Some(ip) = source {
        if !state.login_limiter.allowed(ip) {
            return Err(ApiError::TooManyRequests(
                "too many failed logins from this address, try again in a few minutes".into(),
            ));
        }
    }
    let fail = |message: &str| {
        if let Some(ip) = source {
            state.login_limiter.record_failure(ip);
        }
        ApiError::Unauthenticated(message.into())
    };
    let (id, secret) =
        keys::parse(params.key.trim()).ok_or_else(|| fail("that is not an api key"))?;
    let cluster_state = state.cluster.snapshot().await;
    let store = ApiKeyStore::load(&cluster_state);
    let identity = keys::verify(&store, id, secret)
        .map(|record| Identity {
            subject: record.id.clone(),
            username: record.name.clone().unwrap_or_else(|| record.id.clone()),
            role: Role::Admin,
        })
        .ok_or_else(|| fail("invalid api key"))?;
    if let Some(ip) = source {
        state.login_limiter.record_success(ip);
    }

    let session_ttl = state.cluster_config.read().await.auth.session_ttl;
    let session_id = state
        .sessions
        .create_for_key(identity.clone(), session_ttl)
        .await?;
    Ok((
        jar.add(session_cookie(session_id, session_ttl)),
        Json(identity),
    ))
}

/// The one place the cookie's flags are decided, so the api key and OIDC paths cannot drift. Always `Secure`: the server only speaks TLS.
fn session_cookie(session_id: String, ttl: std::time::Duration) -> Cookie<'static> {
    Cookie::build((COOKIE_NAME, session_id))
        .path("/")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .max_age(::cookie::time::Duration::seconds(ttl.as_secs() as i64))
        .build()
}

/// `Lax` suffices: the provider's redirect back is a top-level GET. The state is random and only meaningful server side.
fn state_cookie(state: String) -> Cookie<'static> {
    Cookie::build((STATE_COOKIE_NAME, state))
        .path(STATE_COOKIE_PATH)
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .max_age(::cookie::time::Duration::seconds(
            LOGIN_TIMEOUT.as_secs() as i64
        ))
        .build()
}

const RETURN_COOKIE_NAME: &str = "cl_oidc_return";

fn safe_return_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path.len() <= 2048
}

fn return_cookie(path: String) -> Cookie<'static> {
    Cookie::build((RETURN_COOKIE_NAME, path))
        .path(STATE_COOKIE_PATH)
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .max_age(::cookie::time::Duration::seconds(
            LOGIN_TIMEOUT.as_secs() as i64
        ))
        .build()
}

#[derive(Deserialize)]
struct LoginQuery {
    #[serde(default)]
    return_to: Option<String>,
}

async fn login(
    State(state): State<AppState>,
    Query(query): Query<LoginQuery>,
    jar: CookieJar,
) -> Result<impl IntoResponse, ApiError> {
    let oidc_guard = state.oidc.read().await;
    let oidc = oidc_guard
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("oidc is not configured".into()))?;
    let (url, login_state) = oidc.start_login().await?;
    let mut jar = jar.add(state_cookie(login_state));
    match query.return_to.filter(|p| safe_return_path(p)) {
        Some(path) => jar = jar.add(return_cookie(path)),
        None => jar = jar.remove(return_cookie(String::new())),
    }
    Ok((jar, Redirect::to(&url)))
}

#[derive(Deserialize)]
struct CallbackParams {
    code: String,
    state: String,
}

async fn callback(
    State(state): State<AppState>,
    Query(params): Query<CallbackParams>,
    jar: CookieJar,
) -> Response {
    let cookie_state = jar.get(STATE_COOKIE_NAME).map(|c| c.value().to_string());
    let return_to = jar
        .get(RETURN_COOKIE_NAME)
        .map(|c| c.value().to_string())
        .filter(|p| safe_return_path(p))
        .unwrap_or_else(|| "/".to_string());
    let had_return = jar.get(RETURN_COOKIE_NAME).is_some();
    let mut jar = jar.remove(state_cookie(String::new()));
    if had_return {
        jar = jar.remove(return_cookie(String::new()));
    }
    match finish(&state, params, cookie_state).await {
        Ok(session) => (jar.add(session), Redirect::to(&return_to)).into_response(),
        Err(e) => (jar, e).into_response(),
    }
}

async fn finish(
    state: &AppState,
    params: CallbackParams,
    cookie_state: Option<String>,
) -> Result<Cookie<'static>, ApiError> {
    check_state_cookie(cookie_state.as_deref(), &params.state)?;
    let oidc_guard = state.oidc.read().await;
    let oidc = oidc_guard
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("oidc is not configured".into()))?;
    let identity = oidc.finish_login(params.code, params.state).await?;
    drop(oidc_guard);
    let session_ttl = state.cluster_config.read().await.auth.session_ttl;
    let session_id = state.sessions.create(identity, session_ttl).await?;
    Ok(session_cookie(session_id, session_ttl))
}
