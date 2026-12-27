//! Forwarding a read to the node that holds the answer.
//!
//! Container inspection, logs and stats exist only on the node running the container, and
//! cl-raft has no rpc for one node to ask another, so this uses the node's https api, authenticated
//! by an HMAC signature over the cluster key rather than session or api key auth.

use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use cl_update::internal_client;
use futures::TryStreamExt;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::error::ApiError;
use crate::server::AppState;

/// A peer that cannot answer a plain read in this long is treated as down, so the cluster-wide
/// instance list is never stuck on one node.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Far more generous than `FETCH_TIMEOUT`: a forwarded write can run a docker restart or a large image pull.
const WRITE_TIMEOUT: Duration = Duration::from_secs(300);

/// A 503 means "not there right now" (`ApiError::Unavailable`), e.g. docker mid-reconnect or fencing
/// after a raft rejoin; usually clears within seconds.
const RETRY_ATTEMPTS: u32 = 5;
const RETRY_BASE_DELAY: Duration = Duration::from_millis(500);

/// Retries only on 503; any other non-success status is a real failure.
async fn retry_on_unavailable(attempt: u32, status: reqwest::StatusCode) -> bool {
    if attempt + 1 >= RETRY_ATTEMPTS || status != reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return false;
    }
    tokio::time::sleep(RETRY_BASE_DELAY * 2u32.pow(attempt)).await;
    true
}

/// For requests that got no response at all (dropped connection), as transient as a 503 on a mesh
/// like tailscale.
///
/// Excludes timeouts: those already burned a full `FETCH_TIMEOUT`, and `scan_node`'s callers fan out
/// to every node in parallel, so retrying would let one slow node trip an upstream proxy 504.
async fn retry_on_send_error(attempt: u32, err: &reqwest::Error) -> bool {
    if err.is_timeout() || attempt + 1 >= RETRY_ATTEMPTS {
        return false;
    }
    tokio::time::sleep(RETRY_BASE_DELAY * 2u32.pow(attempt)).await;
    true
}

/// A rolling update runs in the background and can outwait a peer whose link is flapping or whose
/// daemon is restarting: 2+4+8+16+30+30 = 90s of pauses.
const PATIENT_ATTEMPTS: u32 = 7;
const PATIENT_BASE_DELAY: Duration = Duration::from_secs(2);
const PATIENT_MAX_DELAY: Duration = Duration::from_secs(30);

/// Which requests that got no response may be sent again.
#[derive(Clone, Copy)]
enum Resend {
    Never,
    /// Only if no connection was made, so the peer never saw it.
    Unsent,
    /// Also after a dropped connection: running it twice does no harm.
    Idempotent,
}

impl Resend {
    /// A timeout on an open connection burned all of `WRITE_TIMEOUT` and is not retried.
    fn allows(self, connect: bool, timeout: bool) -> bool {
        match self {
            Resend::Never => false,
            Resend::Unsent => connect,
            Resend::Idempotent => connect || !timeout,
        }
    }
}

fn patient_delay(attempt: u32) -> Duration {
    (PATIENT_BASE_DELAY * 2u32.pow(attempt)).min(PATIENT_MAX_DELAY)
}

async fn peer_base_url(state: &AppState, node: &str) -> Result<String, ApiError> {
    let cfg = state.cluster_config.read().await;
    cl_update::peers::base_url(&cfg, node)
        .ok_or_else(|| ApiError::Unavailable(format!("no address on record for node {node}")))
}

/// Signed per attempt: the peer accepts each signature once, so a retry would be refused as a replay.
async fn signed(
    state: &AppState,
    request: reqwest::RequestBuilder,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<reqwest::RequestBuilder, ApiError> {
    let key_guard = state.key.read().await;
    let key = key_guard
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("this node holds no cluster key".to_string()))?;
    Ok(internal_client::authenticate(
        request, key, method, path, body,
    ))
}

pub async fn fetch_json<T: DeserializeOwned>(
    state: &AppState,
    node: &str,
    path: &str,
) -> Result<T, ApiError> {
    fetch_json_within(state, node, path, FETCH_TIMEOUT).await
}

/// For reads that do real work on the peer (the image-update scan takes several seconds).
pub async fn fetch_json_within<T: DeserializeOwned>(
    state: &AppState,
    node: &str,
    path: &str,
    timeout: Duration,
) -> Result<T, ApiError> {
    let base = peer_base_url(state, node).await?;
    for attempt in 0.. {
        let sent = signed(
            state,
            state.http.get(format!("{base}{path}")),
            "GET",
            path,
            b"",
        )
        .await?
        .timeout(timeout)
        .send()
        .await;
        let resp = match sent {
            Ok(resp) => resp,
            Err(e) => {
                if retry_on_send_error(attempt, &e).await {
                    continue;
                }
                return Err(ApiError::Unavailable(format!("asking {node}: {e}")));
            }
        };
        let status = resp.status();
        if !status.is_success() {
            if retry_on_unavailable(attempt, status).await {
                continue;
            }
            return Err(ApiError::Unavailable(format!("{node} answered {status}")));
        }
        return resp
            .json::<T>()
            .await
            .map_err(|e| ApiError::Internal(format!("decoding {node}'s response: {e}")));
    }
    unreachable!("retry_on_unavailable eventually returns false")
}

/// For write commands (restart, update) on another node; the receiver trusts the caller's earlier `RequireAdmin` check.
pub async fn post_empty(state: &AppState, node: &str, path: &str) -> Result<(), ApiError> {
    post_response(state, node, path, Resend::Never)
        .await
        .map(|_| ())
}

/// `post_empty` for a rolling update, waiting out a peer that cannot be connected to.
pub async fn post_empty_patiently(
    state: &AppState,
    node: &str,
    path: &str,
) -> Result<(), ApiError> {
    post_response(state, node, path, Resend::Unsent)
        .await
        .map(|_| ())
}

pub async fn post_json<T: DeserializeOwned>(
    state: &AppState,
    node: &str,
    path: &str,
) -> Result<T, ApiError> {
    decode(node, post_response(state, node, path, Resend::Never).await?).await
}

/// `post_json` for an idempotent request from a rolling update, sent again until the peer answers.
pub async fn post_json_patiently<T: DeserializeOwned>(
    state: &AppState,
    node: &str,
    path: &str,
) -> Result<T, ApiError> {
    decode(
        node,
        post_response(state, node, path, Resend::Idempotent).await?,
    )
    .await
}

async fn decode<T: DeserializeOwned>(node: &str, resp: reqwest::Response) -> Result<T, ApiError> {
    resp.json::<T>()
        .await
        .map_err(|e| ApiError::Internal(format!("decoding {node}'s response: {e}")))
}

async fn post_response(
    state: &AppState,
    node: &str,
    path: &str,
    resend: Resend,
) -> Result<reqwest::Response, ApiError> {
    let base = peer_base_url(state, node).await?;
    for attempt in 0.. {
        let sent = signed(
            state,
            state.http.post(format!("{base}{path}")),
            "POST",
            path,
            b"",
        )
        .await?
        .timeout(WRITE_TIMEOUT)
        .send()
        .await;
        let resp = match sent {
            Ok(resp) => resp,
            Err(e) => {
                if attempt + 1 < PATIENT_ATTEMPTS && resend.allows(e.is_connect(), e.is_timeout()) {
                    tracing::warn!(%node, %path, error = %e, "no answer from peer, retrying");
                    tokio::time::sleep(patient_delay(attempt)).await;
                    continue;
                }
                return Err(ApiError::Unavailable(format!("asking {node}: {e}")));
            }
        };
        let status = resp.status();
        if !status.is_success() {
            if retry_on_unavailable(attempt, status).await {
                continue;
            }
            return Err(ApiError::Unavailable(format!("{node} answered {status}")));
        }
        return Ok(resp);
    }
    unreachable!("retry_on_unavailable eventually returns false")
}

/// Between a status read and a docker write: a large `tail` off a slow disk is not instant.
const TEXT_TIMEOUT: Duration = Duration::from_secs(30);

/// Raw body text, for the SSE log route with `follow=false`, which ends on its own.
pub async fn fetch_text(state: &AppState, node: &str, path: &str) -> Result<String, ApiError> {
    let base = peer_base_url(state, node).await?;
    for attempt in 0.. {
        let resp = signed(
            state,
            state.http.get(format!("{base}{path}")),
            "GET",
            path,
            b"",
        )
        .await?
        .timeout(TEXT_TIMEOUT)
        .send()
        .await
        .map_err(|e| ApiError::Unavailable(format!("asking {node}: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            if retry_on_unavailable(attempt, status).await {
                continue;
            }
            return Err(ApiError::Unavailable(format!("{node} answered {status}")));
        }
        return resp
            .text()
            .await
            .map_err(|e| ApiError::Internal(format!("reading {node}'s response: {e}")));
    }
    unreachable!("retry_on_unavailable eventually returns false")
}

/// The signature commits to a hash of the body, so the receiving route must take `InternalBodyAuth`
/// and check the bytes it read. Uses the long write timeout (`exec-run` caps itself at 300s).
pub async fn post_json_body<B: Serialize, T: DeserializeOwned>(
    state: &AppState,
    node: &str,
    path: &str,
    body: &B,
) -> Result<T, ApiError> {
    let bytes = serde_json::to_vec(body)
        .map_err(|e| ApiError::Internal(format!("encoding the request for {node}: {e}")))?;
    let base = peer_base_url(state, node).await?;
    for attempt in 0.. {
        let request = state
            .http
            .post(format!("{base}{path}"))
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(bytes.clone());
        let resp = signed(state, request, "POST", path, &bytes)
            .await?
            .timeout(WRITE_TIMEOUT)
            .send()
            .await
            .map_err(|e| ApiError::Unavailable(format!("asking {node}: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            if retry_on_unavailable(attempt, status).await {
                continue;
            }
            return Err(ApiError::Unavailable(format!("{node} answered {status}")));
        }
        return resp
            .json::<T>()
            .await
            .map_err(|e| ApiError::Internal(format!("decoding {node}'s response: {e}")));
    }
    unreachable!("retry_on_unavailable eventually returns false")
}

/// Like `post_json`, but a 400 or 409 from the peer keeps its status and message instead of
/// becoming a generic 503, for forwarding a leader-only action whose refusal the caller must see.
pub async fn post_json_relay<T: DeserializeOwned>(
    state: &AppState,
    node: &str,
    path: &str,
) -> Result<T, ApiError> {
    let base = peer_base_url(state, node).await?;
    let resp = signed(
        state,
        state.http.post(format!("{base}{path}")),
        "POST",
        path,
        b"",
    )
    .await?
    .timeout(WRITE_TIMEOUT)
    .send()
    .await
    .map_err(|e| ApiError::Unavailable(format!("asking {node}: {e}")))?;
    let status = resp.status();
    if status.is_success() {
        return resp
            .json::<T>()
            .await
            .map_err(|e| ApiError::Internal(format!("decoding {node}'s response: {e}")));
    }
    let message = resp
        .json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{node} answered {status}"));
    Err(match status {
        reqwest::StatusCode::BAD_REQUEST => ApiError::BadRequest(message),
        reqwest::StatusCode::CONFLICT => ApiError::Conflict(message),
        _ => ApiError::Unavailable(message),
    })
}

/// Proxied straight through for the SSE log and stats streams; no timeout, which would cut a `follow=true` stream.
pub async fn proxy_stream(state: &AppState, node: &str, path: &str) -> Result<Response, ApiError> {
    let base = peer_base_url(state, node).await?;
    let resp = signed(
        state,
        state.http.get(format!("{base}{path}")),
        "GET",
        path,
        b"",
    )
    .await?
    .send()
    .await
    .map_err(|e| ApiError::Unavailable(format!("asking {node}: {e}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::Unavailable(format!(
            "{node} answered {}",
            resp.status()
        )));
    }
    let stream = resp.bytes_stream().map_err(std::io::Error::other);
    Response::builder()
        .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
        .header(axum::http::header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(stream))
        .map_err(|e| ApiError::Internal(format!("building the proxied response: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resends_only_what_is_safe_to_repeat() {
        // (connect, timeout)
        let (refused, connect_timeout, dropped, slow) =
            ((true, false), (true, true), (false, false), (false, true));
        for (connect, timeout) in [refused, connect_timeout] {
            assert!(Resend::Unsent.allows(connect, timeout));
            assert!(Resend::Idempotent.allows(connect, timeout));
        }
        assert!(!Resend::Unsent.allows(dropped.0, dropped.1));
        assert!(Resend::Idempotent.allows(dropped.0, dropped.1));
        assert!(!Resend::Idempotent.allows(slow.0, slow.1));
        assert!(!Resend::Never.allows(refused.0, refused.1));
        let waited: Duration = (0..PATIENT_ATTEMPTS - 1).map(patient_delay).sum();
        assert_eq!(waited, Duration::from_secs(90));
    }
}
