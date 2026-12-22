//! One HTTP request with the retry policy every REST provider shares: 429 and 5xx back off and try again, transport
//! timeouts too; anything else (auth, validation, 404) is the caller's to interpret.

use std::time::Duration;

use reqwest::header::{HeaderMap, RETRY_AFTER};
use reqwest::{RequestBuilder, StatusCode};

use crate::error::{DnsError, Result};

const MAX_ATTEMPTS: u32 = 5;
const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
/// A rate limited provider can ask for a long wait; waiting that long inside a reconcile pass would stall the zone.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(20);

pub(crate) struct Reply {
    pub status: StatusCode,
    pub body: String,
    pub headers: HeaderMap,
}

pub(crate) fn client() -> reqwest::Client {
    // No redirects: a provider that answers 3xx must not send the token or the
    // request body on to another host.
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_default()
}

/// Sends the request `build` makes, retrying where a retry can help. `build` runs once per attempt.
pub(crate) async fn send(url: &str, build: impl Fn() -> RequestBuilder) -> Result<Reply> {
    let mut attempt = 0u32;
    let mut backoff = INITIAL_BACKOFF;
    loop {
        attempt += 1;
        let resp = match build().send().await {
            Ok(resp) => resp,
            Err(source)
                if (source.is_timeout() || source.is_connect()) && attempt < MAX_ATTEMPTS =>
            {
                tokio::time::sleep(backoff).await;
                backoff *= 2;
                continue;
            }
            Err(source) => {
                return Err(DnsError::Transport {
                    url: url.to_string(),
                    source,
                })
            }
        };
        let status = resp.status();
        if (status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error())
            && attempt < MAX_ATTEMPTS
        {
            let wait = resp
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs)
                .map_or(backoff, |d| d.min(MAX_RETRY_AFTER));
            tokio::time::sleep(wait).await;
            backoff *= 2;
            continue;
        }
        let headers = resp.headers().clone();
        let body = resp.text().await.map_err(|source| DnsError::Transport {
            url: url.to_string(),
            source,
        })?;
        return Ok(Reply {
            status,
            body,
            headers,
        });
    }
}

/// The error for an unsuccessful reply: 401/403 are auth failures, the rest carry the status and the provider's text.
pub(crate) fn failure(reply: &Reply) -> DnsError {
    let message: String = reply.body.trim().chars().take(500).collect();
    if reply.status == StatusCode::UNAUTHORIZED || reply.status == StatusCode::FORBIDDEN {
        return DnsError::Auth(format!("{} {}", reply.status.as_u16(), message));
    }
    DnsError::Api {
        code: reply.status.as_u16() as u32,
        message,
    }
}
