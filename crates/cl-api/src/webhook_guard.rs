//! Hardening shared by the two unauthenticated webhook routes (git-backup and the per-stack update webhook):
//! a per-source-IP failure limiter, digest-based constant-time comparison, GitHub-style HMAC verification and
//! redaction of the token path segment from request logs.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::error::ApiError;

/// Failed webhook attempts one source address may make per window before it is answered 429.
pub const MAX_FAILURES_PER_WINDOW: usize = 10;
pub const FAILURE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_ADDRESSES: usize = 4096;

/// Counts failed attempts per source address; a successful call is never counted.
#[derive(Default)]
pub struct FailureLimiter {
    failures: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl FailureLimiter {
    fn prune(times: &mut VecDeque<Instant>, now: Instant) {
        while times
            .front()
            .is_some_and(|t| now.duration_since(*t) >= FAILURE_WINDOW)
        {
            times.pop_front();
        }
    }

    /// Err(429) when this address has already failed too often in the window.
    pub fn check(&self, ip: IpAddr) -> Result<(), ApiError> {
        let mut map = self.failures.lock();
        let now = Instant::now();
        let blocked = match map.get_mut(&ip) {
            Some(times) => {
                Self::prune(times, now);
                times.len() >= MAX_FAILURES_PER_WINDOW
            }
            None => false,
        };
        if blocked {
            return Err(ApiError::TooManyRequests(
                "too many failed webhook attempts, try again later".into(),
            ));
        }
        Ok(())
    }

    pub fn record_failure(&self, ip: IpAddr) {
        let mut map = self.failures.lock();
        let now = Instant::now();
        let mut key = ip;
        if !map.contains_key(&key) && map.len() >= MAX_TRACKED_ADDRESSES {
            map.retain(|_, times| {
                Self::prune(times, now);
                !times.is_empty()
            });
            if map.len() >= MAX_TRACKED_ADDRESSES {
                // Still full: share one bucket rather than grow without bound.
                key = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            }
        }
        let times = map.entry(key).or_default();
        Self::prune(times, now);
        times.push_back(now);
    }
}

/// The caller's address. The api listens on loopback for the reverse proxy, which appends the address it saw to
/// `X-Forwarded-For`, so behind a loopback peer the last entry is the real client. Unknown maps to 0.0.0.0.
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> IpAddr {
    let Some(peer) = peer else {
        return IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    };
    if peer.ip().is_loopback() {
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
        {
            return ip;
        }
    }
    peer.ip()
}

/// Compares SHA-256 digests, so the time taken does not depend on the length or content of either side.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    da.iter()
        .zip(db.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Verifies a GitHub/Gitea/Forgejo `X-Hub-Signature-256` value (`sha256=<hex>`) over the request body.
pub fn verify_hmac_signature(secret: &[u8], body: &[u8], header: &str) -> bool {
    let Some(hex_sig) = header.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Ok(sig) = hex::decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

/// The request path with the secret segment of the webhook routes replaced, for tracing spans.
pub fn redact_path(path: &str) -> String {
    let mut parts: Vec<&str> = path.split('/').collect();
    // ["", "api", "git-backup", "webhook", token]
    if parts.len() == 5
        && parts[1] == "api"
        && parts[2] == "git-backup"
        && parts[3] == "webhook"
        && !parts[4].is_empty()
        && !parts[4].starts_with("internal-")
    {
        parts[4] = "<redacted>";
    }
    // ["", "api", "stacks", name, "update-webhook", token]
    if parts.len() == 6
        && parts[1] == "api"
        && parts[2] == "stacks"
        && parts[4] == "update-webhook"
        && !parts[5].is_empty()
        && parts[5] != "regenerate"
    {
        parts[5] = "<redacted>";
    }
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn limiter_blocks_after_max_failures_per_address() {
        let l = FailureLimiter::default();
        for _ in 0..MAX_FAILURES_PER_WINDOW {
            assert!(l.check(ip("1.2.3.4")).is_ok());
            l.record_failure(ip("1.2.3.4"));
        }
        assert!(l.check(ip("1.2.3.4")).is_err());
        assert!(l.check(ip("5.6.7.8")).is_ok());
    }

    #[test]
    fn client_ip_uses_last_forwarded_entry_only_behind_loopback() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "9.9.9.9, 8.8.8.8".parse().unwrap());
        assert_eq!(
            client_ip(&h, Some("127.0.0.1:1".parse().unwrap())),
            ip("8.8.8.8")
        );
        assert_eq!(
            client_ip(&h, Some("7.7.7.7:1".parse().unwrap())),
            ip("7.7.7.7")
        );
        assert_eq!(client_ip(&h, None), ip("0.0.0.0"));
    }

    #[test]
    fn constant_time_eq_handles_lengths() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"abc", b"abd"));
    }

    #[test]
    fn hmac_signature_roundtrip() {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(b"secret").unwrap();
        mac.update(b"body");
        let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        assert!(verify_hmac_signature(b"secret", b"body", &sig));
        assert!(!verify_hmac_signature(b"other", b"body", &sig));
        assert!(!verify_hmac_signature(b"secret", b"bodyx", &sig));
        assert!(!verify_hmac_signature(b"secret", b"body", "sha256=zz"));
        assert!(!verify_hmac_signature(b"secret", b"body", "deadbeef"));
    }

    #[test]
    fn redacts_token_segments() {
        assert_eq!(
            redact_path("/api/git-backup/webhook/abc"),
            "/api/git-backup/webhook/<redacted>"
        );
        assert_eq!(
            redact_path("/api/git-backup/webhook/internal-trigger"),
            "/api/git-backup/webhook/internal-trigger"
        );
        assert_eq!(
            redact_path("/api/stacks/web/update-webhook/abc"),
            "/api/stacks/web/update-webhook/<redacted>"
        );
        assert_eq!(
            redact_path("/api/stacks/web/update-webhook/regenerate"),
            "/api/stacks/web/update-webhook/regenerate"
        );
        assert_eq!(redact_path("/api/stacks"), "/api/stacks");
    }
}
