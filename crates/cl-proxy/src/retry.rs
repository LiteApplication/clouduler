//! Waiting out a backend that cannot be connected to.
//!
//! A container on another node is reached through that node's daemon
//! (`cl_net::relay`), so while the daemon restarts, for an update or anything
//! else, the relay refuses connections although the container is healthy. The
//! same goes for a container that is being recreated. A request that never got
//! a connection has not been sent, so it is safe to try again, whatever its
//! method: on the route's other backends first, then on all of them again
//! after a pause, until one answers or the policy's `duration` is spent.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use cl_config::{DEFAULT_PROXY_RETRY_DELAY, DEFAULT_PROXY_RETRY_DURATION};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use parking_lot::{Mutex, RwLock};
use tokio::time::Instant;
use tracing::debug;

use crate::server::ProxyBody;

/// How long to keep retrying, and how long to pause between rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub duration: Duration,
    pub delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            duration: DEFAULT_PROXY_RETRY_DURATION,
            delay: DEFAULT_PROXY_RETRY_DELAY,
        }
    }
}

/// The policy in force, shared so a config change reaches running listeners.
#[derive(Debug, Default)]
pub struct RetrySettings(RwLock<RetryPolicy>);

impl RetrySettings {
    pub fn new(policy: RetryPolicy) -> Self {
        Self(RwLock::new(policy))
    }

    pub fn set(&self, policy: RetryPolicy) {
        *self.0.write() = policy;
    }

    pub fn get(&self) -> RetryPolicy {
        *self.0.read()
    }
}

/// Runs `attempt` against `first`, then against the rest of `backends` and
/// round again, for as long as `unconnected` says nothing reached the backend.
/// Returns the last outcome and the backend it came from.
pub(crate) async fn connect_with_patience<T, Fut>(
    backends: &[SocketAddr],
    first: SocketAddr,
    policy: RetryPolicy,
    mut attempt: impl FnMut(SocketAddr) -> Fut,
    unconnected: impl Fn(&T) -> bool,
) -> (SocketAddr, T)
where
    Fut: Future<Output = T>,
{
    let started = Instant::now();
    let start = backends.iter().position(|a| *a == first).unwrap_or(0);
    let mut addr = first;
    let mut tried = 0;
    loop {
        let outcome = attempt(addr).await;
        if !unconnected(&outcome) {
            return (addr, outcome);
        }
        tried += 1;
        let round_over = tried % backends.len().max(1) == 0;
        if round_over {
            if started.elapsed() >= policy.duration {
                return (addr, outcome);
            }
            tokio::time::sleep(policy.delay).await;
        }
        debug!(%addr, "backend not reachable, trying again");
        if !backends.is_empty() {
            addr = backends[(start + tried) % backends.len()];
        }
    }
}

/// A request body that survives a failed connection attempt: every attempt
/// gets a handle on the same body, and only one that connects ever reads it.
#[derive(Clone)]
pub(crate) struct SharedBody(Arc<Mutex<ProxyBody>>);

impl SharedBody {
    pub(crate) fn new(body: ProxyBody) -> Self {
        Self(Arc::new(Mutex::new(body)))
    }

    pub(crate) fn handle(&self) -> ProxyBody {
        self.clone().boxed()
    }
}

impl Body for SharedBody {
    type Data = Bytes;
    type Error = <ProxyBody as Body>::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Pin::new(&mut *self.0.lock()).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.0.lock().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.0.lock().size_hint()
    }
}
