//! What log shipping has done on this node, for `GET /api/logging/status`.
//!
//! The daemon's shipper (`cl_daemon::log_ship`) writes the counters; the api
//! reads them. They live in a process wide static so neither side needs the
//! other's state.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use cl_config::LogSinkKind;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Counters and the last outcome of the shipper on one node.
#[derive(Default)]
pub struct LogShipStats {
    sent: AtomicU64,
    dropped: AtomicU64,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    kind: Option<LogSinkKind>,
    target: Option<String>,
    last_ok_at: Option<i64>,
    last_error: Option<String>,
    last_error_at: Option<i64>,
}

/// The shipper's state as the api reports it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
pub struct LogShipStatus {
    /// The node that answered; the numbers are this node's.
    pub node: String,
    /// A sink is configured and on.
    pub enabled: bool,
    pub kind: Option<LogSinkKind>,
    /// Where lines go, without credentials.
    pub target: Option<String>,
    /// Lines the sink accepted.
    pub sent: u64,
    /// Lines thrown away: the queue was full, or the sink kept refusing them.
    pub dropped: u64,
    /// Unix seconds.
    pub last_ok_at: Option<i64>,
    pub last_error: Option<String>,
    /// Unix seconds.
    pub last_error_at: Option<i64>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

impl LogShipStats {
    /// The sink now in use, or `None` when shipping is off. Counters keep
    /// counting across a change so a restart of the shipper does not reset them.
    pub fn set_sink(&self, sink: Option<(LogSinkKind, String)>) {
        let mut inner = self.inner.lock();
        let changed = inner.kind != sink.as_ref().map(|s| s.0)
            || inner.target != sink.as_ref().map(|s| s.1.clone());
        inner.kind = sink.as_ref().map(|s| s.0);
        inner.target = sink.map(|s| s.1);
        if changed {
            inner.last_error = None;
            inner.last_error_at = None;
        }
    }

    pub fn add_sent(&self, n: u64) {
        self.sent.fetch_add(n, Ordering::Relaxed);
        self.inner.lock().last_ok_at = Some(now());
    }

    pub fn add_dropped(&self, n: u64) {
        self.dropped.fetch_add(n, Ordering::Relaxed);
    }

    pub fn record_error(&self, message: impl Into<String>) {
        let mut inner = self.inner.lock();
        inner.last_error = Some(message.into());
        inner.last_error_at = Some(now());
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }

    pub fn status(&self, node: &str) -> LogShipStatus {
        let inner = self.inner.lock();
        LogShipStatus {
            node: node.to_string(),
            enabled: inner.kind.is_some(),
            kind: inner.kind,
            target: inner.target.clone(),
            sent: self.sent(),
            dropped: self.dropped(),
            last_ok_at: inner.last_ok_at,
            last_error: inner.last_error.clone(),
            last_error_at: inner.last_error_at,
        }
    }
}

/// This process's counters.
pub fn stats() -> &'static LogShipStats {
    static STATS: OnceLock<LogShipStats> = OnceLock::new();
    STATS.get_or_init(LogShipStats::default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_survive_a_sink_change_but_the_error_does_not() {
        let s = LogShipStats::default();
        s.set_sink(Some((LogSinkKind::Loki, "http://a".into())));
        s.add_sent(3);
        s.add_dropped(2);
        s.record_error("boom");
        let st = s.status("n1");
        assert!(st.enabled);
        assert_eq!((st.sent, st.dropped), (3, 2));
        assert_eq!(st.last_error.as_deref(), Some("boom"));
        s.set_sink(Some((LogSinkKind::Loki, "http://a".into())));
        assert!(s.status("n1").last_error.is_some());
        s.set_sink(Some((LogSinkKind::Syslog, "h:514".into())));
        let st = s.status("n1");
        assert!(st.last_error.is_none());
        assert_eq!(st.sent, 3);
        s.set_sink(None);
        assert!(!s.status("n1").enabled);
    }
}
