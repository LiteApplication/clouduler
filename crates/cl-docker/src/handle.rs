use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::RwLock;

use crate::Docker;

/// The daemon's possibly-absent connection to the local Docker engine, shared
/// between tasks. It is retried in the background, so the engine can appear or
/// vanish at runtime.
#[derive(Clone, Default)]
pub struct DockerHandle(Arc<RwLock<Option<Docker>>>, Arc<RestartWindow>);

/// An operator-requested restart of the engine. Containers dying with it are expected, so the
/// scheduler must not count their restarts toward the crash-loop threshold.
#[derive(Default)]
struct RestartWindow {
    /// The restart command is still running.
    active: AtomicBool,
    /// Exits are still expected until this instant (the restart plus a settling grace).
    quiet_until: Mutex<Option<Instant>>,
}

impl DockerHandle {
    pub fn new(docker: Option<Docker>) -> Self {
        Self(Arc::new(RwLock::new(docker)), Arc::default())
    }

    /// Opens the restart window; false when one is already open.
    pub fn begin_restart(&self) -> bool {
        if self.1.active.swap(true, Ordering::SeqCst) {
            return false;
        }
        *self.1.quiet_until.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Instant::now() + Duration::from_secs(600));
        true
    }

    /// Ends the restart itself; container exits stay expected for `grace` longer.
    pub fn finish_restart(&self, grace: Duration) {
        *self.1.quiet_until.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Instant::now() + grace);
        self.1.active.store(false, Ordering::SeqCst);
    }

    /// Whether the restart command is still running.
    pub fn is_restarting(&self) -> bool {
        self.1.active.load(Ordering::SeqCst)
    }

    /// Whether container exits should be put down to a deliberate engine restart.
    pub fn restart_expected(&self) -> bool {
        self.is_restarting()
            || self
                .1
                .quiet_until
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some_and(|until| Instant::now() < until)
    }

    pub async fn get(&self) -> Option<Docker> {
        self.0.read().await.clone()
    }

    pub async fn is_connected(&self) -> bool {
        self.0.read().await.is_some()
    }

    pub async fn set(&self, docker: Option<Docker>) {
        *self.0.write().await = docker;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_window_opens_once_and_outlives_the_restart_by_the_grace() {
        let handle = DockerHandle::default();
        assert!(!handle.restart_expected());
        assert!(handle.begin_restart());
        assert!(!handle.begin_restart());
        assert!(handle.is_restarting() && handle.restart_expected());
        handle.finish_restart(Duration::from_secs(60));
        assert!(!handle.is_restarting());
        assert!(handle.restart_expected());
        handle.finish_restart(Duration::ZERO);
        assert!(!handle.restart_expected());
        assert!(handle.begin_restart());
    }
}
