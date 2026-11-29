//! The api's way to ask this node's drive health watcher (which lives in the daemon) to take a
//! drive back: re-learn its device baseline, run a verification probe and, if it is healthy,
//! mark it healthy again. The watcher registers a channel here when it starts; a node without
//! one (no drives to watch) answers that it cannot recover the drive.

use std::time::Duration;

use cl_raft::state::DriveHealthState;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

/// Longer than two verification probes can take (each is bounded by the watcher's probe timeout).
const REPLY_TIMEOUT: Duration = Duration::from_secs(90);

/// What a recover attempt came to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverOutcome {
    /// The verification passed and the drive was marked healthy.
    pub recovered: bool,
    /// Why verification failed (or why the node could not try); null when recovered.
    pub reason: Option<String>,
    /// The drive's effective state afterwards: unchanged on failure.
    pub state: DriveHealthState,
}

impl RecoverOutcome {
    pub fn refused(reason: impl Into<String>, state: DriveHealthState) -> Self {
        Self {
            recovered: false,
            reason: Some(reason.into()),
            state,
        }
    }
}

/// One request to the watcher.
pub struct RecoverRequest {
    pub drive: String,
    pub reply: oneshot::Sender<RecoverOutcome>,
}

static WATCHER: parking_lot::Mutex<Option<mpsc::Sender<RecoverRequest>>> =
    parking_lot::Mutex::new(None);

/// Called by the watcher when it starts; a restarted watcher replaces the previous channel.
pub fn register() -> mpsc::Receiver<RecoverRequest> {
    let (tx, rx) = mpsc::channel(8);
    *WATCHER.lock() = Some(tx);
    rx
}

/// Asks this node's watcher to recover `drive`. `Err` means no watcher answered.
pub async fn recover(drive: &str) -> Result<RecoverOutcome, String> {
    let tx = WATCHER
        .lock()
        .clone()
        .ok_or_else(|| "this node is not watching any drive".to_string())?;
    let (reply, rx) = oneshot::channel();
    tx.send(RecoverRequest {
        drive: drive.to_string(),
        reply,
    })
    .await
    .map_err(|_| "the drive health watcher is not running".to_string())?;
    match tokio::time::timeout(REPLY_TIMEOUT, rx).await {
        Ok(Ok(outcome)) => Ok(outcome),
        Ok(Err(_)) => Err("the drive health watcher stopped before answering".to_string()),
        Err(_) => Err("the drive health watcher did not answer in time".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_registered_watcher_answers_and_a_dropped_one_is_reported() {
        let mut rx = register();
        let asked = tokio::spawn(async move { recover("fast").await });
        let request = rx.recv().await.expect("request");
        assert_eq!(request.drive, "fast");
        request
            .reply
            .send(RecoverOutcome::refused(
                "still slow",
                DriveHealthState::Paused,
            ))
            .unwrap();
        let outcome = asked.await.unwrap().expect("answered");
        assert!(!outcome.recovered);
        assert_eq!(outcome.reason.as_deref(), Some("still slow"));

        drop(rx);
        assert!(recover("fast").await.is_err());
    }
}
