//! Log shipping: tail the logs of this node's containers and push them to the
//! sink named by `logging.ship` in cluster.yaml (Loki or syslog).
//!
//! Nothing here can slow a container down. Each container has a follower that
//! reads docker's log stream and hands lines to one bounded queue with
//! `try_send`; when the queue is full the line is dropped and counted. A single
//! sender task drains the queue in batches, retries a failed batch a few times
//! and then drops it, also counting. The counters and the last error are what
//! `GET /api/logging/status` reports (`cl_api::log_ship`).
//!
//! The supervisor wakes every [`SCAN_EVERY`] and whenever the cluster config
//! changes, so a new sink, a paused one or a changed secret take effect within
//! seconds. Containers already running when shipping starts are followed from
//! that moment on, not from the start of their logs; a container that appears
//! later is followed from its first line. A follower whose stream ended (docker
//! restarted, the container stopped) is started again from the last line it
//! shipped.

pub mod sink;
pub mod time;

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cl_api::log_ship::{stats, LogShipStats};
use cl_config::{ClusterConfig, LogShipConfig};
use cl_docker::{Docker, DockerHandle, LogOptions, Tail};
use cl_raft::ids::InstanceId;
use cl_raft::ClusterNode;
use cl_secret::{ClusterKey, Sealed};
use futures::StreamExt;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tracing::{debug, warn};

use self::sink::{Sink, SinkError};
use self::time::{now_ns, parse_rfc3339_ns};

const SCAN_EVERY: Duration = Duration::from_secs(5);
/// Lines waiting for the sender. Past this, new lines are dropped.
const QUEUE: usize = 10_000;
/// Memory the waiting lines may take, counting each line's text plus
/// [`LINE_OVERHEAD`]. Whichever of the two limits is hit first drops lines.
const QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// What a queued line costs besides its text: the entry, its labels' share.
const LINE_OVERHEAD: usize = 128;
const MAX_BATCH_LINES: usize = 500;
const MAX_BATCH_BYTES: usize = 512 * 1024;
const FLUSH_EVERY: Duration = Duration::from_secs(1);
/// Longer lines are cut.
const MAX_LINE: usize = 16 * 1024;
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(3)];

/// Where a line came from.
#[derive(Debug, PartialEq, Eq)]
pub struct Meta {
    pub stack: String,
    pub service: String,
    pub instance: String,
    pub node: String,
}

#[derive(Debug)]
pub struct Entry {
    /// Holds the line's share of the queue's byte budget until it is sent or dropped.
    permit: Option<OwnedSemaphorePermit>,
    pub meta: Arc<Meta>,
    /// Nanoseconds since the epoch.
    pub ts_ns: i64,
    pub stderr: bool,
    pub text: String,
}

/// The sending end of the shipper's queue: bounded in lines and in bytes.
#[derive(Clone)]
pub struct Queue {
    tx: mpsc::Sender<Entry>,
    bytes: Arc<Semaphore>,
}

/// A queue holding at most `lines` lines and about `bytes` bytes of them.
pub fn queue(lines: usize, bytes: usize) -> (Queue, mpsc::Receiver<Entry>) {
    let (tx, rx) = mpsc::channel(lines);
    (
        Queue {
            tx,
            bytes: Arc::new(Semaphore::new(bytes)),
        },
        rx,
    )
}

/// Queues a line without waiting. A full queue costs the line, never the caller's time.
pub fn offer(queue: &Queue, mut entry: Entry, stats: &LogShipStats) -> bool {
    let cost = (entry.text.len() + LINE_OVERHEAD) as u32;
    match queue.bytes.clone().try_acquire_many_owned(cost) {
        Ok(permit) => entry.permit = Some(permit),
        Err(_) => {
            stats.add_dropped(1);
            return true;
        }
    }
    match queue.tx.try_send(entry) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            stats.add_dropped(1);
            true
        }
        // The shipper was replaced: this follower is about to be stopped.
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

fn cut(mut text: String) -> String {
    if text.len() > MAX_LINE {
        let mut end = MAX_LINE;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// Sends the queue's lines to `sink` until the queue closes.
pub async fn sender(mut rx: mpsc::Receiver<Entry>, mut sink: Sink, stats: &'static LogShipStats) {
    let mut batch: Vec<Entry> = Vec::new();
    let mut bytes = 0usize;
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let full = tokio::select! {
            entry = rx.recv() => match entry {
                Some(e) => {
                    bytes += e.text.len() + 64;
                    batch.push(e);
                    batch.len() >= MAX_BATCH_LINES || bytes >= MAX_BATCH_BYTES
                }
                None => {
                    flush(&mut sink, &mut batch, stats).await;
                    return;
                }
            },
            _ = tick.tick() => !batch.is_empty(),
        };
        if full {
            flush(&mut sink, &mut batch, stats).await;
            bytes = 0;
        }
    }
}

async fn flush(sink: &mut Sink, batch: &mut Vec<Entry>, stats: &LogShipStats) {
    if batch.is_empty() {
        return;
    }
    let n = batch.len() as u64;
    let mut attempt = 0;
    let outcome = loop {
        match sink.send(batch).await {
            Ok(()) => break Ok(()),
            Err(SinkError::Retry(m)) if attempt < RETRY_DELAYS.len() => {
                debug!(error = %m, "log shipping will retry");
                tokio::time::sleep(RETRY_DELAYS[attempt]).await;
                attempt += 1;
            }
            Err(e) => break Err(e),
        }
    };
    match outcome {
        Ok(()) => stats.add_sent(n),
        Err(e) => {
            stats.add_dropped(n);
            stats.record_error(e.message());
            warn!(error = %e.message(), lines = n, "log shipping dropped a batch");
        }
    }
    batch.clear();
}

struct Follower {
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for Follower {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// The running shipper for one `logging.ship` config.
struct Active {
    cfg: LogShipConfig,
    auth: Option<String>,
    tx: Queue,
    sender: tokio::task::JoinHandle<()>,
    followers: HashMap<String, Follower>,
    /// Per container: the timestamp of the last line queued, to resume from.
    last: HashMap<String, Arc<AtomicI64>>,
    first_scan: bool,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.sender.abort();
    }
}

async fn follow(
    docker: Docker,
    container: String,
    meta: Arc<Meta>,
    tx: Queue,
    last: Arc<AtomicI64>,
    stats: &'static LogShipStats,
) {
    let resume = last.load(Ordering::Relaxed);
    let opts = LogOptions {
        follow: true,
        tail: Tail::All,
        // Docker takes whole seconds; lines of that second already shipped are skipped below.
        since: (resume > 0).then_some(resume / 1_000_000_000),
    };
    let mut stream = Box::pin(docker.logs(&container, &opts));
    while let Some(item) = stream.next().await {
        let Ok(line) = item else { break };
        let ts_ns = line
            .timestamp
            .as_deref()
            .and_then(parse_rfc3339_ns)
            .unwrap_or_else(now_ns);
        if ts_ns <= last.load(Ordering::Relaxed) {
            continue;
        }
        last.store(ts_ns, Ordering::Relaxed);
        let entry = Entry {
            meta: meta.clone(),
            ts_ns,
            stderr: line.stream == cl_docker::LogStream::Stderr,
            text: cut(line.text),
            permit: None,
        };
        if !offer(&tx, entry, stats) {
            break;
        }
    }
}

/// The Authorization value for the sink, from the cluster secret `auth_secret` names.
async fn resolve_auth(
    cluster: &ClusterNode,
    key: &Option<Arc<ClusterKey>>,
    cfg: &LogShipConfig,
) -> Option<String> {
    let name = cfg.auth_secret.as_deref()?;
    let key = key.as_ref()?;
    let state = cluster.snapshot().await;
    let entry = state.secrets.get(name)?;
    let plain = Sealed::from_blob(entry.sealed.clone())
        .open(key, name)
        .ok()?;
    String::from_utf8(plain).ok().map(|s| s.trim().to_string())
}

pub async fn run(
    cluster: Arc<ClusterNode>,
    docker: DockerHandle,
    node: String,
    mut config_rx: watch::Receiver<Arc<ClusterConfig>>,
    key_rx: watch::Receiver<Option<Arc<ClusterKey>>>,
) {
    let stats = stats();
    let mut active: Option<Active> = None;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(SCAN_EVERY) => {}
            _ = config_rx.changed() => {}
        }
        let ship = config_rx
            .borrow_and_update()
            .logging
            .ship
            .clone()
            .filter(|s| s.enabled);
        let Some(cfg) = ship else {
            if active.take().is_some() {
                stats.set_sink(None);
            }
            continue;
        };
        let key = key_rx.borrow().clone();
        let auth = resolve_auth(&cluster, &key, &cfg).await;
        if cfg.auth_secret.is_some() && auth.is_none() {
            stats.record_error("the auth secret is missing or cannot be read");
        }
        let stale = active
            .as_ref()
            .is_none_or(|a| a.cfg != cfg || a.auth != auth);
        if stale {
            active = None;
            let sink = match Sink::new(&cfg, auth.clone()) {
                Ok(s) => s,
                Err(e) => {
                    stats.record_error(e);
                    continue;
                }
            };
            stats.set_sink(Some((cfg.kind, sink::target_of(&cfg))));
            let (tx, rx) = queue(QUEUE, QUEUE_BYTES);
            active = Some(Active {
                cfg: cfg.clone(),
                auth,
                tx,
                sender: tokio::spawn(sender(rx, sink, stats)),
                followers: HashMap::new(),
                last: HashMap::new(),
                first_scan: true,
            });
        }
        let Some(act) = active.as_mut() else { continue };
        let Some(docker) = docker.get().await else {
            act.followers.clear();
            continue;
        };
        let containers = match docker.list_managed_cached().await {
            Ok(c) => c,
            Err(e) => {
                warn!(error = %e, "log shipping could not list containers");
                continue;
            }
        };
        let running: Vec<_> = containers.iter().filter(|c| c.running).collect();
        act.followers
            .retain(|id, f| !f.handle.is_finished() && running.iter().any(|c| &c.id == id));
        act.last.retain(|id, _| running.iter().any(|c| &c.id == id));
        for c in running {
            if act.followers.contains_key(&c.id) {
                continue;
            }
            let (Some(stack), Some(service), Some(inst)) = (
                c.labels.get(cl_docker::LABEL_STACK),
                c.labels.get(cl_docker::LABEL_SERVICE),
                c.labels.get(cl_docker::LABEL_INSTANCE),
            ) else {
                continue;
            };
            let container = InstanceId::from_str(inst)
                .map(|i| i.container_name())
                .unwrap_or_else(|_| c.id.clone());
            let meta = Arc::new(Meta {
                stack: stack.clone(),
                service: service.clone(),
                instance: inst.clone(),
                node: node.clone(),
            });
            let last = act
                .last
                .entry(c.id.clone())
                .or_insert_with(|| {
                    // The first scan follows from now on; later containers from their first line.
                    Arc::new(AtomicI64::new(if act.first_scan { now_ns() } else { 0 }))
                })
                .clone();
            let handle = tokio::spawn(follow(
                docker.clone(),
                container,
                meta,
                act.tx.clone(),
                last,
                stats,
            ));
            act.followers.insert(c.id.clone(), Follower { handle });
        }
        act.first_scan = false;
    }
}

#[cfg(test)]
mod tests;
