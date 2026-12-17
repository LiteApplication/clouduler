//! Wire protocol for bulk volume transfer.
//!
//! Kept off the raft rpc channel so a big delta never sits behind a heartbeat.
//! Framed like `cl_raft::rpc` (length delimited over TCP) but encoded with
//! `bincode`: a byte vector is its literal bytes plus a length prefix, not a JSON
//! array of integers. Nothing else speaks this protocol, so there is no
//! cross-version compatibility to preserve.
//!
//! Both directions live here: `send`/`recv` and `Message` are shared and
//! `serve` is the receive side (the sender is `delta::DeltaEngine`).

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fast_rsync::{apply_limited, Signature, SignatureOptions};
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::{debug, warn};

use cl_raft::{KeyWatch, VolumeId};
use cl_secret::stream_auth;

use crate::beneath::{self, Parent, Volume};
use crate::delta::off_runtime;
use crate::error::{DriveError, Result};
use crate::registry::DriveRegistry;
use crate::scan::{self, Manifest};

/// Refuse anything absurd so a corrupt length prefix can't cause a huge allocation.
/// Every frame a sender builds must fit under this: whole-file messages stay at or
/// below `WHOLE_FILE_CHUNK`, and delta frames come from files of at most
/// `MAX_DELTA_FILE`.
const MAX_FRAME: usize = 16 * 1024 * 1024;

/// Limit for the one frame that scales with file count: `Ready(Manifest)`. A
/// volume with hundreds of thousands of files exceeds `MAX_FRAME`. Connections
/// start at this limit and drop to `MAX_FRAME` (`limit_to_data_frames`) once
/// the manifest has been exchanged, so bulk data frames stay small.
const MAX_MANIFEST_FRAME: usize = 256 * 1024 * 1024;

/// Files at or below this size go as a single `WholeFile` message. Above it,
/// `send_whole` streams `WholeFileBegin`/`Chunk`/`End` so no single huge
/// allocation or frame is needed and backpressure applies per chunk. Leaves
/// headroom under `MAX_FRAME` for the envelope.
pub const WHOLE_FILE_CHUNK: usize = 4 * 1024 * 1024;

/// How many peers may push to this node at once. See `serve`.
const MAX_CONCURRENT_RECEIVES: usize = 2;

/// How long a connection may take to send its first frame. A real sender writes
/// `Hello` immediately, so this only fires on an idle connection holding a slot.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a connection may go silent between frames mid-sync. Deliberately
/// long: after `Ready` the sender says nothing while it scans, hashes every
/// rename candidate (possibly many GB) and computes large deltas. A tight
/// timeout would fail those syncs; this still frees the slot of a vanished peer.
const RECV_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// How long a sender waits for the receiver's `Ready`. The receiver says nothing while the
/// connection queues for one of its `MAX_CONCURRENT_RECEIVES` slots, then scans the destination
/// before answering, so a node recovering with many volumes to push, or a very large
/// destination, legitimately waits a long time. This is deliberately far above that: it only
/// exists so a peer that accepted the connection and then went silent cannot hold the sender's
/// in-flight guard (and so every later pass for that volume) forever. A timed-out attempt is
/// retried on the next pass.
pub(crate) const READY_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

/// rpc_port + 1: keeps bulk transfer off the raft socket without a second config port.
pub fn drive_port(rpc_port: u16) -> u16 {
    rpc_port.wrapping_add(1)
}

/// Rolling signature block size: small enough to localize a match, large enough
/// to keep the signature a small fraction of the file.
pub fn signature_options() -> SignatureOptions {
    SignatureOptions {
        block_size: 2048,
        crypto_hash_size: 8,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Message {
    /// Sender announces the volume and the generation this sync will reach.
    /// `staging`, when set, marks a `NodeLocal`-elsewhere backup's one-off push
    /// (see `backup_runner`) and carries the destination's configured path: the
    /// receiver stages under `DriveRegistry::ensure_staging_volume`, in a hidden
    /// directory next to it, instead of requiring that it implement the drive.
    /// A field here rather than a new variant since only the handshake needs it.
    Hello {
        volume: VolumeId,
        generation: u64,
        staging: Option<String>,
    },
    /// Receiver's current manifest, scanned without hashing.
    Ready(Manifest),
    /// One-shot manifest request outside a sync (migration verification);
    /// answered with `Ready`, then the connection closes.
    ManifestRequest {
        volume: VolumeId,
        hash_content: bool,
    },
    SignatureRequest(String),
    Signature {
        path: String,
        data: Vec<u8>,
    },
    HashRequest(String),
    /// `None` when the receiver has no such file, e.g. a stale rename guess.
    Hash {
        path: String,
        hash: Option<[u8; 32]>,
    },
    WholeFile {
        path: String,
        mode: u32,
        uid: u32,
        gid: u32,
        /// Nanoseconds since the epoch from the sender's `FileMeta::mtime_nanos`,
        /// applied on write. Otherwise the receiver's mtime is "now", never
        /// matches the sender's, and the file re-syncs forever.
        mtime_nanos: i64,
        is_symlink: bool,
        link_target: Option<String>,
        data: Vec<u8>,
    },
    /// Starts a chunked transfer for a file too large for one `WholeFile` frame;
    /// followed by `WholeFileChunk`s and a final `WholeFileEnd`.
    WholeFileBegin {
        path: String,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime_nanos: i64,
        /// Bytes the sender will stream. The receiver refuses more than this in
        /// total (and more than the disk has free), so a peer can't fill the disk
        /// with an endless transfer.
        size: u64,
    },
    WholeFileChunk {
        data: Vec<u8>,
    },
    WholeFileEnd,
    Delta {
        path: String,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime_nanos: i64,
        data: Vec<u8>,
    },
    /// Move `from` to `to` on the receiver, then stamp the sender's `mode`,
    /// ownership and `mtime_nanos`.
    ///
    /// The restamp is required: the moved file carries the metadata the *source*
    /// had when synced, so without it the next `Manifest::diff` mismatches and
    /// re-sends the file whole. Same reasoning as `WholeFile::mtime_nanos`.
    Rename {
        from: String,
        to: String,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime_nanos: i64,
    },
    Delete(String),
    /// Sender is done; receiver replies with `Ack`.
    Done,
    Ack(u64),
    Error(String),
    /// Create a directory (and missing parents) with these permissions and
    /// ownership, ahead of any file, so *empty* directories survive replication.
    ///
    /// New variants go at the end: `Message` is encoded with bincode, which
    /// writes the variant's index and is not self-describing, so inserting
    /// anywhere else silently renumbers every variant after it.
    MakeDir {
        path: String,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    /// Remove a directory the sender no longer has. Best effort, non-recursive.
    RemoveDir(String),
    /// Restamp an existing directory whose mode, uid or gid diverged.
    SetDirMeta {
        path: String,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    /// Restamp the volume root itself (never "added" or "removed" like other directories).
    SetRootMeta {
        mode: u32,
        uid: u32,
        gid: u32,
    },
    /// Asks whether the peer's copy of a served volume was written since it last
    /// agreed with its source. Answered with `SyncStateReport`, then close.
    SyncStateRequest {
        volume: VolumeId,
    },
    SyncStateReport(CopyState),
    /// Like `ManifestRequest`, but content-hashes only `hash_paths` (migration
    /// verification of the files a sync wrote). Answered with `Ready`, then close.
    PartialManifestRequest {
        volume: VolumeId,
        hash_paths: Vec<String>,
    },
}

/// A node's digest of its served-volume copy now, and of the tree it held when
/// it last pushed or received. See `DriveRegistry::record_synced`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CopyState {
    pub current: String,
    pub recorded: Option<String>,
    /// The copy holds no files, so there is nothing to lose by overwriting it.
    pub empty: bool,
}

pub async fn local_copy_state(registry: &DriveRegistry, volume: &VolumeId) -> Result<CopyState> {
    let root = registry.ensure_volume(volume)?;
    let manifest = scan::scan_off_runtime(root, false).await?;
    Ok(CopyState {
        current: manifest.digest(),
        recorded: registry.recorded_sync(volume),
        empty: manifest.is_empty(),
    })
}

pub async fn request_copy_state(
    peer: SocketAddr,
    volume: &VolumeId,
    keys: &KeyWatch,
) -> Result<CopyState> {
    let mut conn = connect_authenticated(peer, keys).await?;
    send(
        &mut conn,
        &Message::SyncStateRequest {
            volume: volume.clone(),
        },
    )
    .await
    .map_err(io_err)?;
    match recv(&mut conn).await.map_err(io_err)? {
        Some(Message::SyncStateReport(state)) => Ok(state),
        Some(other) => Err(DriveError::Transfer {
            message: format!("expected a sync state report, got {other:?}"),
        }),
        None => Err(DriveError::Transfer {
            message: "peer closed before reporting its sync state".into(),
        }),
    }
}

pub type Connection = Framed<TcpStream, LengthDelimitedCodec>;

pub fn frame(stream: TcpStream) -> Connection {
    let _ = stream.set_nodelay(true);
    LengthDelimitedCodec::builder()
        .max_frame_length(MAX_MANIFEST_FRAME)
        .new_framed(stream)
}

/// Call once `Ready` has been sent or received: every later frame is bounded by `MAX_FRAME`.
pub fn limit_to_data_frames(conn: &mut Connection) {
    conn.codec_mut().set_max_frame_length(MAX_FRAME);
}

pub async fn send(conn: &mut Connection, msg: &Message) -> io::Result<()> {
    // Sized first and serialized straight into the frame: no intermediate Vec.
    let size = bincode::serialized_size(msg).map_err(io::Error::other)? as usize;
    let mut buf = bytes::BytesMut::with_capacity(size);
    bincode::serialize_into(bytes::BufMut::writer(&mut buf), msg).map_err(io::Error::other)?;
    conn.send(buf.freeze()).await
}

/// Send an already-encoded frame (see [`chunk_header`]).
pub async fn send_frame(conn: &mut Connection, frame: bytes::Bytes) -> io::Result<()> {
    conn.send(frame).await
}

/// Bytes before the data in an encoded `WholeFileChunk`: the u32 variant index
/// and the u64 length of `data`.
pub const CHUNK_HEADER_LEN: usize = 12;

/// The bincode prefix of `Message::WholeFileChunk { data }` for `len` bytes of data,
/// so a chunk can be read into a frame buffer and sent without a copy into a `Vec`.
pub fn chunk_header(len: usize) -> [u8; CHUNK_HEADER_LEN] {
    static VARIANT_TAG: std::sync::LazyLock<[u8; 4]> = std::sync::LazyLock::new(|| {
        let empty = bincode::serialize(&Message::WholeFileChunk { data: Vec::new() })
            .expect("serializing an empty chunk cannot fail");
        [empty[0], empty[1], empty[2], empty[3]]
    });
    let mut head = [0u8; CHUNK_HEADER_LEN];
    head[..4].copy_from_slice(&*VARIANT_TAG);
    head[4..].copy_from_slice(&(len as u64).to_le_bytes());
    head
}

/// Read the regular file `rel` below `root` (no symlink followed in any component), refusing (`Ok(None)`) anything
/// longer than `cap` bytes rather than holding it in memory.
pub fn read_capped(root: &Path, rel: &str, cap: u64) -> io::Result<Option<Vec<u8>>> {
    let file = scan::open_regular_beneath(root, rel)?;
    read_capped_file(file, cap)
}

fn read_capped_file(file: std::fs::File, cap: u64) -> io::Result<Option<Vec<u8>>> {
    let hint = file.metadata().map(|m| m.len()).unwrap_or(0);
    if hint > cap {
        return Ok(None);
    }
    let mut data = Vec::with_capacity(hint as usize);
    file.take(cap + 1).read_to_end(&mut data)?;
    Ok((data.len() as u64 <= cap).then_some(data))
}

/// `Ok(None)` means the peer closed cleanly.
pub async fn recv(conn: &mut Connection) -> io::Result<Option<Message>> {
    match conn.next().await {
        Some(Ok(raw)) => Ok(Some(bincode::deserialize(&raw).map_err(io::Error::other)?)),
        Some(Err(e)) => Err(e),
        None => Ok(None),
    }
}

fn io_err(e: io::Error) -> DriveError {
    DriveError::Transfer {
        message: e.to_string(),
    }
}

/// Scopes the stream handshake to this protocol, so a proof captured on the raft
/// rpc channel can't open this one.
pub const AUTH_LABEL: &str = "drive";

/// How many connections may be mid-handshake at once. Without a cap, a flood
/// of unanswering connections each holds a task and socket for
/// `HANDSHAKE_TIMEOUT`. Excess connections are dropped, not queued: a queued
/// unauthenticated connection is the resource being protected.
const MAX_PENDING_HANDSHAKES: usize = 64;

/// Accept connections and run the receive side until cancelled.
///
/// The listener can read and overwrite any volume and is reachable from the
/// internal network, so every connection must prove it holds the cluster key
/// before a frame is decoded. `keys` is read per connection so rotation applies
/// without restart; a node with no key refuses everything.
pub async fn serve(
    addr: SocketAddr,
    registry: Arc<DriveRegistry>,
    keys: KeyWatch,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    debug!(%addr, "drive transport listening");
    serve_listener(listener, registry, keys).await
}

/// `serve` on a bound listener, so tests can learn the address first.
pub async fn serve_listener(
    listener: TcpListener,
    registry: Arc<DriveRegistry>,
    keys: KeyWatch,
) -> io::Result<()> {
    // A transfer's working set is bounded per connection but not across them;
    // unlimited, every peer pushing at once multiplies it, which on a small
    // node is an OOM kill shown to each sender as "Connection reset by peer".
    // Waiting senders just take longer; the interval is minutes.
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_RECEIVES));
    let handshakes = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_HANDSHAKES));

    loop {
        let (mut stream, peer) = listener.accept().await?;
        let registry = registry.clone();
        let slots = slots.clone();
        let keys = keys.clone();
        let Ok(handshake_slot) = handshakes.clone().try_acquire_owned() else {
            warn!(%peer, "too many drive connections mid-handshake, dropping this one");
            continue;
        };
        tokio::spawn(async move {
            let key = keys.borrow().clone();
            let Some(key) = key else {
                debug!(%peer, "refusing drive connection, this node holds no cluster key");
                return;
            };
            // Authenticate before taking a slot so an unproven peer can't starve real senders.
            if let Err(e) = stream_auth::accept(&mut stream, &key, AUTH_LABEL).await {
                warn!(%peer, error = %e, "drive peer failed authentication, dropping the connection");
                return;
            }
            drop(handshake_slot);

            // A sender that gives up while queued (its own timeout fires, then it
            // retries on a fresh connection) must not keep a dead socket in the
            // queue: on a slow node those pile up as CLOSE-WAIT connections and
            // live senders wait behind them until they time out too.
            let _slot = tokio::select! {
                slot = slots.acquire_owned() => match slot {
                    Ok(slot) => slot,
                    // Only if the semaphore is closed, which never happens here.
                    Err(_) => return,
                },
                () = peer_hung_up(&stream) => {
                    debug!(%peer, "drive sender gave up while queued for a receive slot");
                    return;
                }
            };
            if let Err(e) = receive(stream, &registry).await {
                // `warn`, not `debug`: the only place the real failure reason exists.
                // The sender only sees the socket close ("Broken pipe").
                warn!(%peer, error = %e, "drive transfer connection closed");
            }
        });
    }
}

/// Resolves once the peer has closed or reset the connection. Peeks, so a
/// sender that already pipelined its first frame is not mistaken for gone and
/// no byte is consumed; unread data just means "still here", never resolving.
async fn peer_hung_up(stream: &TcpStream) {
    let mut probe = [0u8; 1];
    match stream.peek(&mut probe).await {
        Ok(n) if n > 0 => std::future::pending::<()>().await,
        _ => {}
    }
}

/// A fixed key watch from the key file, for one-shot CLI senders
/// (`folder-import`) with no daemon channel. Mirrors `cl_raft::client::client_for`.
pub fn key_watch_from_config(cfg: &cl_config::ClusterConfig) -> Result<KeyWatch> {
    let key = cl_secret::ClusterKey::load(&cfg.secrets.key_file).map_err(|e| {
        DriveError::Transfer {
            message: format!(
                "the drive transport needs the cluster key, and {} cannot be read: {e}. Run this from a node that holds the key",
                cfg.secrets.key_file.display()
            ),
        }
    })?;
    Ok(cl_raft::fixed_key(Arc::new(key)))
}

/// Dial a peer's drive listener and prove we hold the cluster key before any
/// framing, so nothing is sent to a non-member. Shared by every sender.
pub async fn connect_authenticated(peer: SocketAddr, keys: &KeyWatch) -> Result<Connection> {
    // No key: the listener would refuse us anyway; fail here with a reason.
    let key = keys.borrow().clone().ok_or_else(|| DriveError::Transfer {
        message: "this node holds no cluster key, so it cannot authenticate to the drive transport"
            .into(),
    })?;
    let mut stream = tokio::time::timeout(crate::delta::CONNECT_TIMEOUT, TcpStream::connect(peer))
        .await
        .map_err(|_| DriveError::Transfer {
            message: format!("connecting to {peer} timed out"),
        })?
        .map_err(io_err)?;
    stream_auth::connect(&mut stream, &key, AUTH_LABEL)
        .await
        .map_err(|e| DriveError::Transfer {
            message: format!("authenticating to {peer}: {e}"),
        })?;
    Ok(frame(stream))
}

/// `recv`, bounded so a silent peer can't hold a receive slot forever.
pub(crate) async fn recv_within(
    conn: &mut Connection,
    limit: Duration,
    what: &str,
) -> Result<Option<Message>> {
    match tokio::time::timeout(limit, recv(conn)).await {
        Ok(msg) => msg.map_err(io_err),
        Err(_) => Err(DriveError::Transfer {
            message: format!("timed out waiting for {what}"),
        }),
    }
}

/// A chunked whole-file transfer in progress: target, temp file, metadata to
/// stamp, and the open handle chunks append to.
///
/// Owns the temp file: unless `armed` is cleared after the final rename,
/// dropping removes it. Every exit other than a completed `WholeFileEnd`
/// (replacement, dropped connection, failed write, timeout) just drops it, so
/// none can leave a half-written `.tmp` behind.
struct ChunkedWrite {
    parent: Parent,
    tmp: String,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime_nanos: i64,
    /// Announced in `WholeFileBegin`: the most this transfer may write.
    expected: u64,
    written: u64,
    file: Option<std::fs::File>,
    armed: bool,
}

impl ChunkedWrite {
    /// In place; nothing to clean up.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ChunkedWrite {
    fn drop(&mut self) {
        self.file = None;
        if self.armed {
            // A single unlink; the explicit replacement path in `receive` drops
            // off the runtime, the remaining drops are error exits.
            self.parent.remove_temp(&self.tmp);
        }
    }
}

/// Every filesystem call the apply steps below make (create_dir_all, rename,
/// set_permissions, remove_*, symlink_metadata) runs inside `off_runtime`
/// (`spawn_blocking`), never on a tokio worker thread.
///
/// Run the receive side of one sync over an accepted connection, which must
/// already have passed `stream_auth::accept` (`serve` does; direct test callers
/// must). Exposed for loopback tests.
pub async fn receive(stream: TcpStream, registry: &DriveRegistry) -> Result<()> {
    let mut conn = frame(stream);

    let (volume, generation, staging) =
        match recv_within(&mut conn, FIRST_FRAME_TIMEOUT, "hello").await? {
            Some(Message::Hello {
                volume,
                generation,
                staging,
            }) => (volume, generation, staging),
            Some(Message::ManifestRequest {
                volume,
                hash_content,
            }) => {
                let root = registry.ensure_volume(&volume)?;
                let manifest = scan::scan_off_runtime(root, hash_content).await?;
                send(&mut conn, &Message::Ready(manifest))
                    .await
                    .map_err(io_err)?;
                return Ok(());
            }
            Some(Message::PartialManifestRequest { volume, hash_paths }) => {
                let root = registry.ensure_volume(&volume)?;
                let manifest = scan::scan_hashing_off_runtime(root, hash_paths).await?;
                send(&mut conn, &Message::Ready(manifest))
                    .await
                    .map_err(io_err)?;
                return Ok(());
            }
            Some(Message::SyncStateRequest { volume }) => {
                let state = local_copy_state(registry, &volume).await?;
                send(&mut conn, &Message::SyncStateReport(state))
                    .await
                    .map_err(io_err)?;
                return Ok(());
            }
            Some(other) => {
                return Err(DriveError::Transfer {
                    message: format!("expected hello, got {other:?}"),
                })
            }
            None => return Ok(()),
        };

    let root = match &staging {
        // `ensure_staging_volume` refuses a path not configured as a backup destination.
        Some(destination_path) => {
            registry.ensure_staging_volume(Path::new(destination_path), &volume)?
        }
        None => registry.ensure_volume(&volume)?,
    };
    let manifest = scan::scan_off_runtime(root.clone(), false).await?;
    send(&mut conn, &Message::Ready(manifest))
        .await
        .map_err(io_err)?;
    limit_to_data_frames(&mut conn);

    let mut chunked: Option<ChunkedWrite> = None;

    loop {
        match recv_within(&mut conn, RECV_IDLE_TIMEOUT, "the next frame").await? {
            Some(Message::WholeFileBegin {
                path,
                mode,
                uid,
                gid,
                mtime_nanos,
                size,
            }) => {
                // Drop (deleting the temp of) an unfinished transfer first: the same
                // target would use the same temp name.
                let previous = chunked.take();
                let vol = root.clone();
                // The old temp's unlink, the parent mkdir and the temp creation all
                // touch the filesystem: blocking pool, not a runtime thread.
                chunked = Some(
                    off_runtime("starting a chunked file", move || {
                        drop(previous);
                        let volume = Volume::open(&vol)?;
                        let free = volume.available_bytes()?;
                        if size > free {
                            return Err(DriveError::Transfer {
                                message: format!(
                                    "{path}: announced {size} bytes but only {free} are free"
                                ),
                            });
                        }
                        let parent =
                            volume
                                .parent(&path, true)?
                                .ok_or_else(|| DriveError::Transfer {
                                    message: format!("no parent directory for {path}"),
                                })?;
                        let tmp = parent.temp_name();
                        let file = parent.create_temp(&tmp)?;
                        Ok(ChunkedWrite {
                            parent,
                            tmp,
                            mode,
                            uid,
                            gid,
                            mtime_nanos,
                            expected: size,
                            written: 0,
                            file: Some(file),
                            armed: true,
                        })
                    })
                    .await?,
                );
            }
            Some(Message::WholeFileChunk { data }) => {
                let mut state = chunked.take().ok_or_else(|| DriveError::Transfer {
                    message: "WholeFileChunk with no WholeFileBegin in progress".into(),
                })?;
                // Past what the sender announced: end the transfer (dropping \`state\`
                // removes the temp).
                state.written = state.written.saturating_add(data.len() as u64);
                if state.written > state.expected {
                    return Err(DriveError::Transfer {
                        message: format!(
                            "chunked file exceeds its announced size of {} bytes",
                            state.expected
                        ),
                    });
                }
                // Writes go through the blocking pool, off runtime threads.
                chunked = Some(
                    off_runtime("writing a chunk", move || {
                        let file = state.file.as_mut().ok_or_else(|| DriveError::Transfer {
                            message: "chunk received after the file was finished".into(),
                        })?;
                        file.write_all(&data).map_err(|source| DriveError::Io {
                            path: PathBuf::from(&state.tmp),
                            source,
                        })?;
                        Ok(state)
                    })
                    .await?,
                );
            }
            Some(Message::WholeFileEnd) => {
                let mut state = chunked.take().ok_or_else(|| DriveError::Transfer {
                    message: "WholeFileEnd with no WholeFileBegin in progress".into(),
                })?;
                off_runtime("finishing a chunked file", move || {
                    let file = state.file.take().ok_or_else(|| DriveError::Transfer {
                        message: "file already finished".into(),
                    })?;
                    stamp_open_file(
                        &file,
                        &state.tmp,
                        state.mode,
                        state.uid,
                        state.gid,
                        state.mtime_nanos,
                    )?;
                    drop(file);
                    state.parent.commit_temp(&state.tmp)?;
                    state.disarm();
                    Ok(())
                })
                .await?;
            }
            Some(Message::SignatureRequest(path)) => {
                let vol = root.clone();
                let rel = path.clone();
                let data = off_runtime("building a signature", move || {
                    let data = read_base(&vol, &rel)?;
                    Ok(Signature::calculate(&data, signature_options()).into_serialized())
                })
                .await?;
                send(&mut conn, &Message::Signature { path, data })
                    .await
                    .map_err(io_err)?;
            }
            Some(Message::HashRequest(path)) => {
                // A symlinked ancestor is refused here (PathEscape), as for every
                // other request; the hash itself also opens beneath the root.
                let check_root = root.clone();
                let check_rel = path.clone();
                off_runtime("checking a hash path", move || {
                    Volume::open(&check_root)?.parent(&check_rel, false)?;
                    Ok(())
                })
                .await?;
                // Streamed, not `fs::read`: hashes are requested for every file the
                // sender dropped, whatever the size. A symlink has no content to hash
                // and must not be read through.
                let hash_root = root.clone();
                let hash_rel = path.clone();
                let hash = off_runtime("hashing a file", move || {
                    Ok(scan::hash_file_beneath(&hash_root, &hash_rel).ok())
                })
                .await?;
                send(&mut conn, &Message::Hash { path, hash })
                    .await
                    .map_err(io_err)?;
            }
            Some(Message::WholeFile {
                path,
                mode,
                uid,
                gid,
                mtime_nanos,
                is_symlink,
                link_target,
                data,
            }) => {
                let root = root.clone();
                off_runtime("writing a whole file", move || {
                    write_whole(
                        &root,
                        &WholeFileParams {
                            rel: &path,
                            mode,
                            uid,
                            gid,
                            mtime_nanos,
                            is_symlink,
                            link_target: link_target.as_deref(),
                            data: &data,
                        },
                    )
                })
                .await?;
            }
            Some(Message::Delta {
                path,
                mode,
                uid,
                gid,
                mtime_nanos,
                data,
            }) => {
                let vol = root.clone();
                off_runtime("applying a delta", move || {
                    let volume = Volume::open(&vol)?;
                    let parent =
                        volume
                            .parent(&path, true)?
                            .ok_or_else(|| DriveError::Transfer {
                                message: format!("no parent directory for {path}"),
                            })?;
                    let base = parent
                        .read_base(crate::delta::MAX_DELTA_FILE)
                        .unwrap_or_default();
                    write_temp_then_rename_with(&parent, mode, uid, gid, mtime_nanos, |file| {
                        let mut out = io::BufWriter::new(file);
                        // The sender only diffs files of at most MAX_DELTA_FILE, so
                        // the result can't legitimately be larger: a delta that
                        // expands past it is a decompression bomb.
                        apply_limited(
                            &base,
                            &data,
                            &mut out,
                            crate::delta::MAX_DELTA_FILE as usize,
                        )
                        .map_err(|e| io::Error::other(format!("apply delta for {path}: {e}")))?;
                        out.flush()
                    })
                })
                .await?;
            }
            Some(Message::Rename {
                from,
                to,
                mode,
                uid,
                gid,
                mtime_nanos,
            }) => {
                let vol = root.clone();
                let (src_rel, dst_rel) = (from.clone(), to.clone());
                // A rename is only the sender's *guess*. A miss (source consumed by an
                // earlier rename, or deleted) must not kill the volume: returning drops
                // the connection, the sender sees "Broken pipe", and the volume fails
                // every pass. Skip; the file is sent whole next pass.
                let renamed = off_runtime("renaming a file", move || {
                    let volume = Volume::open(&vol)?;
                    let Some(src) = volume.parent(&src_rel, false)? else {
                        return Ok(false);
                    };
                    let dst =
                        volume
                            .parent(&dst_rel, true)?
                            .ok_or_else(|| DriveError::Transfer {
                                message: format!("no parent directory for {dst_rel}"),
                            })?;
                    if !src.rename_to(&dst)? {
                        return Ok(false);
                    }
                    dst.stamp(mode, uid, gid, scan::nanos_to_filetime(mtime_nanos))?;
                    Ok(true)
                })
                .await?;
                if !renamed {
                    warn!(%from, %to, "skipping a rename whose source is gone");
                }
            }
            Some(Message::MakeDir {
                path,
                mode,
                uid,
                gid,
            }) => {
                let vol = root.clone();
                off_runtime("creating a directory", move || {
                    let volume = Volume::open(&vol)?;
                    if beneath::parts(&path)?.is_empty() {
                        return volume.stamp_root(mode, uid, gid);
                    }
                    let parent =
                        volume
                            .parent(&path, true)?
                            .ok_or_else(|| DriveError::Transfer {
                                message: format!("no parent directory for {path}"),
                            })?;
                    parent.make_dir(mode, uid, gid)
                })
                .await?;
            }
            Some(Message::SetDirMeta {
                path,
                mode,
                uid,
                gid,
            }) => {
                let vol = root.clone();
                off_runtime("restamping a directory", move || {
                    let volume = Volume::open(&vol)?;
                    if beneath::parts(&path)?.is_empty() {
                        return volume.stamp_root(mode, uid, gid);
                    }
                    match volume.parent(&path, false)? {
                        Some(parent) => parent.set_dir_meta(mode, uid, gid),
                        None => Err(DriveError::Io {
                            path: PathBuf::from(&path),
                            source: io::ErrorKind::NotFound.into(),
                        }),
                    }
                })
                .await?;
            }
            Some(Message::SetRootMeta { mode, uid, gid }) => {
                let root = root.clone();
                off_runtime("restamping the volume root", move || {
                    Volume::open(&root)?.stamp_root(mode, uid, gid)
                })
                .await?;
            }
            Some(Message::RemoveDir(path)) => {
                let vol = root.clone();
                // Non-recursive, best effort: `rmdir` only succeeds on an empty
                // directory, so it can't take out a tree the sender still has files in,
                // and a busy one (mount point) is left alone rather than failing the sync.
                off_runtime("removing a directory", move || {
                    let volume = Volume::open(&vol)?;
                    if beneath::parts(&path)?.is_empty() {
                        return Ok(());
                    }
                    if let Some(parent) = volume.parent(&path, false)? {
                        if let Err(e) = parent.rmdir() {
                            debug!(%path, error = %e, "could not remove a directory");
                        }
                    }
                    Ok(())
                })
                .await?;
            }
            Some(Message::Delete(path)) => {
                let vol = root.clone();
                off_runtime("deleting a file", move || {
                    let volume = Volume::open(&vol)?;
                    if let Some(parent) = volume.parent(&path, false)? {
                        // The path became a directory (type change): not ours to delete
                        // as a file, and not worth killing the sync over.
                        if !parent.unlink()? {
                            debug!(%path, "not deleting a directory as a file");
                        }
                    }
                    Ok(())
                })
                .await?;
            }
            Some(Message::Done) => {
                // Copy now matches its source: remember the tree so later writes are noticed.
                if staging.is_none() && registry.is_served(&volume.drive) {
                    let applied = scan::scan_off_runtime(root.clone(), false).await?;
                    registry.record_synced(&volume, &applied.digest());
                }
                send(&mut conn, &Message::Ack(generation))
                    .await
                    .map_err(io_err)?;
                break;
            }
            // Not something a well-behaved sender emits: confused or hostile peer, end
            // the connection.
            Some(other) => {
                return Err(DriveError::Transfer {
                    message: format!("unexpected message on drive transport: {other:?}"),
                })
            }
            None => break,
        }
    }

    Ok(())
}

/// Reads the peer's `Ready` answer to a manifest request.
async fn expect_ready(conn: &mut Connection) -> Result<Manifest> {
    match recv_within(conn, READY_TIMEOUT, "the peer's ready answer").await? {
        Some(Message::Ready(manifest)) => Ok(manifest),
        Some(other) => Err(DriveError::Transfer {
            message: format!("expected ready, got {other:?}"),
        }),
        None => Err(DriveError::Transfer {
            message: "peer closed before ready".into(),
        }),
    }
}

/// Ask a peer for its manifest without starting a sync (migration verification).
pub async fn request_manifest(
    peer: SocketAddr,
    volume: &VolumeId,
    hash_content: bool,
    keys: &KeyWatch,
) -> Result<Manifest> {
    let mut conn = connect_authenticated(peer, keys).await?;
    send(
        &mut conn,
        &Message::ManifestRequest {
            volume: volume.clone(),
            hash_content,
        },
    )
    .await
    .map_err(io_err)?;
    expect_ready(&mut conn).await
}

/// Like `request_manifest`, but the peer hashes only `hash_paths`.
pub async fn request_partial_manifest(
    peer: SocketAddr,
    volume: &VolumeId,
    hash_paths: Vec<String>,
    keys: &KeyWatch,
) -> Result<Manifest> {
    let mut conn = connect_authenticated(peer, keys).await?;
    send(
        &mut conn,
        &Message::PartialManifestRequest {
            volume: volume.clone(),
            hash_paths,
        },
    )
    .await
    .map_err(io_err)?;
    expect_ready(&mut conn).await
}

/// The receiver's copy of a file as the base for a signature and its delta. Both
/// sides of the exchange use this, so they agree: a missing, unreadable or
/// over-`MAX_DELTA_FILE` file is an empty base (the sender then ships the whole
/// content in the delta) instead of being read into memory. Never follows a
/// symlink, in any component.
fn read_base(root: &Path, rel: &str) -> Result<Vec<u8>> {
    let volume = Volume::open(root)?;
    Ok(volume
        .parent(rel, false)?
        .and_then(|parent| parent.read_base(crate::delta::MAX_DELTA_FILE))
        .unwrap_or_default())
}

/// Stamp mode, ownership and mtime through an open handle, so a swapped-in
/// symlink can't redirect it.
fn stamp_open_file(
    file: &std::fs::File,
    tmp: &str,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime_nanos: i64,
) -> Result<()> {
    let io = |source| DriveError::Io {
        path: PathBuf::from(tmp),
        source,
    };
    beneath::chmod_chown_fd(file, mode, uid, gid, false).map_err(io)?;
    let mtime = scan::nanos_to_filetime(mtime_nanos);
    filetime::set_file_handle_times(file, Some(mtime), Some(mtime)).map_err(io)
}

/// Write the content produced by `fill` into a temp file next to the entry, then
/// rename into place, so an interrupted transfer never shows a half-written file
/// and a symlink at the entry is replaced rather than written through.
///
/// `mtime_nanos` is the sender's mtime, applied before the rename; "now" would
/// never match the sender's and `Manifest::diff` would re-sync the file forever.
fn write_temp_then_rename_with(
    parent: &Parent,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime_nanos: i64,
    fill: impl FnOnce(&mut std::fs::File) -> io::Result<()>,
) -> Result<()> {
    let tmp = parent.temp_name();
    let mut file = parent.create_temp(&tmp)?;
    let result = fill(&mut file)
        .map_err(|source| DriveError::Io {
            path: PathBuf::from(&tmp),
            source,
        })
        .and_then(|()| stamp_open_file(&file, &tmp, mode, uid, gid, mtime_nanos))
        .and_then(|()| parent.commit_temp(&tmp));
    if result.is_err() {
        parent.remove_temp(&tmp);
    }
    result
}

/// What a `Message::WholeFile` asks `write_whole` to put at `rel`.
struct WholeFileParams<'a> {
    rel: &'a str,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime_nanos: i64,
    is_symlink: bool,
    link_target: Option<&'a str>,
    data: &'a [u8],
}

/// Blocking (openat, rename, ...): call from the blocking pool.
fn write_whole(root: &Path, params: &WholeFileParams<'_>) -> Result<()> {
    let WholeFileParams {
        rel,
        mode,
        uid,
        gid,
        mtime_nanos,
        is_symlink,
        link_target,
        data,
    } = *params;
    let parent = Volume::open(root)?
        .parent(rel, true)?
        .ok_or_else(|| DriveError::Transfer {
            message: format!("no parent directory for {rel}"),
        })?;

    if !is_symlink {
        return write_temp_then_rename_with(&parent, mode, uid, gid, mtime_nanos, |file| {
            file.write_all(data)
        });
    }

    let link_target = link_target.ok_or_else(|| DriveError::Transfer {
        message: format!("symlink {rel} sent with no target"),
    })?;
    let tmp = parent.temp_name();
    // A symlink's mode is meaningless on Linux: ownership only, with `lchown`.
    parent.create_temp_symlink(&tmp, link_target, uid, gid)?;
    if let Err(e) = parent.commit_temp(&tmp) {
        parent.remove_temp(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg_round_trip(msg: Message) {
        let chunk = Message::WholeFileChunk {
            data: b"abc".to_vec(),
        };
        let mut framed = chunk_header(3).to_vec();
        framed.extend_from_slice(b"abc");
        assert_eq!(framed, bincode::serialize(&chunk).unwrap());
        let raw = bincode::serialize(&msg).unwrap();
        let decoded: Message = bincode::deserialize(&raw).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn every_message_variant_round_trips_through_bincode() {
        msg_round_trip(Message::Hello {
            volume: VolumeId::new("fast", "data"),
            generation: 3,
            staging: None,
        });
        msg_round_trip(Message::Ready(Manifest::default()));
        msg_round_trip(Message::ManifestRequest {
            volume: VolumeId::new("fast", "data"),
            hash_content: true,
        });
        msg_round_trip(Message::PartialManifestRequest {
            volume: VolumeId::new("fast", "data"),
            hash_paths: vec!["a.txt".into()],
        });
        msg_round_trip(Message::SignatureRequest("a.txt".into()));
        msg_round_trip(Message::Signature {
            path: "a.txt".into(),
            data: vec![1, 2, 3],
        });
        msg_round_trip(Message::HashRequest("a.txt".into()));
        msg_round_trip(Message::Hash {
            path: "a.txt".into(),
            hash: Some([9u8; 32]),
        });
        msg_round_trip(Message::Hash {
            path: "missing.txt".into(),
            hash: None,
        });
        msg_round_trip(Message::WholeFile {
            path: "a.txt".into(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime_nanos: 123,
            is_symlink: false,
            link_target: None,
            data: b"hello".to_vec(),
        });
        msg_round_trip(Message::WholeFileBegin {
            path: "a.txt".into(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime_nanos: 123,
            size: 1024,
        });
        msg_round_trip(Message::WholeFileChunk {
            data: vec![1, 2, 3],
        });
        msg_round_trip(Message::WholeFileEnd);
        msg_round_trip(Message::Delta {
            path: "a.txt".into(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime_nanos: 123,
            data: vec![4, 5],
        });
        msg_round_trip(Message::Rename {
            from: "a.txt".into(),
            to: "b.txt".into(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime_nanos: 123,
        });
        msg_round_trip(Message::Delete("a.txt".into()));
        msg_round_trip(Message::Done);
        msg_round_trip(Message::Ack(7));
        msg_round_trip(Message::Error("boom".into()));
        msg_round_trip(Message::MakeDir {
            path: "sub".into(),
            mode: 0o755,
            uid: 1000,
            gid: 1000,
        });
        msg_round_trip(Message::RemoveDir("sub".into()));
        msg_round_trip(Message::SetDirMeta {
            path: "sub".into(),
            mode: 0o750,
            uid: 1000,
            gid: 1000,
        });
        msg_round_trip(Message::SetRootMeta {
            mode: 0o700,
            uid: 1000,
            gid: 1000,
        });
        msg_round_trip(Message::SyncStateRequest {
            volume: VolumeId::new("fast", "data"),
        });
        msg_round_trip(Message::SyncStateReport(CopyState {
            current: "a".into(),
            recorded: Some("b".into()),
            empty: false,
        }));
    }

    #[test]
    fn drive_port_is_offset_from_rpc_port() {
        assert_eq!(drive_port(7373), 7374);
    }

    #[test]
    fn temp_name_is_hidden_and_derived_from_the_entry() {
        let dir = tempfile::tempdir().unwrap();
        let parent = Volume::open(dir.path())
            .unwrap()
            .parent("data/file.txt", true)
            .unwrap()
            .unwrap();
        let tmp = parent.temp_name();
        assert!(tmp.starts_with(".file.txt.tmp-"), "{tmp}");
        assert!(dir.path().join("data").is_dir());
    }
}

#[cfg(test)]
mod receive_tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt;

    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use tokio::task::JoinHandle;

    use super::*;

    struct Session {
        conn: Connection,
        done: JoinHandle<Result<()>>,
    }

    /// A loopback sync session whose only drive is `drive_root` (volume "v"), past
    /// the `Hello`/`Ready` handshake.
    async fn session(drive_root: &Path) -> (Session, PathBuf) {
        let registry = DriveRegistry::from_drives(
            "n1",
            BTreeMap::from([("fast".to_string(), drive_root.to_path_buf())]),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key = Arc::new(cl_secret::ClusterKey::generate());
        let server_key = key.clone();
        let done = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // `receive` expects an authenticated stream, as `serve` gives it.
            stream_auth::accept(&mut stream, &server_key, AUTH_LABEL)
                .await
                .unwrap();
            receive(stream, &registry).await
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream_auth::connect(&mut stream, &key, AUTH_LABEL)
            .await
            .unwrap();
        let mut conn = frame(stream);
        send(
            &mut conn,
            &Message::Hello {
                volume: VolumeId::new("fast", "v"),
                generation: 1,
                staging: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            recv(&mut conn).await.unwrap(),
            Some(Message::Ready(_))
        ));
        (Session { conn, done }, drive_root.join("v"))
    }

    fn me() -> (u32, u32) {
        (
            nix::unistd::getuid().as_raw(),
            nix::unistd::getgid().as_raw(),
        )
    }

    #[tokio::test]
    async fn a_symlinked_intermediate_directory_is_never_followed() {
        let (uid, gid) = me();
        let msgs: Vec<(&str, Message)> = vec![
            (
                "whole file",
                Message::WholeFile {
                    path: "a/new.txt".into(),
                    mode: 0o644,
                    uid,
                    gid,
                    mtime_nanos: 0,
                    is_symlink: false,
                    link_target: None,
                    data: b"pwn".to_vec(),
                },
            ),
            (
                "chunked begin",
                Message::WholeFileBegin {
                    path: "a/new.txt".into(),
                    mode: 0o644,
                    uid,
                    gid,
                    mtime_nanos: 0,
                    size: 1024,
                },
            ),
            (
                "delta",
                Message::Delta {
                    path: "a/victim".into(),
                    mode: 0o644,
                    uid,
                    gid,
                    mtime_nanos: 0,
                    data: vec![],
                },
            ),
            ("delete", Message::Delete("a/victim".into())),
            (
                "rename from",
                Message::Rename {
                    from: "a/victim".into(),
                    to: "moved".into(),
                    mode: 0o644,
                    uid,
                    gid,
                    mtime_nanos: 0,
                },
            ),
            (
                "rename to",
                Message::Rename {
                    from: "plain".into(),
                    to: "a/moved".into(),
                    mode: 0o644,
                    uid,
                    gid,
                    mtime_nanos: 0,
                },
            ),
            (
                "make dir",
                Message::MakeDir {
                    path: "a/sub".into(),
                    mode: 0o755,
                    uid,
                    gid,
                },
            ),
            (
                "dir meta through a link",
                Message::SetDirMeta {
                    path: "a/inner".into(),
                    mode: 0o777,
                    uid,
                    gid,
                },
            ),
            (
                "dir meta on the link itself",
                Message::SetDirMeta {
                    path: "a".into(),
                    mode: 0o777,
                    uid,
                    gid,
                },
            ),
            ("remove dir", Message::RemoveDir("a/inner".into())),
            ("signature", Message::SignatureRequest("a/victim".into())),
            ("hash", Message::HashRequest("a/victim".into())),
        ];

        for (name, msg) in msgs {
            let tmp = tempfile::tempdir().unwrap();
            let outside = tmp.path().join("outside");
            std::fs::create_dir_all(outside.join("inner")).unwrap();
            std::fs::write(outside.join("victim"), b"keep").unwrap();
            std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o700)).unwrap();
            let before = std::fs::metadata(&outside).unwrap().mode();

            let (mut s, root) = session(tmp.path()).await;
            std::fs::write(root.join("plain"), b"p").unwrap();
            std::os::unix::fs::symlink(&outside, root.join("a")).unwrap();

            send(&mut s.conn, &msg).await.unwrap();
            let result = s.done.await.unwrap();
            assert!(
                matches!(result, Err(DriveError::PathEscape { .. })),
                "{name}: expected PathEscape, got {result:?}"
            );

            assert_eq!(
                std::fs::read(outside.join("victim")).unwrap(),
                b"keep",
                "{name}"
            );
            assert!(outside.join("inner").is_dir(), "{name}");
            let names: Vec<_> = std::fs::read_dir(&outside)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(names.len(), 2, "{name}: outside gained {names:?}");
            assert_eq!(
                std::fs::metadata(&outside).unwrap().mode(),
                before,
                "{name}"
            );
            assert!(root.join("plain").exists(), "{name}");
        }
    }

    #[tokio::test]
    async fn the_escape_from_the_report_is_closed() {
        // Plant a link to a directory via the protocol, then write through it.
        let (uid, gid) = me();
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let (mut s, _root) = session(tmp.path()).await;
        send(
            &mut s.conn,
            &Message::WholeFile {
                path: "a".into(),
                mode: 0o777,
                uid,
                gid,
                mtime_nanos: 0,
                is_symlink: true,
                link_target: Some(outside.to_string_lossy().into_owned()),
                data: vec![],
            },
        )
        .await
        .unwrap();
        send(
            &mut s.conn,
            &Message::WholeFile {
                path: "a/x".into(),
                mode: 0o644,
                uid,
                gid,
                mtime_nanos: 0,
                is_symlink: false,
                link_target: None,
                data: b"pwn".to_vec(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            s.done.await.unwrap(),
            Err(DriveError::PathEscape { .. })
        ));
        assert!(!outside.join("x").exists());
    }

    #[test]
    fn a_preplanted_symlink_at_the_temp_name_is_not_written_through() {
        let (uid, gid) = me();
        let tmp = tempfile::tempdir().unwrap();
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let target = tmp.path().join("f");
        std::os::unix::fs::symlink(
            &victim,
            tmp.path()
                .join(".f.tmp-")
                .with_file_name(format!(".f.tmp-{}", std::process::id())),
        )
        .unwrap();

        write_whole(
            tmp.path(),
            &WholeFileParams {
                rel: "f",
                mode: 0o644,
                uid,
                gid,
                mtime_nanos: 0,
                is_symlink: false,
                link_target: None,
                data: b"new",
            },
        )
        .unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(!std::fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(leftover_temps(tmp.path()).is_empty());
    }

    fn whole_params(rel: &str, mode: u32) -> Message {
        let (uid, gid) = me();
        Message::WholeFile {
            path: rel.into(),
            mode,
            uid,
            gid,
            mtime_nanos: 0,
            is_symlink: false,
            link_target: None,
            data: b"x".to_vec(),
        }
    }

    #[test]
    fn an_ancestor_swapped_for_a_symlink_after_the_walk_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let volume = Volume::open(&root).unwrap();
        // The walk has resolved "a" to a directory fd...
        let parent = volume.parent("a/f", true).unwrap().unwrap();
        // ...then a container swaps it for a link to somewhere else.
        std::fs::rename(root.join("a"), root.join("a_real")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("a")).unwrap();

        let tmp_name = parent.temp_name();
        let mut file = parent.create_temp(&tmp_name).unwrap();
        file.write_all(b"data").unwrap();
        parent.commit_temp(&tmp_name).unwrap();

        assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
        assert_eq!(std::fs::read(root.join("a_real/f")).unwrap(), b"data");
        // A fresh walk refuses the link outright.
        assert!(matches!(
            volume.parent("a/g", true),
            Err(DriveError::PathEscape { .. })
        ));
        assert!(matches!(
            volume.parent("a/g", false),
            Err(DriveError::PathEscape { .. })
        ));
    }

    #[test]
    fn a_dir_in_the_way_is_cleared_without_following_links_inside_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(root.join("d/sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"k").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("d/sub/link")).unwrap();
        let (uid, gid) = me();
        write_whole(
            &root,
            &WholeFileParams {
                rel: "d",
                mode: 0o644,
                uid,
                gid,
                mtime_nanos: 0,
                is_symlink: false,
                link_target: None,
                data: b"file",
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(root.join("d")).unwrap(), b"file");
        assert!(outside.join("keep").exists());
    }

    #[test]
    fn setuid_is_dropped_everywhere_and_setgid_kept_only_on_directories() {
        assert_eq!(beneath::sanitize_mode(0o6755, false), 0o755);
        assert_eq!(beneath::sanitize_mode(0o4755, true), 0o755);
        assert_eq!(beneath::sanitize_mode(0o2775, true), 0o2775);
        assert_eq!(beneath::sanitize_mode(0o1777, true), 0o1777);
        assert_eq!(beneath::sanitize_mode(0o640, false), 0o640);
    }

    #[tokio::test]
    async fn a_setuid_file_or_dir_from_a_peer_lands_without_the_bit() {
        let (uid, gid) = me();
        let tmp = tempfile::tempdir().unwrap();
        let (mut s, root) = session(tmp.path()).await;
        for m in [
            whole_params("bin", 0o6755),
            Message::MakeDir {
                path: "d".into(),
                mode: 0o4775,
                uid,
                gid,
            },
            Message::MakeDir {
                path: "g".into(),
                mode: 0o2775,
                uid,
                gid,
            },
            Message::Done,
        ] {
            send(&mut s.conn, &m).await.unwrap();
        }
        assert!(matches!(
            recv(&mut s.conn).await.unwrap(),
            Some(Message::Ack(1))
        ));
        s.done.await.unwrap().unwrap();
        let mode = |p: &str| std::fs::metadata(root.join(p)).unwrap().mode() & 0o7777;
        assert_eq!(mode("bin"), 0o755);
        assert_eq!(mode("d"), 0o775);
        assert_eq!(mode("g"), 0o2775);
    }

    #[tokio::test]
    async fn a_chunked_file_past_its_announced_size_is_refused_and_cleaned_up() {
        let (uid, gid) = me();
        let tmp = tempfile::tempdir().unwrap();
        let (mut s, root) = session(tmp.path()).await;
        send(
            &mut s.conn,
            &Message::WholeFileBegin {
                path: "big".into(),
                mode: 0o644,
                uid,
                gid,
                mtime_nanos: 0,
                size: 10,
            },
        )
        .await
        .unwrap();
        send(&mut s.conn, &Message::WholeFileChunk { data: vec![1; 6] })
            .await
            .unwrap();
        send(&mut s.conn, &Message::WholeFileChunk { data: vec![1; 6] })
            .await
            .unwrap();
        assert!(matches!(
            s.done.await.unwrap(),
            Err(DriveError::Transfer { .. })
        ));
        assert!(leftover_temps(&root).is_empty());
        assert!(!root.join("big").exists());
    }

    #[tokio::test]
    async fn a_file_announced_larger_than_the_free_space_is_refused() {
        let (uid, gid) = me();
        let tmp = tempfile::tempdir().unwrap();
        let (mut s, root) = session(tmp.path()).await;
        send(
            &mut s.conn,
            &Message::WholeFileBegin {
                path: "huge".into(),
                mode: 0o644,
                uid,
                gid,
                mtime_nanos: 0,
                size: u64::MAX,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            s.done.await.unwrap(),
            Err(DriveError::Transfer { .. })
        ));
        assert!(!root.join("huge").exists());
    }

    #[tokio::test]
    async fn a_delta_that_expands_past_the_cap_is_refused() {
        let (uid, gid) = me();
        let tmp = tempfile::tempdir().unwrap();
        let (mut s, root) = session(tmp.path()).await;
        let literal = vec![7u8; crate::delta::MAX_DELTA_FILE as usize + 1024 * 1024];
        let sig = Signature::calculate(&[], signature_options());
        let mut delta = Vec::new();
        fast_rsync::diff(&sig.index(), &literal, &mut delta).unwrap();
        send(
            &mut s.conn,
            &Message::Delta {
                path: "bomb".into(),
                mode: 0o644,
                uid,
                gid,
                mtime_nanos: 0,
                data: delta,
            },
        )
        .await
        .unwrap();
        assert!(s.done.await.unwrap().is_err());
        assert!(!root.join("bomb").exists());
        assert!(leftover_temps(&root).is_empty());
    }

    #[test]
    fn create_temp_refuses_to_follow_a_symlink_that_appears_late() {
        // The open itself must not follow, independent of the stale removal
        // that normally runs just before it.
        let tmp = tempfile::tempdir().unwrap();
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let link = tmp.path().join("t");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let err = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&link);
        assert!(err.is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }

    fn leftover_temps(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp-"))
            .collect()
    }

    #[tokio::test]
    async fn the_temp_file_is_removed_when_the_connection_drops_mid_transfer() {
        let (uid, gid) = me();
        let tmp = tempfile::tempdir().unwrap();
        let (mut s, root) = session(tmp.path()).await;
        send(
            &mut s.conn,
            &Message::WholeFileBegin {
                path: "big".into(),
                mode: 0o644,
                uid,
                gid,
                mtime_nanos: 0,
                size: 1024,
            },
        )
        .await
        .unwrap();
        send(&mut s.conn, &Message::WholeFileChunk { data: vec![1; 64] })
            .await
            .unwrap();
        drop(s.conn);
        s.done.await.unwrap().unwrap();
        assert!(
            leftover_temps(&root).is_empty(),
            "{:?}",
            leftover_temps(&root)
        );
        assert!(!root.join("big").exists());
    }

    #[tokio::test]
    async fn a_path_that_changed_type_is_replaced_not_fatal() {
        let (uid, gid) = me();
        let tmp = tempfile::tempdir().unwrap();
        let (mut s, root) = session(tmp.path()).await;
        // uv-style: a directory here becomes a file, a file becomes a directory, a
        // symlink becomes a directory, and a directory becomes a symlink.
        std::fs::create_dir_all(root.join("wheel/inner")).unwrap();
        std::fs::write(root.join("wheel/inner/x"), b"x").unwrap();
        std::fs::write(root.join("was_file"), b"f").unwrap();
        std::os::unix::fs::symlink("elsewhere", root.join("was_link")).unwrap();
        std::fs::create_dir_all(root.join("big")).unwrap();
        std::fs::create_dir_all(root.join("now_link")).unwrap();
        let whole = |path: &str, link: Option<&str>| Message::WholeFile {
            path: path.into(),
            mode: 0o644,
            uid,
            gid,
            mtime_nanos: 0,
            is_symlink: link.is_some(),
            link_target: link.map(String::from),
            data: if link.is_some() {
                vec![]
            } else {
                b"new".to_vec()
            },
        };
        let dir = |path: &str| Message::MakeDir {
            path: path.into(),
            mode: 0o755,
            uid,
            gid,
        };
        for m in [
            dir("was_file"),
            dir("was_link"),
            whole("wheel", None),
            whole("now_link", Some("target")),
            Message::WholeFileBegin {
                path: "big".into(),
                mode: 0o644,
                uid,
                gid,
                mtime_nanos: 0,
                size: 1024,
            },
            Message::WholeFileChunk {
                data: b"big".to_vec(),
            },
            Message::WholeFileEnd,
            // Stale removals of the old entries must not end the connection.
            Message::Delete("was_file".into()),
            Message::Delete("wheel/inner/x".into()),
            Message::RemoveDir("wheel/inner".into()),
            Message::Done,
        ] {
            if send(&mut s.conn, &m).await.is_err() {
                panic!("receiver died on {m:?}: {:?}", s.done.await);
            }
        }
        let ack = recv(&mut s.conn).await;
        let end = s.done.await.unwrap();
        assert!(matches!(ack, Ok(Some(Message::Ack(1)))), "{ack:?} {end:?}");
        end.unwrap();
        assert!(root.join("was_file").is_dir());
        assert!(root.join("was_link").is_dir());
        assert_eq!(std::fs::read(root.join("wheel")).unwrap(), b"new");
        assert_eq!(std::fs::read(root.join("big")).unwrap(), b"big");
        assert!(std::fs::symlink_metadata(root.join("now_link"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[tokio::test]
    async fn a_second_begin_discards_the_unfinished_transfer() {
        let (uid, gid) = me();
        let tmp = tempfile::tempdir().unwrap();
        let (mut s, root) = session(tmp.path()).await;
        for path in ["first", "second"] {
            send(
                &mut s.conn,
                &Message::WholeFileBegin {
                    path: path.into(),
                    mode: 0o644,
                    uid,
                    gid,
                    mtime_nanos: 0,
                    size: 1024,
                },
            )
            .await
            .unwrap();
            send(
                &mut s.conn,
                &Message::WholeFileChunk {
                    data: b"x".to_vec(),
                },
            )
            .await
            .unwrap();
        }
        send(&mut s.conn, &Message::WholeFileEnd).await.unwrap();
        send(&mut s.conn, &Message::Done).await.unwrap();
        assert!(matches!(
            recv(&mut s.conn).await.unwrap(),
            Some(Message::Ack(1))
        ));
        s.done.await.unwrap().unwrap();
        assert!(
            leftover_temps(&root).is_empty(),
            "{:?}",
            leftover_temps(&root)
        );
        assert!(root.join("second").exists());
        assert!(!root.join("first").exists());
    }

    #[tokio::test]
    async fn an_unexpected_message_ends_the_connection_with_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut s, _root) = session(tmp.path()).await;
        send(&mut s.conn, &Message::Ack(1)).await.unwrap();
        assert!(matches!(
            s.done.await.unwrap(),
            Err(DriveError::Transfer { .. })
        ));
    }
}

#[cfg(test)]
mod hang_up_tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn a_closed_peer_is_noticed_while_queued() {
        let (client, server) = pair().await;
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), peer_hung_up(&server))
            .await
            .expect("a closed peer must resolve");
    }

    #[tokio::test]
    async fn an_open_peer_is_not_mistaken_for_gone() {
        let (_client, server) = pair().await;
        let waited = tokio::time::timeout(Duration::from_millis(200), peer_hung_up(&server)).await;
        assert!(waited.is_err());
    }

    #[tokio::test]
    async fn a_peer_that_already_sent_its_first_frame_is_not_mistaken_for_gone() {
        let (mut client, server) = pair().await;
        client.write_all(b"hello").await.unwrap();
        let waited = tokio::time::timeout(Duration::from_millis(200), peer_hung_up(&server)).await;
        assert!(waited.is_err());
    }
}

#[cfg(test)]
mod port_tests {
    use super::*;

    #[test]
    fn the_bulk_transfer_port_sits_just_above_the_rpc_port() {
        assert_eq!(drive_port(7373), 7374);
    }
}

/// The listener must refuse anything that hasn't proven it holds the cluster key.
#[cfg(test)]
mod auth_tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn listener(root: &Path) -> (SocketAddr, KeyWatch) {
        let registry = Arc::new(DriveRegistry::from_drives(
            "n1",
            BTreeMap::from([("fast".to_string(), root.to_path_buf())]),
        ));
        let keys = cl_raft::throwaway_key();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_listener(listener, registry, keys.clone()));
        (addr, keys)
    }

    fn manifest_request() -> Message {
        Message::ManifestRequest {
            volume: VolumeId::new("fast", "v"),
            hash_content: true,
        }
    }

    #[tokio::test]
    async fn an_authenticated_peer_gets_a_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let (addr, keys) = listener(dir.path()).await;
        request_manifest(addr, &VolumeId::new("fast", "v"), false, &keys)
            .await
            .expect("a peer with the key is served");
    }

    #[tokio::test]
    async fn a_peer_with_the_wrong_key_gets_no_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let (addr, _keys) = listener(dir.path()).await;
        let wrong = cl_raft::throwaway_key();
        let err = request_manifest(addr, &VolumeId::new("fast", "v"), false, &wrong)
            .await
            .expect_err("a peer with another key must be refused");
        assert!(matches!(err, DriveError::Transfer { .. }), "{err}");
        // Refusal must not have created the volume either.
        assert!(!dir.path().join("v").exists());
    }

    #[tokio::test]
    async fn a_peer_that_skips_the_handshake_gets_no_ready_and_cannot_write() {
        let dir = tempfile::tempdir().unwrap();
        let (addr, _keys) = listener(dir.path()).await;

        // Speak the framed protocol straight away, as the old unauthenticated
        // listener allowed. The server's handshake hello arrives as unframed
        // bytes, which is not a valid frame, so the connection must end
        // without a `Ready` ever being produced.
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut conn_bytes = Vec::new();
        let raw = bincode::serialize(&manifest_request()).unwrap();
        conn_bytes.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        conn_bytes.extend_from_slice(&raw);
        let raw = bincode::serialize(&Message::WholeFile {
            path: "pwned.txt".into(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime_nanos: 0,
            is_symlink: false,
            link_target: None,
            data: b"x".to_vec(),
        })
        .unwrap();
        conn_bytes.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        conn_bytes.extend_from_slice(&raw);
        let _ = stream.write_all(&conn_bytes).await;

        // Anything the server says must be the handshake nonce, never a
        // framed `Ready`; after the garbage reply it closes.
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(15), stream.read_to_end(&mut got)).await;
        assert!(
            got.len() <= 4 + 32,
            "server sent more than its hello: {got:?}"
        );
        assert!(!dir.path().join("v").exists());
        assert!(!dir.path().join("v").join("pwned.txt").exists());
    }

    #[tokio::test]
    async fn a_node_with_no_key_refuses_every_connection() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(DriveRegistry::from_drives(
            "n1",
            BTreeMap::from([("fast".to_string(), dir.path().to_path_buf())]),
        ));
        let (_tx, keys) = {
            let (tx, rx) = tokio::sync::watch::channel(None);
            (tx, rx)
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_listener(listener, registry, keys));

        let client_keys = cl_raft::throwaway_key();
        assert!(
            request_manifest(addr, &VolumeId::new("fast", "v"), false, &client_keys)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_sender_with_no_key_fails_clearly_before_connecting() {
        let (_tx, keys) = tokio::sync::watch::channel(None);
        let err = request_manifest(
            "127.0.0.1:9".parse().unwrap(),
            &VolumeId::new("fast", "v"),
            false,
            &keys,
        )
        .await
        .unwrap_err();
        assert!(format!("{err}").contains("no cluster key"), "{err}");
    }
}
