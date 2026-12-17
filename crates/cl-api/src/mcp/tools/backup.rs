//! Tools for drive backups: browse and read what a snapshot holds, and restore chosen files or folders from it.

use std::fmt::Write;
use std::time::{Duration, Instant};

use cl_raft::ids::VolumeId;
use cl_raft::state::{BackupDestinationKind, RestoreScope, RestoreStatus};
use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;

use super::{api, untrusted, Ctx, ToolResult};
use crate::routes::restic::{open_repo, submit_restore};

const DEFAULT_FILE_BYTES: u64 = 64 * 1024;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_ENTRIES: usize = 500;
const DEFAULT_RESTORE_WAIT: u64 = 120;
const MAX_RESTORE_WAIT: u64 = 600;
const RESTORE_POLL: Duration = Duration::from_secs(2);

#[derive(Deserialize, JsonSchema)]
pub struct ListBackupsArgs {
    /// A backup destination id. Without it the call lists the destinations and which drives back up to them.
    #[serde(default)]
    pub destination: Option<String>,
    /// With `destination`: only the snapshots of this drive.
    #[serde(default)]
    pub drive: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct BrowseBackupArgs {
    /// Backup destination id (see list_backups).
    pub destination: String,
    /// Drive whose backup to browse.
    pub drive: String,
    /// Folder to list, relative to the drive root, so it starts with the volume name (`drive/volume` is the
    /// volume `volume` of `drive`). Default: the drive root, which lists its volumes.
    #[serde(default)]
    pub path: Option<String>,
    /// Snapshot id (or unambiguous prefix). Default `latest`: the newest snapshot of the drive.
    #[serde(default)]
    pub snapshot: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ReadBackupFileArgs {
    /// Backup destination id (see list_backups).
    pub destination: String,
    /// Drive whose backup to read.
    pub drive: String,
    /// File to read, relative to the drive root, so it starts with the volume name.
    pub path: String,
    /// Snapshot id (or unambiguous prefix). Default `latest`.
    #[serde(default)]
    pub snapshot: Option<String>,
    /// Largest file to read in bytes (default 65536, max 1048576). A bigger file is refused, not truncated.
    #[serde(default)]
    pub max_bytes: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct RestoreBackupArgs {
    /// The drive to restore, or the drive of `volume`.
    #[serde(default)]
    pub drive: Option<String>,
    /// With `drive`: restore only this volume of it.
    #[serde(default)]
    pub volume: Option<String>,
    /// Instead of drive/volume: restore every volume this service uses (`stack` with `service`). `paths` is not
    /// supported for a service.
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    /// Backup destination id. Required for a drive or volume; for a service only when its drive backs up to several.
    #[serde(default)]
    pub destination: Option<String>,
    /// Snapshot id (or unambiguous prefix). Default `latest`.
    #[serde(default)]
    pub snapshot: Option<String>,
    /// Restore only these files or folders and leave everything else as it is. Relative to the volume when
    /// `volume` is given, otherwise to the drive root (so they start with the volume name). Find them with
    /// browse_backup. Empty restores the whole drive or volume.
    #[serde(default)]
    pub paths: Vec<String>,
    /// How long to wait for the restore to finish (default 120, max 600). It keeps going afterwards; check list_problems.
    #[serde(default)]
    pub wait_seconds: Option<u64>,
}

fn kind_name(kind: &BackupDestinationKind) -> &'static str {
    match kind {
        BackupDestinationKind::NodeLocal { .. } => "node-local",
        BackupDestinationKind::Ssh { .. } => "ssh",
        BackupDestinationKind::S3 { .. } => "s3",
    }
}

pub(super) async fn list_backups(ctx: &Ctx, args: ListBackupsArgs) -> ToolResult {
    let Some(destination) = args.destination else {
        let state = ctx.state.cluster.snapshot().await;
        let mut out = String::from("Destinations:\n");
        for d in state.restic_destinations.values() {
            let _ = writeln!(out, "  {}  kind={}", d.id, kind_name(&d.kind));
        }
        if state.restic_destinations.is_empty() {
            out.push_str("  none configured\n");
        }
        out.push_str("Targets (drive -> destination):\n");
        for t in state.restic_targets.values() {
            let _ = writeln!(
                out,
                "  {}  drive={}  destination={}",
                t.id, t.drive, t.destination_id
            );
        }
        return Ok(out);
    };
    let (repo, guards) = open_repo(&ctx.state, &destination).await.map_err(api)?;
    let list = tokio::task::spawn_blocking(move || {
        let list = repo.snapshots();
        drop(guards);
        list
    })
    .await
    .map_err(|e| format!("the restic task panicked: {e}"))?
    .map_err(|e| format!("listing snapshots: {e}"))?;
    let mut out = String::new();
    for snap in list
        .iter()
        .filter(|s| args.drive.as_ref().is_none_or(|d| s.tags.contains(d)))
    {
        let _ = writeln!(
            out,
            "{}  {}  drive={}",
            snap.id,
            snap.time,
            snap.tags.join(",")
        );
    }
    if out.is_empty() {
        out.push_str("no snapshots");
    }
    Ok(out)
}

pub(super) async fn browse_backup(ctx: &Ctx, args: BrowseBackupArgs) -> ToolResult {
    let (repo, guards) = open_repo(&ctx.state, &args.destination)
        .await
        .map_err(api)?;
    let path = args.path.unwrap_or_default();
    let (id, entries, truncated) = tokio::task::spawn_blocking(move || -> Result<_, String> {
        let (id, absolute) = cl_restic::restore::locate_in_snapshot(
            &repo,
            &args.drive,
            args.snapshot.as_deref(),
            &path,
        )?;
        let (entries, truncated) = repo
            .list_dir(&id, &absolute, MAX_ENTRIES)
            .map_err(|e| format!("listing {path:?}: {e}"))?;
        drop(guards);
        Ok((id, entries, truncated))
    })
    .await
    .map_err(|e| format!("the restic task panicked: {e}"))??;
    let mut body = String::new();
    for e in &entries {
        let size = e.size.map(|s| format!("  {s} bytes")).unwrap_or_default();
        let _ = writeln!(body, "{}  {}{size}", e.kind, e.name);
    }
    if entries.is_empty() {
        body.push_str("(empty, or not a folder)\n");
    }
    if truncated {
        let _ = writeln!(
            body,
            "(more than {MAX_ENTRIES} entries; the rest are not shown)"
        );
    }
    Ok(format!(
        "snapshot {id}\n{}",
        untrusted("names of files in a backup", body.trim_end())
    ))
}

pub(super) async fn read_backup_file(ctx: &Ctx, args: ReadBackupFileArgs) -> ToolResult {
    let max = args
        .max_bytes
        .unwrap_or(DEFAULT_FILE_BYTES)
        .clamp(1, MAX_FILE_BYTES);
    let (repo, guards) = open_repo(&ctx.state, &args.destination)
        .await
        .map_err(api)?;
    let path = args.path;
    let shown = path.clone();
    let (id, content) = tokio::task::spawn_blocking(move || -> Result<_, String> {
        let (id, absolute) = cl_restic::restore::locate_in_snapshot(
            &repo,
            &args.drive,
            args.snapshot.as_deref(),
            &path,
        )?;
        let content = repo
            .read_file(&id, &absolute, max)
            .map_err(|e| format!("reading {path:?}: {e}"))?;
        drop(guards);
        Ok((id, content))
    })
    .await
    .map_err(|e| format!("the restic task panicked: {e}"))??;
    match String::from_utf8(content) {
        Ok(text) => Ok(format!(
            "snapshot {id}, {} bytes\n{}",
            text.len(),
            untrusted(&format!("content of {shown} in a backup"), &text)
        )),
        Err(e) => Ok(format!(
            "snapshot {id}: {shown} is binary ({} bytes); not shown",
            e.as_bytes().len()
        )),
    }
}

pub(super) async fn restore_backup(ctx: &Ctx, args: RestoreBackupArgs) -> ToolResult {
    let scope =
        match (args.drive, args.volume, args.stack, args.service) {
            (Some(drive), Some(volume), None, None) => RestoreScope::Volume {
                volume: VolumeId::new(drive, volume),
            },
            (Some(drive), None, None, None) => RestoreScope::Drive { drive },
            (None, None, Some(stack), Some(service)) => RestoreScope::Service { stack, service },
            _ => return Err(
                "name what to restore: `drive`, `drive` with `volume`, or `stack` with `service`"
                    .into(),
            ),
        };
    if !matches!(scope, RestoreScope::Service { .. }) && args.destination.is_none() {
        return Err("a drive or volume restore needs `destination` (see list_backups)".into());
    }
    let wait = Duration::from_secs(
        args.wait_seconds
            .unwrap_or(DEFAULT_RESTORE_WAIT)
            .min(MAX_RESTORE_WAIT),
    );
    let id = submit_restore(
        &ctx.state,
        scope,
        args.destination,
        args.snapshot,
        args.paths,
        format!("mcp {}", ctx.owner),
    )
    .await
    .map_err(api)?
    .0;

    let started = Instant::now();
    loop {
        let state = ctx.state.cluster.snapshot().await;
        let status = state.restore_requests.get(&id).map(|r| r.status.clone());
        match status {
            Some(RestoreStatus::Succeeded) => return Ok(format!("restore {id} succeeded")),
            Some(RestoreStatus::Failed { error }) => {
                return Err(format!("restore {id} failed: {error}"))
            }
            None => return Err(format!("restore {id} disappeared from the cluster state")),
            Some(pending_or_running) => {
                if started.elapsed() >= wait {
                    let phase = if matches!(pending_or_running, RestoreStatus::Running) {
                        "is running"
                    } else {
                        "is waiting for the node that can carry it out"
                    };
                    return Ok(format!(
                        "restore {id} {phase}; it was still going after {}s. Check list_problems later for a failure.",
                        wait.as_secs()
                    ));
                }
            }
        }
        tokio::time::sleep(RESTORE_POLL).await;
    }
}
