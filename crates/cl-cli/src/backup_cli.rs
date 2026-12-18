//! The `clouduler backup` commands: destinations, per-drive schedules,
//! manual runs, history, snapshots, and restore. Talk to a running daemon
//! over the node RPC channel, the same way the `stack`/`secret` commands do.

use anyhow::{anyhow, bail, Context, Result};
use cl_config::ClusterConfig;
use cl_raft::state::{
    BackupDestination, BackupDestinationKind, BackupRun, BackupRunOutcome, BackupTrigger,
    DriveBackupTarget, Request,
};
use cl_restic::restic::{ResticRepo, SnapshotInfo};
use cl_restic::secret_names::{credentials_secret_name, password_secret_name};
use cl_secret::{ClusterKey, Sealed};
use uuid::Uuid;

use crate::cli::{
    BackupDestinationAddArgs, BackupDestinationCommand, BackupDestinationKindArg,
    BackupTargetCommand,
};
use cl_daemon::backup_restore;
use cl_daemon::backup_runner::instances_using_drive;
use cl_init::prompt::Prompt;
use cl_raft::client::client_for;
use crate::node_channel::NodeChannel;

pub async fn destination(cfg: &ClusterConfig, command: BackupDestinationCommand) -> Result<()> {
    match command {
        BackupDestinationCommand::Add(args) => add_destination(cfg, *args).await,
        BackupDestinationCommand::List { via } => list_destinations(cfg, via.as_deref()).await,
        BackupDestinationCommand::Remove { id, via } => {
            remove_destination(cfg, &id, via.as_deref()).await
        }
    }
}

/// `backup list`: destinations and targets together.
pub async fn overview(cfg: &ClusterConfig, via: Option<&str>) -> Result<()> {
    println!("destinations:");
    list_destinations(cfg, via).await?;
    println!("\ntargets:");
    list_targets(cfg, via).await
}

pub async fn target(cfg: &ClusterConfig, command: BackupTargetCommand) -> Result<()> {
    match command {
        BackupTargetCommand::Set {
            id,
            drive,
            destination,
            frequency,
            time_of_day,
            keep_last,
            keep_within,
            keep_daily,
            keep_weekly,
            keep_monthly,
            keep_yearly,
            stop_containers,
            enabled,
            via,
        } => {
            set_target(
                cfg,
                TargetSpec {
                    id,
                    drive,
                    destination_id: destination,
                    frequency,
                    time_of_day,
                    keep_last,
                    keep_within,
                    keep_daily,
                    keep_weekly,
                    keep_monthly,
                    keep_yearly,
                    stop_containers,
                    enabled,
                },
                via.as_deref(),
            )
            .await
        }
        BackupTargetCommand::List { via } => list_targets(cfg, via.as_deref()).await,
        BackupTargetCommand::Remove { id, via } => remove_target(cfg, &id, via.as_deref()).await,
    }
}

async fn add_destination(cfg: &ClusterConfig, args: BackupDestinationAddArgs) -> Result<()> {
    let kind = match args.kind {
        BackupDestinationKindArg::NodeLocal => BackupDestinationKind::NodeLocal {
            node: args
                .node
                .ok_or_else(|| anyhow!("--node is required for --kind node-local"))?,
            path: args
                .path
                .ok_or_else(|| anyhow!("--path is required for --kind node-local"))?,
        },
        BackupDestinationKindArg::Ssh => BackupDestinationKind::Ssh {
            host: args
                .host
                .ok_or_else(|| anyhow!("--host is required for --kind ssh"))?,
            port: args.port,
            user: args
                .user
                .ok_or_else(|| anyhow!("--user is required for --kind ssh"))?,
            path: args
                .path
                .ok_or_else(|| anyhow!("--path is required for --kind ssh"))?,
        },
        BackupDestinationKindArg::S3 => BackupDestinationKind::S3 {
            bucket: args
                .bucket
                .ok_or_else(|| anyhow!("--bucket is required for --kind s3"))?,
            endpoint: args
                .endpoint
                .ok_or_else(|| anyhow!("--endpoint is required for --kind s3"))?,
            region: args.region,
            prefix: args.prefix,
        },
    };

    let key = ClusterKey::load(&cfg.secrets.key_file).with_context(|| {
        format!(
            "adding a backup destination needs the cluster key at {}. Run this from a node that holds it",
            cfg.secrets.key_file.display()
        )
    })?;
    let client = client_for(cfg, args.via.as_deref())?;

    let password_secret = password_secret_name(&args.id);
    let password = args.password.unwrap_or_else(generate_password);
    seal_and_submit(&client, &key, &password_secret, password.as_bytes()).await?;

    let credentials_secret = match kind {
        BackupDestinationKind::Ssh { .. } => match args.ssh_key_file {
            Some(path) => {
                let pem =
                    std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
                let name = credentials_secret_name(&args.id);
                seal_and_submit(&client, &key, &name, &pem).await?;
                Some(name)
            }
            None => None,
        },
        BackupDestinationKind::S3 { .. } => {
            match (args.s3_access_key_id, args.s3_secret_access_key) {
                (Some(access_key), Some(secret_key)) => {
                    let name = credentials_secret_name(&args.id);
                    seal_and_submit(
                        &client,
                        &key,
                        &name,
                        format!("{access_key}\n{secret_key}").as_bytes(),
                    )
                    .await?;
                    Some(name)
                }
                _ => None,
            }
        }
        BackupDestinationKind::NodeLocal { .. } => None,
    };

    let response = client
        .submit(Request::PutBackupDestination(BackupDestination {
            id: args.id.clone(),
            name: args.name,
            kind,
            password_secret,
            credentials_secret,
        }))
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("cluster rejected destination {}: {error}", args.id);
    }
    println!("added destination {}", args.id);
    Ok(())
}

async fn seal_and_submit(
    client: &cl_raft::client::Client,
    key: &ClusterKey,
    name: &str,
    plaintext: &[u8],
) -> Result<()> {
    let sealed = Sealed::seal(key, name, plaintext).with_context(|| format!("sealing {name}"))?;
    let response = client
        .submit(Request::PutSecret {
            name: name.to_string(),
            sealed: sealed.blob,
            key_fingerprint: key.fingerprint(),
            owner: None,
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("cluster rejected secret {name}: {error}");
    }
    Ok(())
}

fn generate_password() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

async fn list_destinations(cfg: &ClusterConfig, via: Option<&str>) -> Result<()> {
    let state = client_for(cfg, via)?
        .state()
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if state.restic_destinations.is_empty() {
        println!("no backup destinations");
        return Ok(());
    }
    for (id, d) in &state.restic_destinations {
        let kind = match &d.kind {
            BackupDestinationKind::NodeLocal { node, path } => format!("node-local {node}:{path}"),
            BackupDestinationKind::Ssh {
                host,
                port,
                user,
                path,
            } => format!("ssh {user}@{host}:{port}{path}"),
            BackupDestinationKind::S3 {
                bucket, endpoint, ..
            } => format!("s3 {endpoint}/{bucket}"),
        };
        println!("{id}\t{}\t{kind}", d.name);
    }
    Ok(())
}

async fn remove_destination(cfg: &ClusterConfig, id: &str, via: Option<&str>) -> Result<()> {
    let client = client_for(cfg, via)?;
    let response = client
        .submit(Request::RemoveBackupDestination { id: id.to_string() })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("could not remove destination {id}: {error}");
    }
    println!("removed destination {id}");
    Ok(())
}

/// What `backup target set` asks the cluster to store.
struct TargetSpec {
    id: String,
    drive: String,
    destination_id: String,
    frequency: String,
    time_of_day: Option<String>,
    keep_last: Option<u32>,
    keep_within: Option<String>,
    keep_daily: Option<u32>,
    keep_weekly: Option<u32>,
    keep_monthly: Option<u32>,
    keep_yearly: Option<u32>,
    stop_containers: Option<bool>,
    enabled: bool,
}

async fn set_target(cfg: &ClusterConfig, spec: TargetSpec, via: Option<&str>) -> Result<()> {
    let TargetSpec {
        id,
        drive,
        destination_id,
        frequency,
        time_of_day,
        keep_last,
        keep_within,
        keep_daily,
        keep_weekly,
        keep_monthly,
        keep_yearly,
        stop_containers,
        enabled,
    } = spec;
    let frequency_secs = humantime::parse_duration(&frequency)
        .with_context(|| format!("parsing --frequency {frequency}"))?
        .as_secs();
    let keep_within_secs = keep_within
        .map(|s| {
            humantime::parse_duration(&s).with_context(|| format!("parsing --keep-within {s}"))
        })
        .transpose()?
        .map(|d| d.as_secs());
    if let Some(tod) = &time_of_day {
        let valid = tod
            .split_once(':')
            .and_then(|(h, m)| Some((h.parse::<u32>().ok()?, m.parse::<u32>().ok()?)))
            .is_some_and(|(h, m)| h <= 23 && m <= 59);
        if !valid {
            bail!("--time-of-day must be HH:MM, got {tod}");
        }
    }

    let client = client_for(cfg, via)?;
    let state = client.state().await.map_err(|e| anyhow!("{e}"))?;
    // Preserve an existing target's last_run across a re-`set`, so editing a
    // schedule doesn't reset "when did this last actually run".
    let last_run = state.restic_targets.get(&id).and_then(|t| t.last_run);

    let response = client
        .submit(Request::PutBackupTarget(DriveBackupTarget {
            id: id.clone(),
            drive,
            destination_id,
            enabled,
            frequency_secs,
            time_of_day,
            keep_last,
            keep_within_secs,
            keep_daily,
            keep_weekly,
            keep_monthly,
            keep_yearly,
            stop_containers,
            last_run,
        }))
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("cluster rejected target {id}: {error}");
    }
    println!("set target {id}");
    Ok(())
}

async fn list_targets(cfg: &ClusterConfig, via: Option<&str>) -> Result<()> {
    let state = client_for(cfg, via)?
        .state()
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if state.restic_targets.is_empty() {
        println!("no backup targets");
        return Ok(());
    }
    for (id, t) in &state.restic_targets {
        let enabled = if t.enabled { "enabled" } else { "disabled" };
        let last_run = t
            .last_run
            .map(|s| s.to_string())
            .unwrap_or_else(|| "never".to_string());
        println!(
            "{id}\tdrive={}\tdestination={}\t{enabled}\tevery {}s\tlast_run={last_run}",
            t.drive, t.destination_id, t.frequency_secs
        );
    }
    Ok(())
}

async fn remove_target(cfg: &ClusterConfig, id: &str, via: Option<&str>) -> Result<()> {
    let client = client_for(cfg, via)?;
    let response = client
        .submit(Request::RemoveBackupTarget { id: id.to_string() })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("could not remove target {id}: {error}");
    }
    println!("removed target {id}");
    Ok(())
}

/// Trigger a run immediately, skipping `schedule::is_due`; the per-node runner picks it up.
pub async fn run(cfg: &ClusterConfig, id: &str, via: Option<&str>) -> Result<()> {
    let client = client_for(cfg, via)?;
    let state = client.state().await.map_err(|e| anyhow!("{e}"))?;
    let target = state
        .restic_targets
        .get(id)
        .ok_or_else(|| anyhow!("unknown backup target {id}"))?;
    if state
        .restic_runs
        .values()
        .any(|r| r.target_id == id && matches!(r.outcome, BackupRunOutcome::Running { .. }))
    {
        bail!("a backup is already running for target {id}");
    }

    let run_id = Uuid::new_v4().to_string();
    let response = client
        .submit(Request::RecordBackupRun(BackupRun {
            id: run_id.clone(),
            target_id: id.to_string(),
            drive: target.drive.clone(),
            destination_id: target.destination_id.clone(),
            started_at: unix_now(),
            finished_at: None,
            outcome: BackupRunOutcome::Running { percent: None },
            triggered_by: BackupTrigger::Manual { by: whoami() },
        }))
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("could not start a run for {id}: {error}");
    }
    println!("started run {run_id} for target {id}");
    Ok(())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn whoami() -> String {
    std::env::var("USER").unwrap_or_else(|_| "cli".to_string())
}

pub async fn history(
    cfg: &ClusterConfig,
    target_id: Option<&str>,
    via: Option<&str>,
) -> Result<()> {
    let state = client_for(cfg, via)?
        .state()
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let mut runs: Vec<&BackupRun> = state
        .restic_runs
        .values()
        .filter(|r| target_id.is_none_or(|t| r.target_id == t))
        .collect();
    runs.sort_by_key(|r| std::cmp::Reverse(r.started_at));

    if runs.is_empty() {
        println!("no backup runs");
        return Ok(());
    }
    for run in runs {
        let outcome = match &run.outcome {
            BackupRunOutcome::Running { percent: Some(p) } => {
                format!("running ({:.0}%)", p * 100.0)
            }
            BackupRunOutcome::Running { percent: None } => "running".to_string(),
            BackupRunOutcome::Succeeded {
                snapshot_id,
                bytes,
                warning,
            } => format!(
                "succeeded snapshot={snapshot_id} bytes={bytes}{}",
                warning
                    .as_ref()
                    .map(|w| format!(" warning={w}"))
                    .unwrap_or_default()
            ),
            BackupRunOutcome::Failed { error } => format!("failed: {error}"),
        };
        println!(
            "{}\ttarget={}\tdrive={}\tstarted={}\t{outcome}",
            run.id, run.target_id, run.drive, run.started_at
        );
    }
    Ok(())
}

/// Opens `destination_id`'s restic repository from this node. The returned guards hold the staged
/// credential files; keep them alive while the repo is used.
async fn open_repo(
    cfg: &ClusterConfig,
    destination_id: &str,
    via: Option<&str>,
    what: &str,
) -> Result<(ResticRepo, Vec<cl_daemon::backup_secrets::TempFileGuard>)> {
    let state = client_for(cfg, via)?
        .state_with_secrets()
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let destination = state
        .restic_destinations
        .get(destination_id)
        .ok_or_else(|| anyhow!("unknown backup destination {destination_id}"))?;
    let key = ClusterKey::load(&cfg.secrets.key_file).with_context(|| {
        format!(
            "{what} needs the cluster key at {}. Run this from a node that holds it",
            cfg.secrets.key_file.display()
        )
    })?;
    let cred_dir = std::env::temp_dir()
        .join("clouduler-restic-snapshots")
        .join(destination_id);
    std::fs::create_dir_all(&cred_dir)?;
    cl_daemon::backup_secrets::build_repo(&state, &key, &cred_dir, destination)
        .map_err(|e| anyhow!("opening destination {destination_id}: {e}"))
}

/// Where restic has to run for `destination_id`: a node-local destination can only be read on the node that
/// holds the directory, anything else from any node holding the cluster key.
enum Where {
    Here,
    Remote(String),
}

async fn locate_destination(
    cfg: &ClusterConfig,
    this_node: &str,
    destination_id: &str,
    via: Option<&str>,
) -> Result<Where> {
    let state = client_for(cfg, via)?
        .state()
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let destination = state
        .restic_destinations
        .get(destination_id)
        .ok_or_else(|| anyhow!("unknown backup destination {destination_id}"))?;
    Ok(match &destination.kind {
        BackupDestinationKind::NodeLocal { node, .. } if node != this_node => {
            Where::Remote(node.clone())
        }
        _ => Where::Here,
    })
}

/// Asks `owner`'s daemon to run restic for a node-local destination.
async fn ask_owner(
    cfg: &ClusterConfig,
    owner: &str,
    destination_id: &str,
    action: &str,
    query: &[(&str, &str)],
) -> Result<reqwest::Response> {
    let channel = NodeChannel::open(cfg, Some(owner), None).with_context(|| {
        format!("destination {destination_id} is node-local on {owner}, so {owner} has to run restic")
    })?;
    let pairs: Vec<(&str, &str)> = query.iter().copied().filter(|(_, v)| !v.is_empty()).collect();
    let mut path = format!("/api/restic/internal/destinations/{destination_id}/{action}");
    if !pairs.is_empty() {
        path = format!("{path}?{}", serde_urlencoded::to_string(&pairs)?);
    }
    let resp = channel
        .send(reqwest::Method::GET, &path, None)
        .await
        .with_context(|| format!("destination {destination_id} is node-local on {owner}"))?;
    channel.ensure_success(resp).await
}

/// The snapshots of `destination_id`, read on the node that can read it.
pub async fn snapshots(
    cfg: &ClusterConfig,
    this_node: &str,
    destination_id: &str,
    drive: Option<&str>,
    via: Option<&str>,
) -> Result<()> {
    let list: Vec<SnapshotInfo> =
        match locate_destination(cfg, this_node, destination_id, via).await? {
            Where::Remote(owner) => ask_owner(cfg, &owner, destination_id, "snapshots", &[])
                .await?
                .json()
                .await
                .with_context(|| format!("decoding {owner}'s answer"))?,
            Where::Here => {
                let (repo, guards) =
                    open_repo(cfg, destination_id, via, "listing snapshots").await?;
                tokio::task::spawn_blocking(move || {
                    let list = repo.snapshots();
                    drop(guards);
                    list
                })
                .await
                .map_err(|e| anyhow!("the restic task panicked: {e}"))?
                .map_err(|e| anyhow!("listing snapshots: {e}"))?
            }
        };
    let list: Vec<&SnapshotInfo> = list
        .iter()
        .filter(|s| drive.is_none_or(|d| s.tags.iter().any(|t| t == d)))
        .collect();

    if list.is_empty() {
        match drive {
            Some(d) => println!("no snapshots of drive {d} at {destination_id}"),
            None => println!("no snapshots at {destination_id}"),
        }
        return Ok(());
    }
    println!("ID\tTIME\tDRIVE/TAGS");
    for snap in list {
        println!("{}\t{}\t{}", snap.id, snap.time, snap.tags.join(","));
    }
    Ok(())
}

/// Where in a drive's snapshot to look: `path` is relative to the drive root (so it starts with the volume).
#[derive(Debug, Clone, Copy)]
pub struct SnapshotLocation<'a> {
    pub destination: &'a str,
    pub drive: &'a str,
    pub snapshot: Option<&'a str>,
    pub path: &'a str,
    pub via: Option<&'a str>,
}

/// Lists the files and folders directly inside `loc.path` of a drive's snapshot. Each printed path is relative to
/// the drive root, so it can be passed on as it is to `cat` or a drive restore's `--path`.
pub async fn ls(cfg: &ClusterConfig, this_node: &str, loc: &SnapshotLocation<'_>) -> Result<()> {
    let listing: cl_restic::restore::Listing =
        match locate_destination(cfg, this_node, loc.destination, loc.via).await? {
            Where::Remote(owner) => ask_owner(
                cfg,
                &owner,
                loc.destination,
                "ls",
                &[
                    ("drive", loc.drive),
                    ("snapshot", loc.snapshot.unwrap_or("")),
                    ("path", loc.path),
                ],
            )
            .await?
            .json()
            .await
            .with_context(|| format!("decoding {owner}'s answer"))?,
            Where::Here => {
                let (repo, guards) =
                    open_repo(cfg, loc.destination, loc.via, "browsing a backup").await?;
                let (drive, snapshot, path) = (
                    loc.drive.to_string(),
                    loc.snapshot.map(str::to_string),
                    loc.path.to_string(),
                );
                tokio::task::spawn_blocking(move || {
                    let listing =
                        cl_restic::restore::browse(&repo, &drive, snapshot.as_deref(), &path);
                    drop(guards);
                    listing
                })
                .await
                .map_err(|e| anyhow!("the restic task panicked: {e}"))?
                .map_err(|e| anyhow!(e))?
            }
        };
    println!("snapshot {}", listing.snapshot);
    for e in &listing.entries {
        let size = e.size.map(|s| s.to_string()).unwrap_or_default();
        println!("{}\t{}\t{size}", e.kind, e.path);
    }
    if listing.entries.is_empty() {
        println!("(nothing here, or not a folder)");
    }
    if listing.truncated {
        println!("(more entries not shown)");
    }
    Ok(())
}

/// Prints one small file of a drive's snapshot to stdout; refuses anything over `max_bytes`.
pub async fn cat(
    cfg: &ClusterConfig,
    this_node: &str,
    loc: &SnapshotLocation<'_>,
    max_bytes: u64,
) -> Result<()> {
    use std::io::Write;
    let content: Vec<u8> = match locate_destination(cfg, this_node, loc.destination, loc.via)
        .await?
    {
        Where::Remote(owner) => ask_owner(
            cfg,
            &owner,
            loc.destination,
            "cat",
            &[
                ("drive", loc.drive),
                ("snapshot", loc.snapshot.unwrap_or("")),
                ("path", loc.path),
                ("max_bytes", &max_bytes.to_string()),
            ],
        )
        .await?
        .bytes()
        .await
        .with_context(|| format!("reading {owner}'s answer"))?
        .to_vec(),
        Where::Here => {
            let (repo, guards) =
                open_repo(cfg, loc.destination, loc.via, "reading a backup").await?;
            let (drive, snapshot, path) = (
                loc.drive.to_string(),
                loc.snapshot.map(str::to_string),
                loc.path.to_string(),
            );
            tokio::task::spawn_blocking(move || {
                let content = cl_restic::restore::read(
                    &repo,
                    &drive,
                    snapshot.as_deref(),
                    &path,
                    max_bytes,
                );
                drop(guards);
                content
            })
            .await
            .map_err(|e| anyhow!("the restic task panicked: {e}"))?
            .map_err(|e| anyhow!(e))?
        }
    };
    std::io::stdout().write_all(&content)?;
    Ok(())
}

/// How a drive or volume restore is carried out.
#[derive(Debug, Clone, Copy)]
pub struct RestoreOpts<'a> {
    pub snapshot: Option<&'a str>,
    /// Only these files or folders: relative to the volume for a volume restore, to the drive root for a
    /// drive restore. Empty restores everything.
    pub paths: &'a [String],
    pub yes: bool,
    pub via: Option<&'a str>,
}

fn only_paths(paths: &[String]) -> String {
    if paths.is_empty() {
        String::new()
    } else {
        format!(" (only {})", paths.join(", "))
    }
}

pub async fn restore_drive(
    cfg: &ClusterConfig,
    node: &str,
    drive: &str,
    destination: &str,
    opts: &RestoreOpts<'_>,
) -> Result<()> {
    let RestoreOpts {
        snapshot,
        paths,
        yes,
        via,
    } = *opts;
    let client = client_for(cfg, via)?;
    let state = client.state().await.map_err(|e| anyhow!("{e}"))?;
    let count = instances_using_drive(&state, drive).len();
    if !confirm_restore(
        yes,
        &format!(
            "restore drive {drive}{} from {destination}, stopping {count} instance(s)?",
            only_paths(paths)
        ),
    )? {
        bail!("aborted");
    }
    backup_restore::restore_drive(cfg, node, drive, destination, snapshot, paths, via).await
}

pub async fn restore_volume(
    cfg: &ClusterConfig,
    node: &str,
    volume: &cl_raft::ids::VolumeId,
    destination: &str,
    opts: &RestoreOpts<'_>,
) -> Result<()> {
    let RestoreOpts {
        snapshot,
        paths,
        yes,
        via,
    } = *opts;
    if !confirm_restore(
        yes,
        &format!(
            "restore volume {volume}{} from {destination}?",
            only_paths(paths)
        ),
    )? {
        bail!("aborted");
    }
    backup_restore::restore_volume(cfg, node, volume, destination, snapshot, paths, via).await
}

/// Which service to restore, from where, and how.
#[derive(Debug, Clone, Copy)]
pub struct ServiceRestore<'a> {
    pub stack: &'a str,
    pub service: &'a str,
    pub destination: Option<&'a str>,
    pub snapshot: Option<&'a str>,
    pub yes: bool,
    pub via: Option<&'a str>,
}

pub async fn restore_service(
    cfg: &ClusterConfig,
    node: &str,
    req: &ServiceRestore<'_>,
) -> Result<()> {
    let ServiceRestore {
        stack,
        service,
        destination,
        snapshot,
        yes,
        via,
    } = *req;
    if !confirm_restore(
        yes,
        &format!("restore every volume used by {stack}/{service}?"),
    )? {
        bail!("aborted");
    }
    backup_restore::restore_service(cfg, node, stack, service, destination, snapshot, via).await
}

fn confirm_restore(yes: bool, question: &str) -> Result<bool> {
    let mut prompt = Prompt::new(std::io::stdin().lock(), std::io::stdout(), !yes);
    prompt.say(
        "this stops the affected containers and overwrites their data with the restored snapshot",
    )?;
    prompt.confirm(question, yes)
}
