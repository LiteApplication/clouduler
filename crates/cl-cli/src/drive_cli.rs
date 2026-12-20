//! `clouduler drive recover`: take a failed or paused drive back on the node that holds it,
//! mirroring the web ui's recover action.

use anyhow::{anyhow, bail, Context, Result};
use cl_api::drive_recovery::RecoverOutcome;
use cl_config::ClusterConfig;
use cl_raft::client::client_for;
use cl_raft::state::{DriveOverride, Request};

use crate::node_channel::NodeChannel;

/// Asks `node`'s drive health watcher to verify `drive` and mark it healthy. With `force`, a
/// failed verification (or an unreachable node) is overridden: the operator's "forced healthy"
/// verdict is recorded in the cluster, which wins over the watcher until it is cleared.
pub async fn recover(
    cfg: &ClusterConfig,
    drive: &str,
    node: &str,
    force: bool,
    via: Option<&str>,
) -> Result<()> {
    if !cfg.drives.contains_key(drive) {
        bail!("no drive named {drive} in the config");
    }
    let target = cfg
        .node(node)
        .ok_or_else(|| anyhow!("no node named {node} in the config"))?;
    if !target.drives.contains_key(drive) {
        bail!("node {node} does not implement drive {drive}");
    }

    let why = match ask_node(cfg, drive, node).await {
        Ok(outcome) if outcome.recovered => {
            println!("{drive} on {node} is healthy again");
            return Ok(());
        }
        Ok(outcome) => outcome
            .reason
            .unwrap_or_else(|| "verification failed".to_string()),
        Err(e) => format!("{e:#}"),
    };
    if !force {
        bail!("{drive} on {node} was not recovered: {why} (use --force to override)");
    }

    eprintln!("verification did not pass ({why}), forcing the drive healthy");
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let response = client_for(cfg, via)?
        .submit(Request::SetDriveOverride {
            node: node.to_string(),
            drive: drive.to_string(),
            mode: Some(DriveOverride::ForceHealthy),
            since,
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("cluster rejected the change: {error}");
    }
    println!("{drive} on {node} is forced healthy");
    Ok(())
}

/// The recover request goes straight to the node holding the drive: only its daemon runs the watcher.
async fn ask_node(cfg: &ClusterConfig, drive: &str, node: &str) -> Result<RecoverOutcome> {
    let channel = NodeChannel::open(cfg, Some(node), Some(std::time::Duration::from_secs(120)))?;
    let path = format!("/api/nodes/internal/{node}/drives/{drive}/recover");
    let resp = channel.send(reqwest::Method::POST, &path, None).await?;
    channel
        .ensure_success(resp)
        .await?
        .json()
        .await
        .with_context(|| format!("decoding {node}'s answer"))
}
