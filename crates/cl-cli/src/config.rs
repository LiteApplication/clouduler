//! The `clouduler config` commands.

use anyhow::{anyhow, bail, Context, Result};
use cl_config::ClusterConfig;
use cl_raft::state::Request;
use tracing::debug;

use cl_raft::client::client_for;

/// Push the on-disk config into raft. `cfg` is already read and validated by the
/// caller (`ClusterConfig::load` in `main`).
pub async fn reload(cfg: &ClusterConfig, via: Option<&str>) -> Result<()> {
    let yaml = serde_yaml::to_string(cfg).context("re-encoding the config")?;
    let client = client_for(cfg, via)?;

    let stored = client
        .state()
        .await
        .map_err(|e| anyhow!("{e}"))?
        .cluster_config;
    if let Some(current) = stored
        .as_ref()
        .and_then(|c| ClusterConfig::parse(&c.yaml).ok())
    {
        if current.moves_cluster_network(cfg) {
            bail!("change the cluster network from the web UI, which first checks that every node reaches the others on it");
        }
    }
    let expect_generation = stored.map(|c| c.generation).unwrap_or(0);

    debug!(
        expect_generation,
        bytes = yaml.len(),
        "submitting PutClusterConfig"
    );
    let response = client
        .submit(Request::PutClusterConfig {
            yaml,
            expect_generation,
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("cluster rejected the config: {error}");
    }

    println!(
        "reloaded config into the cluster, generation {}",
        expect_generation + 1
    );
    Ok(())
}
