mod auth;
mod backup;
mod drive;
mod failover;
mod network;
mod node;
mod proxy;
#[cfg(test)]
mod tests;

use crate::cluster::{ClusterConfig, NetworkKind};
use crate::error::{ConfigError, Result};

impl ClusterConfig {
    /// Structural checks the rest of the daemon relies on.
    pub fn validate(&self) -> Result<()> {
        self.validate_meta()?;
        self.validate_networks()?;
        self.validate_nodes()?;
        self.validate_drives()?;
        self.validate_web()?;
        self.validate_data_dirs()?;
        self.validate_secrets()?;
        self.validate_auth()?;
        self.validate_failover()?;
        self.validate_cloudflare()?;
        self.validate_proxy()?;
        self.validate_backup()?;
        self.logging.validate()?;
        Ok(())
    }

    fn validate_meta(&self) -> Result<()> {
        if self.cluster.name.trim().is_empty() {
            return Err(ConfigError::invalid("cluster.name", "must not be empty"));
        }
        self.validate_cluster_network()
    }

    fn validate_cluster_network(&self) -> Result<()> {
        let bad = |msg: String| Err(ConfigError::invalid("cluster.network", msg));
        let name = &self.cluster.network;
        if name.is_empty() {
            return bad(
                "is required: name the private, unmanaged network that carries cluster traffic"
                    .into(),
            );
        }
        let Some(net) = self.networks.get(name) else {
            return bad(format!("no network named {name}"));
        };
        if net.kind != NetworkKind::Private {
            return bad(format!(
                "must name a private network, {name} is a {} network",
                net.kind
            ));
        }
        if net.managed {
            return bad(format!("the cluster network cannot be managed, {name} is"));
        }
        Ok(())
    }
}
