mod auth;
mod defaults;
mod drive;
mod failover;
mod integrations;
mod logging;
mod network;
mod node;
mod proxy;
#[cfg(test)]
mod tests;

pub use auth::*;
use defaults::*;
pub use drive::*;
pub use failover::*;
pub use integrations::*;
pub use logging::*;
pub use network::*;
pub use node::*;
pub use proxy::*;

use crate::error::{ConfigError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Default port for the node to node RPC channel (raft, drive sync, proxy backhaul).
pub const DEFAULT_RPC_PORT: u16 = 7373;

/// Root of the cluster config file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub cluster: ClusterMeta,
    pub networks: BTreeMap<String, Network>,
    #[serde(default)]
    pub drives: BTreeMap<String, Drive>,
    pub nodes: BTreeMap<String, Node>,
    pub web: WebConfig,
    /// Cluster wide default for where nodes keep their data. Individual nodes
    /// can override it.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub failover: FailoverConfig,
    #[serde(default)]
    pub secrets: SecretsConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare: Option<CloudflareConfig>,
    /// Zones served by other DNS providers (deSEC, RFC 2136, webhook).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub proxy: ProxyConfig,
    /// Git-based cluster self-update. Write-once through the web ui.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_update: Option<SelfUpdateConfig>,
    /// Mirrors cluster.yaml, stacks, configs and secrets into an admin-owned git repo.
    /// Absent means off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<GitBackupConfig>,
    /// The MCP endpoint and the OAuth server that fronts it.
    #[serde(default)]
    pub mcp: McpConfig,
    /// Registry checks for container image updates.
    #[serde(default)]
    pub updates: ImageUpdatesConfig,
    /// Per-service OpenTofu modules. Absent means the feature is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terraform: Option<TerraformConfig>,
    /// Container log retention and shipping.
    #[serde(default)]
    pub logging: LoggingConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct ClusterMeta {
    pub name: String,
    /// The private, not managed network that carries cluster traffic: raft,
    /// drive sync and the container overlay. Every node has an address on it.
    #[serde(default)]
    pub network: String,
}

impl ClusterConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&raw).map_err(|e| match e {
            ConfigError::Parse { source, .. } => ConfigError::Parse {
                path: path.to_path_buf(),
                source,
            },
            other => other,
        })
    }

    /// [`parse`](Self::parse) memoised on the exact yaml text, so loops that re-read the
    /// replicated config every tick share one parse until it actually changes.
    pub fn parse_shared(raw: &str) -> Result<std::sync::Arc<Self>> {
        use std::sync::{Arc, Mutex};
        /// A handful covers the live config plus the odd stale one still being read.
        const SLOTS: usize = 4;
        static CACHE: Mutex<Vec<(String, Arc<ClusterConfig>)>> = Mutex::new(Vec::new());

        {
            let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, cfg)) = cache.iter().find(|(yaml, _)| yaml == raw) {
                return Ok(cfg.clone());
            }
        }
        let cfg = Arc::new(Self::parse(raw)?);
        let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= SLOTS {
            cache.remove(0);
        }
        cache.push((raw.to_owned(), cfg.clone()));
        Ok(cfg)
    }

    /// Whether applying `next` over this config moves cluster traffic: another
    /// network is selected and some node's address changes with it. A rename of the
    /// cluster network keeps the addresses and does not count.
    pub fn moves_cluster_network(&self, next: &ClusterConfig) -> bool {
        self.cluster.network != next.cluster.network
            && next.nodes.iter().any(|(name, node)| {
                self.nodes
                    .get(name)
                    .is_some_and(|old| self.rpc_addr(old) != next.rpc_addr(node))
            })
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let parse_error = |source| ConfigError::Parse {
            path: PathBuf::from("<config>"),
            source,
        };
        let doc: serde_yaml::Value = serde_yaml::from_str(raw).map_err(parse_error)?;
        let current = upgraded(doc.clone());
        // Only a rewritten document is decoded from the tree, so errors keep their line numbers.
        let cfg: ClusterConfig = if current == doc {
            serde_yaml::from_str(raw)
        } else {
            serde_yaml::from_value(current)
        }
        .map_err(parse_error)?;
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Deserializes a config that did not go through [`ClusterConfig::parse`] (an API
/// body), upgrading the form an earlier release wrote. Does not validate.
pub fn deserialize_cluster_config<'de, D>(
    deserializer: D,
) -> std::result::Result<ClusterConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let doc = serde_yaml::Value::deserialize(deserializer)?;
    serde_yaml::from_value(upgraded(doc)).map_err(serde::de::Error::custom)
}

/// Whether `raw` is in a form an earlier release wrote and this build rewrites on reading.
pub fn needs_upgrade(raw: &str) -> bool {
    serde_yaml::from_str::<serde_yaml::Value>(raw).is_ok_and(|doc| upgraded(doc.clone()) != doc)
}

/// The config document with what earlier releases wrote rewritten to today's form.
fn upgraded(mut doc: serde_yaml::Value) -> serde_yaml::Value {
    crate::legacy_cleanup!(through = "0.33", {
        upgrade_internal_network(&mut doc);
    });
    crate::legacy_cleanup!(through = "0.35", {
        upgrade_wireguard_networks(&mut doc);
    });
    doc
}

/// Up to 0.34 a `type: wireguard` network was an egress network whose tunnel
/// clouduler brought up itself. It becomes a plain egress one: its bridge and
/// kill-switch stay, so nothing leaves until the interface exists again.
fn upgrade_wireguard_networks(doc: &mut serde_yaml::Value) {
    use serde_yaml::Value;

    let Some(networks) = doc.get_mut("networks").and_then(Value::as_mapping_mut) else {
        return;
    };
    for (_, network) in networks.iter_mut() {
        if let Some(kind) = network.get_mut("type") {
            if kind.as_str() == Some("wireguard") {
                *kind = "egress".into();
            }
        }
    }
}

/// Up to 0.32 the cluster network had its own `type: internal`. Turns it into a
/// private network named by `cluster.network`. With several of them none is
/// named, so validation asks for the choice.
fn upgrade_internal_network(doc: &mut serde_yaml::Value) {
    use serde_yaml::Value;

    let Some(networks) = doc.get_mut("networks").and_then(Value::as_mapping_mut) else {
        return;
    };
    let mut upgraded = Vec::new();
    for (name, network) in networks.iter_mut() {
        if let Some(kind) = network.get_mut("type") {
            if kind.as_str() == Some("internal") {
                *kind = "private".into();
                upgraded.push(name.clone());
            }
        }
    }
    let [name] = upgraded.as_slice() else {
        return;
    };
    if let Some(cluster) = doc.get_mut("cluster").and_then(Value::as_mapping_mut) {
        if !cluster.contains_key("network") {
            cluster.insert("network".into(), name.clone());
        }
    }
}
