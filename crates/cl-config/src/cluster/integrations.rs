use super::*;
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const DEFAULT_TERRAFORM_IMAGE: &str = "ghcr.io/opentofu/opentofu:1.10";

/// How clouduler runs the OpenTofu modules stored with stacks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct TerraformConfig {
    /// The OpenTofu image used for init, plan and apply.
    #[serde(default = "default_terraform_image")]
    pub image: String,
    /// Wall-clock limit for one run.
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    #[serde(with = "humantime_serde", default = "default_terraform_timeout")]
    pub timeout: Duration,
    /// Docker network the `tofu init` container (provider downloads) runs on.
    #[serde(default = "default_terraform_init_network")]
    pub init_network: String,
}

impl Default for TerraformConfig {
    fn default() -> Self {
        Self {
            image: default_terraform_image(),
            timeout: default_terraform_timeout(),
            init_network: default_terraform_init_network(),
        }
    }
}

/// How often the leader checks registries for newer image digests.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct ImageUpdatesConfig {
    /// Time between checks, raised to `MIN_IMAGE_CHECK_INTERVAL` if lower.
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    #[serde(with = "humantime_serde", default = "default_image_check_interval")]
    pub check_interval: Duration,
}

/// The shortest effective `updates.check_interval`.
pub const MIN_IMAGE_CHECK_INTERVAL: Duration = Duration::from_secs(10 * 60);

impl Default for ImageUpdatesConfig {
    fn default() -> Self {
        Self {
            check_interval: default_image_check_interval(),
        }
    }
}

impl ImageUpdatesConfig {
    /// `check_interval`, raised to the minimum.
    pub fn effective_interval(&self) -> Duration {
        self.check_interval.max(MIN_IMAGE_CHECK_INTERVAL)
    }
}

/// Whether AI clients may connect over MCP.
/// Whether AI clients may connect over MCP.
///
/// Off by default; every grant still needs an admin or viewer approval.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// Where the cluster downloads its own prebuilt binary to roll out updates.
/// A GitHub api token (private repo / rate limits) lives sealed in the cluster
/// secrets, not here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct SelfUpdateConfig {
    /// Either a repo url (`https://github.com/OWNER/REPO`), which tracks
    /// that repo's latest release, or a specific release's url
    /// (`https://github.com/OWNER/REPO/releases/tag/TAG`), which pins it.
    pub release_url: String,
    /// Whether the leader periodically looks up the latest release.
    #[serde(default = "default_true_bool")]
    pub check_updates: bool,
    /// How often that lookup runs.
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    #[serde(with = "humantime_serde", default = "default_update_check_interval")]
    pub check_interval: Duration,
    /// Track every push to master (pre-releases, unoptimised debug builds) instead of the latest
    /// stable release, and list pre-releases as rollback targets. Discouraged.
    #[serde(default)]
    pub prereleases: bool,
    /// Minisign public key (the base64 line of `minisign.pub`) that release manifests must be
    /// signed with. Unset or empty uses the key built into the binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_public_key: Option<String>,
    /// Like `release_public_key`, for pre-releases (CI builds of master), which are signed with a
    /// separate key. Only used when `prereleases` is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerelease_public_key: Option<String>,
    /// Insecure. Accept a release whose signature is missing or invalid (or that has no
    /// manifest): the failure is logged and shown in the ui instead of refusing the update.
    #[serde(default)]
    pub allow_unsigned: bool,
}

/// Where and how the cluster mirrors its state into git.
///
/// clouduler generates its own ssh keypair; the admin adds its public half as
/// a deploy key (`GET /api/git-backup/status`). Secrets are re-encrypted for
/// `age_recipient`, so the private key can live outside the cluster.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct GitBackupConfig {
    /// SSH url, e.g. `git@github.com:org/repo.git`. Only ssh push (deploy
    /// key) auth is implemented, so http(s) urls are rejected.
    pub repo_url: String,
    /// An `age1...` X25519 recipient public key. The matching private key is
    /// never given to clouduler.
    pub age_recipient: String,
    #[serde(default = "default_backup_branch")]
    pub branch: String,
    /// When true, a pull applies nothing unless every new commit between the last applied commit
    /// and the branch tip is signed by a key in `allowed_signers`. Off by default: then anyone with
    /// write access to the repository can change what the cluster runs. The cluster signs its own
    /// exports with its deploy key and trusts that key automatically.
    #[serde(default)]
    pub require_signed_commits: bool,
    /// The public keys whose commit signatures are accepted, pasted as text: one ssh public key per
    /// line (git `gpg.format=ssh`) and/or armored OpenPGP public key blocks.
    #[serde(default)]
    pub allowed_signers: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct CloudflareConfig {
    /// Zones clouduler may write records into. The api token is a sealed cluster
    /// secret (set from the web ui), not stored here.
    pub zones: Vec<String>,
}

/// DNS zones served by a provider other than Cloudflare. Cloudflare zones stay under `cloudflare`, so existing
/// configs read as before; both lists feed the same record publishing and certificate issuance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    pub zones: Vec<DnsZoneConfig>,
}

/// One zone and how to reach its provider. The secret (API token, TSIG key) is a sealed cluster secret set from the
/// web ui, never stored here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct DnsZoneConfig {
    pub name: String,
    pub provider: DnsProviderKind,
    /// `rfc2136`: the zone's primary, `host` or `host:port` (default port 53).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// `rfc2136`: the TSIG key name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_name: Option<String>,
    /// `rfc2136`: `hmac-sha256` (default), `hmac-sha384` or `hmac-sha512`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// `webhook`: the endpoint. `desec`: the API base url when it is not desec.io.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum DnsProviderKind {
    Desec,
    Rfc2136,
    Webhook,
}

impl ClusterConfig {
    /// Every zone clouduler publishes into: Cloudflare's, then the other providers'.
    pub fn dns_zone_names(&self) -> Vec<String> {
        let cloudflare = self.cloudflare.iter().flat_map(|c| c.zones.iter().cloned());
        let others = self
            .dns
            .iter()
            .flat_map(|d| d.zones.iter().map(|z| z.name.clone()));
        cloudflare.chain(others).collect()
    }
}

impl DnsProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DnsProviderKind::Desec => "desec",
            DnsProviderKind::Rfc2136 => "rfc2136",
            DnsProviderKind::Webhook => "webhook",
        }
    }
}
