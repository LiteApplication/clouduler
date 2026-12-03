use crate::cluster::ClusterConfig;
use crate::error::{ConfigError, Result};

impl ClusterConfig {
    pub(super) fn validate_backup(&self) -> Result<()> {
        let Some(b) = &self.backup else {
            return Ok(());
        };
        if b.repo_url.trim().is_empty() {
            return Err(ConfigError::invalid("backup.repo_url", "must not be empty"));
        }
        if b.repo_url.starts_with("http://") || b.repo_url.starts_with("https://") {
            return Err(ConfigError::invalid(
                "backup.repo_url",
                "only ssh urls are supported (e.g. git@host:org/repo.git), not http(s)",
            ));
        }
        if b.branch.trim().is_empty() {
            return Err(ConfigError::invalid("backup.branch", "must not be empty"));
        }
        if !b.age_recipient.starts_with("age1") {
            return Err(ConfigError::invalid(
                "backup.age_recipient",
                "must be an age X25519 recipient, starting with age1",
            ));
        }
        if b.require_signed_commits && !has_signer_key(&b.allowed_signers) {
            return Err(ConfigError::invalid(
                "backup.allowed_signers",
                "must hold at least one ssh public key or armored PGP public key when require_signed_commits is on",
            ));
        }
        Ok(())
    }
}

/// A cheap shape check (the pull parses the keys properly): some non-comment line that looks like
/// an ssh key or opens a PGP block.
fn has_signer_key(text: &str) -> bool {
    text.lines().map(str::trim).any(|l| {
        l.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            || (!l.is_empty()
                && !l.starts_with('#')
                && l.split_whitespace().any(|t| {
                    t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.starts_with("sk-")
                }))
    })
}
