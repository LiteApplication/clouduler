//! Errors from driving the host's `iptables` binaries.

pub type Result<T> = std::result::Result<T, FirewallError>;

#[derive(Debug, thiserror::Error)]
pub enum FirewallError {
    #[error("io error on {context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}
