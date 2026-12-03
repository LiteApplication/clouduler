//! Encryption for the secrets held in the cluster database.
//!
//! Secrets are sealed before they enter the database, so the replicated state,
//! its snapshots and any backup of them are safe to copy around. The key stays
//! out of the database entirely: it lives in a file on at least one node, and a
//! node without it replicates sealed secrets happily but cannot open them.
//!
//! XChaCha20-Poly1305 with a fresh random nonce per seal. The nonce is 24 bytes,
//! large enough that random generation needs no counter and no coordination
//! between nodes, which matters because any node may seal a secret.

mod error;
pub mod internal_auth;
mod key;
mod keyfile;
mod keypair;
mod seal;
pub mod stream_auth;
mod wrap;

pub use error::{Result, SecretError};

/// Tighten an existing key file (cluster key or node keypair) to owner-only,
/// returning whether its mode changed. See `keyfile::tighten`.
pub fn tighten_key_file(path: &std::path::Path) -> Result<bool> {
    keyfile::tighten(path)
}
pub use key::{ClusterKey, KEY_BYTES};
pub use keypair::{NodeKeypair, PUBLIC_KEY_BYTES};
pub use seal::{Sealed, NONCE_BYTES};
pub use wrap::WrappedKey;
