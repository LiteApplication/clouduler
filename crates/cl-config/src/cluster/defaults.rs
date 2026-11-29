use super::*;
use std::path::PathBuf;
use std::time::Duration;

pub(super) use crate::serde_helpers::default_true as default_true_bool;
pub(super) use crate::serde_helpers::{is_false, is_true};

/// Each default is a distinct fn because `#[serde(default = "path")]` needs a
/// nameable function; a macro keeps the one-line bodies from drowning the file.
macro_rules! default_fns {
    ($($(#[$meta:meta])* $name:ident: $ty:ty = $val:expr;)*) => {
        $(
            $(#[$meta])*
            pub(super) fn $name() -> $ty {
                $val
            }
        )*
    };
}

default_fns! {
    default_terraform_image: String = DEFAULT_TERRAFORM_IMAGE.to_string();
    default_terraform_timeout: Duration = Duration::from_secs(600);
    default_terraform_init_network: String = "bridge".to_string();
    default_image_check_interval: Duration = Duration::from_secs(6 * 60 * 60);
    default_data_dir: PathBuf = PathBuf::from("/var/lib/clouduler");
    default_key_file: PathBuf = PathBuf::from("/etc/clouduler/secrets.key");
    default_node_key_file: PathBuf = PathBuf::from("/etc/clouduler/node.key");
    default_session_ttl: Duration = Duration::from_secs(12 * 3600);
    default_scopes: Vec<String> = vec!["openid".into(), "profile".into(), "email".into()];
    default_admin_claim: String = "groups".to_string();
    default_username_claim: String = "preferred_username".to_string();
    default_shutdown_push_timeout: Duration = Duration::from_secs(15 * 60);
    default_stop_grace: Duration = DEFAULT_STOP_GRACE;
    /// Long enough that the default `fence_timeout` (15s) plus the default
    /// `stop_grace` (30s) still finish before the leader reschedules, which
    /// `fence_margin_warning` requires.
    default_node_timeout: Duration = Duration::from_secs(60);
    default_fence_timeout: Duration = Duration::from_secs(15);
    default_probe_interval: Duration = Duration::from_secs(5);
    default_max_parallel_syncs: usize = 1;
    default_sync_interval: Duration = Duration::from_secs(15 * 60);
    default_pause_escalate_after: Duration = Duration::from_secs(10 * 60);
    default_latency_threshold: Duration = Duration::from_secs(1);
    default_rpc_port: u16 = DEFAULT_RPC_PORT;
    /// Not 443: the reverse proxy owns the standard ports.
    default_web_port: u16 = 8443;
    default_web_backend_port: u16 = DEFAULT_WEB_BACKEND_PORT;
    default_remember_ip_ttl: Duration = Duration::from_secs(30 * 24 * 3600);
    default_proxy_auth_scopes: Vec<String> = vec![
        "openid".into(),
        "profile".into(),
        "email".into(),
        "groups".into(),
    ];
    default_portal_title: String = "Sign in to continue".to_string();
    default_dns_port: u16 = 53;
    default_http_port: u16 = 80;
    default_https_port: u16 = 443;
    default_update_check_interval: Duration = Duration::from_secs(24 * 60 * 60);
    default_backup_branch: String = "main".to_string();
}

pub(super) fn is_default_max_parallel_syncs(n: &usize) -> bool {
    *n == default_max_parallel_syncs()
}

pub(super) fn is_default_pause_escalate_after(d: &Duration) -> bool {
    *d == default_pause_escalate_after()
}

pub(super) fn is_default_latency_threshold(d: &Duration) -> bool {
    *d == default_latency_threshold()
}
