//! Cluster configuration: the single file that describes the network topology,
//! the nodes, and the drives available cluster wide.

/// Generates `as_str` and `Display` for a unit-variant enum from one variant/name
/// table; a macro because the match arms would otherwise be written out twice per
/// enum and drift apart.
macro_rules! str_enum {
    ($vis:vis $ty:ident { $($variant:ident => $s:literal),+ $(,)? }) => {
        impl $ty {
            $vis fn as_str(self) -> &'static str {
                match self {
                    $($ty::$variant => $s,)+
                }
            }
        }

        impl ::std::fmt::Display for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

mod bundle;
mod cluster;
mod error;
pub mod legacy;
mod names;
mod netalloc;
mod serde_helpers;
mod stack;
mod terraform;
mod validate;
mod version;

#[doc(hidden)]
pub use serde_helpers::default_true;
pub use terraform::validate_module;
pub use version::{set_version, version};

pub use bundle::{BundledFile, StackBundle};
pub use cluster::{
    deserialize_cluster_config, managed_gateway, needs_upgrade, qualify, validate_service_logging,
    AuthConfig, CloudflareConfig, ClusterConfig, ClusterMeta, ContainerDns, ContainerNetwork,
    ContainerOpenPort, ContainerView, DnsConfig, DnsProviderKind, DnsPublishMode, DnsZoneConfig,
    Drive, DriveMode, EffectiveLogging, EgressFallback, Failback, FailoverConfig, GitBackupConfig,
    ImageUpdatesConfig, InterfaceAddress, LogDriver, LogShipConfig, LogSinkKind, LoggingConfig,
    LoginBypass, ManagedOpenPort, McpConfig, Network, NetworkKind, Node, NodeAddress, NodeRole,
    OidcConfig, OpenPort, PortalPalette, PrivateAddress, ProxyAuthConfig, ProxyConfig,
    PublicAddress, SecretsConfig, SelfUpdateConfig, SyslogFacility, SyslogProtocol,
    TerraformConfig, WebConfig, DEFAULT_LOG_MAX_FILE, DEFAULT_LOG_MAX_SIZE,
    DEFAULT_PROXY_RETRY_DELAY, DEFAULT_PROXY_RETRY_DURATION, DEFAULT_RPC_PORT, DEFAULT_STOP_GRACE,
    DEFAULT_TERRAFORM_IMAGE, DEFAULT_WEB_BACKEND_PORT, LOG_DRIVERS, MAX_STOP_GRACE,
    MIN_IMAGE_CHECK_INTERVAL,
};
pub use error::{ConfigError, Result};
pub use netalloc::{
    check_interface_name, container_mark, container_table_ids, egress_table_id, fnv1a,
    stable_hasher, subnet_octet, CONTAINER_MARK_BASE, EGRESS_POOL_BASE, EGRESS_TABLE_BASE,
    IFNAME_MAX_BYTES, NAT_POOL_BASE,
};
pub use stack::{
    check_object_name, mute_matches, validate_stack_name, AlertSeverity, AllowedHost, AllowedPorts,
    AllowedTarget, Authenticated, AutoUpdate, AutoUpdateMode, AutoUpdateSetting, BoundPort,
    ByteSize, Command, CompiledSchedule, CorsPolicy, Deploy, DeployMode, DeployRestartPolicy,
    DeviceCount, DeviceMapping, DeviceRequest, DockerSocket, DockerSocketMode, ExposePort,
    GpuRequirement, Headers, Healthcheck, HealthcheckTest, LogRule, LogStream, Middleware,
    ObjectRef, Placement, PortMapping, PortRange, Protocol, ProxyRoute, PublishMode, RedirectRegex,
    Reservations, ResourceSpec, Resources, RestartPolicy, Schedule, Service, ServiceAction,
    ServiceExtensions, ServiceLogging, StackAlerts, StackConfig, StackDefaults, StackFile,
    StackLink, StackNetwork, StackRequirements, StackSecret, StackVolume, TerraformService,
    TfConfigBinding, TfOutputBinding, TfOutputTarget, TfSecretBinding, TmpfsOptions, UpdateConfig,
    VolumeMount, VolumeSeed, VolumeSyncOverride, DEFAULT_JOB_CATCHUP, DEFAULT_JOB_TIMEOUT,
    DEFAULT_SYNC_INTERVAL, MAX_REPLICAS, MIN_VOLUME_SYNC_INTERVAL, NVIDIA_DRIVER, SECRET_DIR,
    SERVED_PREFIX, SERVED_URL_PREFIX,
};
