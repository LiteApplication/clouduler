//! Container lifecycle: create, start, stop, remove, inspect, list.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use bollard::models::{
    ContainerCreateBody, ContainerState as BollardContainerState, ContainerStateStatusEnum,
    ContainerSummary, DeviceMapping as BollardDeviceMapping, DeviceRequest as BollardDeviceRequest,
    EndpointIpamConfig, EndpointSettings, HealthConfig as BollardHealthConfig, HealthStatusEnum,
    HostConfig, HostConfigLogConfig, NetworkingConfig, PortBinding,
    RestartPolicy as BollardRestartPolicy, RestartPolicyNameEnum,
};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, DownloadFromContainerOptionsBuilder,
    ListContainersOptionsBuilder, RemoveContainerOptionsBuilder, RestartContainerOptionsBuilder,
    StopContainerOptionsBuilder, WaitContainerOptionsBuilder,
};
use futures::StreamExt;

use crate::client::Docker;
use crate::error::{classify, DockerError, Result};

pub const LABEL_STACK: &str = "clouduler.stack";
pub const LABEL_SERVICE: &str = "clouduler.service";
pub const LABEL_INSTANCE: &str = "clouduler.instance";
pub const LABEL_MANAGED: &str = "clouduler.managed";
/// Marks a one-off OpenTofu helper container with the id of its run. Such containers carry no
/// `LABEL_MANAGED`, so the reconciler never touches them.
pub const LABEL_TERRAFORM_RUN: &str = "clouduler.terraform-run";
/// The value clouduler writes for `LABEL_MANAGED`. Presence and value both matter:
/// this is how clouduler tells its own containers apart from the user's.
pub const MANAGED_VALUE: &str = "true";

#[derive(Debug, Clone)]
pub struct BindMount {
    pub host_path: String,
    pub container_path: String,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct TmpfsMount {
    pub container_path: String,
    /// Maximum size in bytes. `None` leaves docker's own default (half of the
    /// host's RAM) in effect.
    pub size_bytes: Option<i64>,
    /// Permission bits of the mount's root (`mode=` option, written in octal).
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub read_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortProtocol {
    Tcp,
    Udp,
}

str_enum!(PortProtocol { Tcp => "tcp", Udp => "udp" });

/// A published port. Leave `host_port` unset to let docker pick an ephemeral port.
#[derive(Debug, Clone)]
pub struct PortMapping {
    pub container_port: u16,
    pub protocol: PortProtocol,
    pub host_port: Option<u16>,
    pub host_ip: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RestartPolicy {
    #[default]
    No,
    Always,
    UnlessStopped,
    OnFailure {
        max_retries: i64,
    },
}

#[derive(Debug, Clone, Default)]
pub struct ResourceLimits {
    pub memory_bytes: Option<i64>,
    pub nano_cpus: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceMount {
    pub host_path: String,
    pub container_path: String,
    /// Any of `r`, `w`, `m`.
    pub permissions: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuRequest {
    pub driver: String,
    /// -1 for all devices. Ignored by docker when `device_ids` is set.
    pub count: i64,
    pub device_ids: Vec<String>,
    /// An OR list of AND lists, as the docker api takes it.
    pub capabilities: Vec<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct Healthcheck {
    pub test: Vec<String>,
    pub interval: Option<Duration>,
    pub timeout: Option<Duration>,
    pub retries: Option<i64>,
    pub start_period: Option<Duration>,
}

/// The docker log driver and options a container is created with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSpec {
    pub driver: String,
    pub options: std::collections::BTreeMap<String, String>,
}

impl LogSpec {
    /// `json-file` capped at 10 MB by 3 files, for helper containers that no
    /// cluster setting reaches.
    pub fn capped() -> Self {
        Self {
            driver: "json-file".to_string(),
            options: [("max-size", "10m"), ("max-file", "3")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }
}

/// Everything needed to create a clouduler-managed container. The
/// stack/service/instance fields are ownership labels and build the name.
#[derive(Debug, Clone, Default)]
pub struct ContainerSpec {
    pub name: String,
    pub image: String,
    pub stack: String,
    pub service: String,
    pub instance: String,
    /// Overrides the container's hostname. `None` leaves docker's own default
    /// (the short container id) in effect.
    pub hostname: Option<String>,
    /// `user`, `user:group`, `uid` or `uid:gid`. `None` leaves the image's
    /// own default (usually root) in effect.
    pub user: Option<String>,
    pub env: Vec<(String, String)>,
    pub command: Option<Vec<String>>,
    /// Replaces the image's entrypoint. `None` keeps the image's own.
    pub entrypoint: Option<Vec<String>>,
    /// Replaces the image's working directory. `None` keeps the image's own.
    pub working_dir: Option<String>,
    /// Linux capabilities to add to, and drop from, docker's default set.
    pub cap_add: Vec<String>,
    pub cap_drop: Vec<String>,
    /// Namespaced kernel parameters to set inside the container.
    pub sysctls: std::collections::BTreeMap<String, String>,
    pub labels: HashMap<String, String>,
    pub mounts: Vec<BindMount>,
    /// Drive volumes to fill from the image before the container is created.
    pub seeds: Vec<crate::seed::VolumeSeed>,
    /// Drive volume roots whose owner or mode is set before each start.
    pub ownership: Vec<crate::ownership::VolumeOwnership>,
    pub tmpfs: Vec<TmpfsMount>,
    /// Makes the container's root filesystem read-only.
    pub read_only: bool,
    pub ports: Vec<PortMapping>,
    pub network: Option<String>,
    /// Fixed address on `network`. Allocated cluster wide and replicated, so every
    /// node can name it without asking the node running the container.
    pub ip: Option<Ipv4Addr>,
    /// Resolvers for `/etc/resolv.conf`. The internal resolver goes first so
    /// `service.stack` resolves; it forwards the rest upstream.
    pub dns: Vec<IpAddr>,
    /// Search domains, so a bare `service.stack` resolves under the internal zone.
    pub dns_search: Vec<String>,
    pub dns_options: Vec<String>,
    /// Extra `/etc/hosts` entries as `name:address`, e.g.
    /// `host.docker.internal:10.244.3.1`.
    pub extra_hosts: Vec<String>,
    pub restart_policy: RestartPolicy,
    pub resources: ResourceLimits,
    pub devices: Vec<DeviceMount>,
    pub gpu_requests: Vec<GpuRequest>,
    pub healthcheck: Option<Healthcheck>,
    /// Signal sent on a graceful stop. `None` leaves the image's own
    /// `STOPSIGNAL` (usually `SIGTERM`) in effect.
    pub stop_signal: Option<String>,
    /// Docker network for a second attachment backing an egress-kind cluster
    /// network (usually a VPN interface), attached after creation because docker
    /// takes one network at create time.
    pub egress_network: Option<String>,
    /// Addresses that must stay reachable over `network` though the default route
    /// points at `egress_network`: the nodes' internal addresses, where the proxy
    /// answers. Empty without an egress network. See `Docker::pin_routes`.
    pub pinned_routes: Vec<Ipv4Addr>,
    pub pinned_gateway: Option<Ipv4Addr>,
    /// Attachments to `container`-kind cluster networks, connected after creation.
    pub container_networks: Vec<ContainerAttachment>,
    /// A one-off helper (not an instance): created with only `labels`, so it carries no
    /// ownership labels and the reconciler ignores it.
    pub oneoff: bool,
    /// Sets `no-new-privileges` so the process cannot gain privileges via setuid binaries.
    pub no_new_privileges: bool,
    /// Log driver and options. `None` leaves the docker daemon's own default in effect.
    pub log_config: Option<LogSpec>,
}

/// One attachment to a container-kind cluster network (an L2 segment with a router container).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerAttachment {
    pub docker_network: String,
    pub ip: Ipv4Addr,
    /// `ip route` argument lists (e.g. `["route", "replace", "100.64.0.0/10",
    /// "via", "10.0.0.5"]`) applied in the container's namespace. Not part of its
    /// identity; re-applied every tick.
    pub routes: Vec<Vec<String>>,
    /// Interface name for the endpoint (`com.docker.network.endpoint.ifname`).
    pub ifname: Option<String>,
    /// The routed subnet is `0.0.0.0/0`: this attachment carries the default route,
    /// so the proxy addresses must stay pinned to the overlay.
    pub default_route: bool,
}

impl ContainerSpec {
    /// The container was created directly on one of its container-kind segments
    /// (a client listing no other network): already attached, but the segment's
    /// own default route has to go.
    pub fn container_on_primary(&self) -> bool {
        self.network.as_ref().is_some_and(|n| {
            self.container_networks
                .iter()
                .any(|a| &a.docker_network == n)
        })
    }

    /// The full label set: the caller's plus clouduler ownership labels, which win on conflict.
    fn all_labels(&self) -> HashMap<String, String> {
        let mut labels = self.labels.clone();
        if self.oneoff {
            return labels;
        }
        labels.insert(LABEL_STACK.to_string(), self.stack.clone());
        labels.insert(LABEL_SERVICE.to_string(), self.service.clone());
        labels.insert(LABEL_INSTANCE.to_string(), self.instance.clone());
        labels.insert(LABEL_MANAGED.to_string(), MANAGED_VALUE.to_string());
        labels
    }

    fn bollard_restart_policy(&self) -> BollardRestartPolicy {
        let (name, max) = match self.restart_policy {
            RestartPolicy::No => (RestartPolicyNameEnum::NO, None),
            RestartPolicy::Always => (RestartPolicyNameEnum::ALWAYS, None),
            RestartPolicy::UnlessStopped => (RestartPolicyNameEnum::UNLESS_STOPPED, None),
            RestartPolicy::OnFailure { max_retries } => {
                (RestartPolicyNameEnum::ON_FAILURE, Some(max_retries))
            }
        };
        BollardRestartPolicy {
            name: Some(name),
            maximum_retry_count: max,
        }
    }

    fn bollard_healthcheck(&self) -> Option<BollardHealthConfig> {
        self.healthcheck.as_ref().map(|hc| BollardHealthConfig {
            test: Some(hc.test.clone()),
            interval: hc.interval.map(|d| d.as_nanos() as i64),
            timeout: hc.timeout.map(|d| d.as_nanos() as i64),
            retries: hc.retries,
            start_period: hc.start_period.map(|d| d.as_nanos() as i64),
            start_interval: None,
        })
    }

    fn host_config(&self) -> HostConfig {
        let binds = (!self.mounts.is_empty()).then(|| {
            self.mounts
                .iter()
                .map(|m| {
                    if m.read_only {
                        format!("{}:{}:ro", m.host_path, m.container_path)
                    } else {
                        format!("{}:{}", m.host_path, m.container_path)
                    }
                })
                .collect()
        });

        let port_bindings = (!self.ports.is_empty()).then(|| {
            self.ports
                .iter()
                .map(|p| {
                    let key = format!("{}/{}", p.container_port, p.protocol.as_str());
                    let binding = PortBinding {
                        host_ip: p.host_ip.clone(),
                        host_port: p.host_port.map(|hp| hp.to_string()),
                    };
                    (key, Some(vec![binding]))
                })
                .collect()
        });

        let tmpfs = (!self.tmpfs.is_empty()).then(|| {
            self.tmpfs
                .iter()
                .map(|t| {
                    let mut opts = Vec::new();
                    if let Some(size) = t.size_bytes {
                        opts.push(format!("size={size}"));
                    }
                    if let Some(mode) = t.mode {
                        opts.push(format!("mode={mode:o}"));
                    }
                    if let Some(uid) = t.uid {
                        opts.push(format!("uid={uid}"));
                    }
                    if let Some(gid) = t.gid {
                        opts.push(format!("gid={gid}"));
                    }
                    if t.read_only {
                        opts.push("ro".to_string());
                    }
                    (t.container_path.clone(), opts.join(","))
                })
                .collect()
        });

        HostConfig {
            binds,
            tmpfs,
            port_bindings,
            dns: (!self.dns.is_empty()).then(|| self.dns.iter().map(|d| d.to_string()).collect()),
            dns_search: (!self.dns_search.is_empty()).then(|| self.dns_search.clone()),
            dns_options: (!self.dns_options.is_empty()).then(|| self.dns_options.clone()),
            extra_hosts: (!self.extra_hosts.is_empty()).then(|| self.extra_hosts.clone()),
            restart_policy: Some(self.bollard_restart_policy()),
            log_config: self.log_config.as_ref().map(|l| HostConfigLogConfig {
                typ: Some(l.driver.clone()),
                config: Some(
                    l.options
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                ),
            }),
            network_mode: self.network.clone(),
            memory: self.resources.memory_bytes,
            nano_cpus: self.resources.nano_cpus,
            readonly_rootfs: Some(self.read_only),
            devices: (!self.devices.is_empty()).then(|| {
                self.devices
                    .iter()
                    .map(|d| BollardDeviceMapping {
                        path_on_host: Some(d.host_path.clone()),
                        path_in_container: Some(d.container_path.clone()),
                        cgroup_permissions: Some(d.permissions.clone()),
                    })
                    .collect()
            }),
            device_requests: (!self.gpu_requests.is_empty()).then(|| {
                self.gpu_requests
                    .iter()
                    .map(|g| BollardDeviceRequest {
                        driver: Some(g.driver.clone()),
                        count: Some(g.count),
                        device_ids: (!g.device_ids.is_empty()).then(|| g.device_ids.clone()),
                        capabilities: Some(g.capabilities.clone()),
                        options: None,
                    })
                    .collect()
            }),
            cap_add: (!self.cap_add.is_empty()).then(|| self.cap_add.clone()),
            cap_drop: (!self.cap_drop.is_empty()).then(|| self.cap_drop.clone()),
            security_opt: self
                .no_new_privileges
                .then(|| vec!["no-new-privileges".to_string()]),
            sysctls: (!self.sysctls.is_empty()).then(|| {
                self.sysctls
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            }),
            ..Default::default()
        }
    }

    /// Endpoint configuration, only needed to pin the address; left out when none
    /// was allocated so docker picks one from the subnet.
    fn networking_config(&self) -> Option<NetworkingConfig> {
        let (network, ip) = (self.network.as_ref()?, self.ip?);
        let endpoint = EndpointSettings {
            ipam_config: Some(EndpointIpamConfig {
                ipv4_address: Some(ip.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        Some(NetworkingConfig {
            endpoints_config: Some(HashMap::from([(network.clone(), endpoint)])),
        })
    }

    pub(crate) fn to_create_body(&self) -> ContainerCreateBody {
        let exposed_ports = (!self.ports.is_empty()).then(|| {
            self.ports
                .iter()
                .map(|p| format!("{}/{}", p.container_port, p.protocol.as_str()))
                .collect()
        });

        ContainerCreateBody {
            image: Some(self.image.clone()),
            hostname: self.hostname.clone(),
            user: self.user.clone(),
            cmd: self.command.clone(),
            entrypoint: self.entrypoint.clone(),
            working_dir: self.working_dir.clone(),
            env: (!self.env.is_empty())
                .then(|| self.env.iter().map(|(k, v)| format!("{k}={v}")).collect()),
            labels: Some(self.all_labels()),
            exposed_ports,
            healthcheck: self.bollard_healthcheck(),
            host_config: Some(self.host_config()),
            networking_config: self.networking_config(),
            stop_signal: self.stop_signal.clone(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    None,
    Starting,
    Healthy,
    Unhealthy,
}

impl From<HealthStatusEnum> for HealthState {
    fn from(value: HealthStatusEnum) -> Self {
        match value {
            HealthStatusEnum::STARTING => HealthState::Starting,
            HealthStatusEnum::HEALTHY => HealthState::Healthy,
            HealthStatusEnum::UNHEALTHY => HealthState::Unhealthy,
            HealthStatusEnum::NONE | HealthStatusEnum::EMPTY => HealthState::None,
        }
    }
}

/// Docker's own lifecycle status, kept alongside the coarser `running` bool
/// because "restarting" and "exited" are both `running: false` but differ for operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RunState {
    #[default]
    Unknown,
    Created,
    Running,
    Paused,
    Restarting,
    /// Between `docker stop` being issued and the process actually exiting.
    Stopping,
    Removing,
    Exited,
    Dead,
}

/// Both bollard state enums name the same docker statuses with the same variants but
/// are distinct types, so one table is expanded for each.
macro_rules! run_state_from {
    ($($src:ty),+ $(,)?) => {$(
        impl From<$src> for RunState {
            fn from(value: $src) -> Self {
                type S = $src;
                match value {
                    S::CREATED => RunState::Created,
                    S::RUNNING => RunState::Running,
                    S::PAUSED => RunState::Paused,
                    S::RESTARTING => RunState::Restarting,
                    S::STOPPING => RunState::Stopping,
                    S::REMOVING => RunState::Removing,
                    S::EXITED => RunState::Exited,
                    S::DEAD => RunState::Dead,
                    S::EMPTY => RunState::Unknown,
                }
            }
        }
    )+};
}

run_state_from!(
    ContainerStateStatusEnum,
    bollard::models::ContainerSummaryStateEnum
);

/// A snapshot of a container's state, owned so callers need not hold bollard types.
#[derive(Debug, Clone, Default)]
pub struct ContainerState {
    pub id: String,
    /// The image reference the container was created from (e.g. `nginx:1.25`).
    pub image: String,
    /// The local image ID docker resolved `image` to, as a `sha256:...` string.
    /// This is not a registry content digest; use `image::resolve_digest` for that.
    pub image_digest: Option<String>,
    pub running: bool,
    /// Docker's finer-grained lifecycle status; see `RunState`.
    pub status: RunState,
    pub health: Option<HealthState>,
    pub exit_code: Option<i64>,
    pub labels: HashMap<String, String>,
    pub started_at: Option<String>,
    /// Docker network names currently attached. Lets us notice a running container
    /// missing its egress network (e.g. created before the network existed)
    /// without a separate inspect.
    pub networks: BTreeSet<String>,
    /// The kernel OOM-killed the container's main process. Only known from
    /// `inspect`, false otherwise.
    pub oom_killed: bool,
    /// How many times docker's own restart policy has restarted it.
    pub restart_count: i64,
    /// The restart policy's retry cap (`on-failure:N`), when it has one.
    pub restart_limit: Option<i64>,
    /// When the container last stopped. `None` while it has never run, or
    /// from a list rather than an inspect.
    pub finished_at: Option<String>,
    /// The memory limit it was created with, in bytes. `None` when unlimited.
    pub memory_limit_bytes: Option<i64>,
    /// Why docker could not start it (a missing entrypoint, a failed mount, a
    /// refused port...). Only known from `inspect`, and cleared by the next
    /// successful start.
    pub error: Option<String>,
    /// How long its healthcheck may fail before docker calls it unhealthy:
    /// `start_period + interval * retries`, in seconds. `None` without a
    /// healthcheck, and from a list rather than an inspect.
    pub health_window_secs: Option<i64>,
}

/// Docker's healthcheck defaults for a field left at zero.
const DEFAULT_HEALTH_INTERVAL_NS: i64 = 30_000_000_000;
const DEFAULT_HEALTH_RETRIES: i64 = 3;

fn health_window_secs(config: Option<&bollard::models::ContainerConfig>) -> Option<i64> {
    let hc = config?.healthcheck.as_ref()?;
    if hc
        .test
        .as_ref()
        .is_none_or(|t| t.is_empty() || t[0] == "NONE")
    {
        return None;
    }
    let interval = hc
        .interval
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_HEALTH_INTERVAL_NS);
    let retries = hc
        .retries
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_HEALTH_RETRIES);
    let start = hc.start_period.filter(|n| *n > 0).unwrap_or(0);
    Some((start + interval.saturating_mul(retries)) / 1_000_000_000)
}

impl From<bollard::models::ContainerInspectResponse> for ContainerState {
    fn from(resp: bollard::models::ContainerInspectResponse) -> Self {
        let config = resp.config;
        let state: BollardContainerState = resp.state.unwrap_or_default();
        let host_config = resp.host_config;
        let health_window_secs = health_window_secs(config.as_ref());

        ContainerState {
            health_window_secs,
            id: resp.id.unwrap_or_default(),
            image: config
                .as_ref()
                .and_then(|c| c.image.clone())
                .unwrap_or_default(),
            image_digest: resp.image,
            running: state.status == Some(ContainerStateStatusEnum::RUNNING),
            status: state.status.map(RunState::from).unwrap_or_default(),
            health: state.health.and_then(|h| h.status).map(HealthState::from),
            exit_code: state.exit_code,
            labels: config.and_then(|c| c.labels).unwrap_or_default(),
            started_at: state.started_at,
            networks: resp
                .network_settings
                .and_then(|ns| ns.networks)
                .map(|m| m.into_keys().collect())
                .unwrap_or_default(),
            oom_killed: state.oom_killed.unwrap_or(false),
            restart_count: resp.restart_count.unwrap_or(0),
            restart_limit: host_config
                .as_ref()
                .and_then(|h| h.restart_policy.as_ref())
                .and_then(|p| p.maximum_retry_count)
                .filter(|n| *n > 0),
            // Docker reports a never-run container's finish time as the zero
            // time.
            finished_at: state
                .finished_at
                .filter(|t| !t.is_empty() && !t.starts_with("0001-")),
            memory_limit_bytes: host_config.and_then(|h| h.memory).filter(|m| *m > 0),
            error: state.error.filter(|e| !e.is_empty()),
        }
    }
}

impl From<ContainerSummary> for ContainerState {
    // `list_containers` doesn't return started_at or a distinct image digest, so
    // those are left empty here. Use `inspect` when you need the full picture.
    fn from(summary: ContainerSummary) -> Self {
        ContainerState {
            id: summary.id.unwrap_or_default(),
            image: summary.image.unwrap_or_default(),
            image_digest: summary.image_id,
            running: summary.state == Some(bollard::models::ContainerSummaryStateEnum::RUNNING),
            status: summary.state.map(RunState::from).unwrap_or_default(),
            health: summary.health.and_then(|h| h.status).map(|s| match s {
                bollard::models::ContainerSummaryHealthStatusEnum::STARTING => {
                    HealthState::Starting
                }
                bollard::models::ContainerSummaryHealthStatusEnum::HEALTHY => HealthState::Healthy,
                bollard::models::ContainerSummaryHealthStatusEnum::UNHEALTHY => {
                    HealthState::Unhealthy
                }
                _ => HealthState::None,
            }),
            exit_code: None,
            labels: summary.labels.unwrap_or_default(),
            started_at: None,
            networks: summary
                .network_settings
                .and_then(|ns| ns.networks)
                .map(|m| m.into_keys().collect())
                .unwrap_or_default(),
            ..Default::default()
        }
    }
}

/// Un-tar the first entry of a docker `download_from_container` archive.
///
/// A single-file download is a tar with one entry; taking the first avoids
/// reconstructing its (made-relative) path.
fn untar_single_file(archive: &[u8], container_path: &str) -> Result<Vec<u8>> {
    let mut tar = tar::Archive::new(archive);
    let mut entries = tar
        .entries()
        .map_err(|e| DockerError::Api(bollard::errors::Error::IOError { err: e }))?;
    let mut entry = entries
        .next()
        .ok_or_else(|| DockerError::NotFound(container_path.to_string()))?
        .map_err(|e| DockerError::Api(bollard::errors::Error::IOError { err: e }))?;

    let mut contents = Vec::new();
    std::io::Read::read_to_end(&mut entry, &mut contents)
        .map_err(|e| DockerError::Api(bollard::errors::Error::IOError { err: e }))?;
    Ok(contents)
}

/// What a path inside a container turned out to be. See `Docker::read_path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRead {
    pub kind: PathKind,
    /// The entry's size in bytes as the archive header states it. For a
    /// directory this is whatever the filesystem reports for the inode, not
    /// the size of its contents.
    pub size: u64,
    /// At most `max_bytes` of a regular file's content. Empty for everything
    /// else.
    pub data: Vec<u8>,
    /// More content (or more entries) exists than was returned.
    pub truncated: bool,
    /// A directory's immediate children, sorted, at most `max_entries`.
    pub entries: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// How much of a directory's recursive archive is read before cutting off:
/// docker has no "top level only" api and archives the whole subtree.
const DIR_ARCHIVE_CAP: usize = 8 * 1024 * 1024;

/// Slack above `max_bytes` for the tar header(s) in front of the content (a long
/// path adds a PAX or GNU header).
const TAR_HEADER_SLACK: usize = 64 * 1024;

/// Interpret the (possibly cut-off) tar archive docker returns for a path.
///
/// `archive` may end mid-entry because the download was stopped early to bound
/// memory; that is reported via `truncated`, not an error. Only a missing first
/// entry is an error.
fn parse_path_archive(
    archive: &[u8],
    container_path: &str,
    max_bytes: usize,
    max_entries: usize,
    archive_was_cut: bool,
) -> Result<PathRead> {
    let io = |e| DockerError::Api(bollard::errors::Error::IOError { err: e });
    let mut tar = tar::Archive::new(archive);
    let mut entries = tar.entries().map_err(io)?;
    let mut first = entries
        .next()
        .ok_or_else(|| DockerError::NotFound(container_path.to_string()))?
        .map_err(io)?;

    let size = first.header().size().unwrap_or(0);
    let kind = match first.header().entry_type() {
        tar::EntryType::Regular | tar::EntryType::Continuous => PathKind::File,
        tar::EntryType::Directory => PathKind::Dir,
        tar::EntryType::Symlink | tar::EntryType::Link => PathKind::Symlink,
        _ => PathKind::Other,
    };
    let root = first
        .path()
        .map(|p| p.to_string_lossy().trim_end_matches('/').to_string())
        .unwrap_or_default();

    match kind {
        PathKind::File => {
            let mut data = Vec::new();
            // A short read (archive cut off) is fine: keep what arrived.
            let mut limited = std::io::Read::take(&mut first, max_bytes as u64);
            let _ = std::io::Read::read_to_end(&mut limited, &mut data);
            let truncated = size > data.len() as u64;
            Ok(PathRead {
                kind,
                size,
                data,
                truncated,
                entries: Vec::new(),
            })
        }
        PathKind::Dir => {
            drop(first);
            let mut names = std::collections::BTreeSet::new();
            for entry in entries {
                // A cut-off archive ends in an error; what came before it is
                // still a valid prefix of the listing.
                let Ok(entry) = entry else { break };
                let Ok(path) = entry.path() else { continue };
                let full = path.to_string_lossy();
                let rel = full
                    .strip_prefix(root.as_str())
                    .unwrap_or(&full)
                    .trim_start_matches('/');
                if let Some(child) = rel.split('/').next().filter(|c| !c.is_empty()) {
                    names.insert(child.to_string());
                }
            }
            let truncated = archive_was_cut || names.len() > max_entries;
            Ok(PathRead {
                kind,
                size,
                data: Vec::new(),
                truncated,
                entries: names.into_iter().take(max_entries).collect(),
            })
        }
        _ => Ok(PathRead {
            kind,
            size,
            data: Vec::new(),
            truncated: false,
            entries: Vec::new(),
        }),
    }
}

impl Docker {
    /// Read a file's first `max_bytes`, or list a directory's immediate children
    /// (at most `max_entries`), without a shell in the container.
    ///
    /// Uses docker's archive endpoint rather than `exec cat`/`ls`, so it works in
    /// distroless and scratch images. The download is abandoned once enough has
    /// arrived, so a huge file costs about `max_bytes` of memory.
    pub async fn read_path(
        &self,
        name: &str,
        container_path: &str,
        max_bytes: usize,
        max_entries: usize,
    ) -> Result<PathRead> {
        let options = DownloadFromContainerOptionsBuilder::default()
            .path(container_path)
            .build();
        let mut stream = Box::pin(self.inner.download_from_container(name, Some(options)));
        let mut archive = Vec::new();
        let mut cut = false;
        while let Some(chunk) = stream.next().await {
            archive.extend_from_slice(&chunk.map_err(classify)?);
            // The tar type flag sits at byte 156 of the first header: '0' (or
            // NUL, the old spelling) is a regular file, which needs only
            // `max_bytes` plus the headers; anything else may be a directory
            // whose listing needs more.
            let is_file = archive.len() >= 512 && matches!(archive[156], b'0' | 0);
            let cap = if is_file {
                max_bytes + TAR_HEADER_SLACK
            } else {
                DIR_ARCHIVE_CAP
            };
            if archive.len() >= cap {
                cut = true;
                break;
            }
        }
        parse_path_archive(&archive, container_path, max_bytes, max_entries, cut)
    }
}

impl Docker {
    pub async fn create(&self, spec: &ContainerSpec) -> Result<String> {
        let body = spec.to_create_body();
        let options = CreateContainerOptionsBuilder::new()
            .name(&spec.name)
            .build();
        let resp = self
            .inner
            .create_container(Some(options), body)
            .await
            .map_err(classify)?;
        Ok(resp.id)
    }

    pub async fn start(&self, name: &str) -> Result<()> {
        self.inner
            .start_container(name, None)
            .await
            .map_err(classify)
    }

    /// Stop a running container; docker sends SIGKILL after `timeout`.
    pub async fn stop(&self, name: &str, timeout: Duration) -> Result<()> {
        let options = StopContainerOptionsBuilder::new()
            .t(timeout.as_secs() as i32)
            .build();
        self.inner
            .stop_container(name, Some(options))
            .await
            .map_err(classify)
    }

    /// Whether `state` (from [`Self::inspect`]) means nothing is running: the
    /// container is gone, or has exited/died/never started. Used to accept a
    /// `stop` that errored although the container did go down.
    pub fn is_down(state: Option<&ContainerState>) -> bool {
        match state {
            None => true,
            Some(c) => {
                !c.running
                    && matches!(
                        c.status,
                        RunState::Exited | RunState::Dead | RunState::Created
                    )
            }
        }
    }

    pub async fn remove(&self, name: &str, force: bool) -> Result<()> {
        let options = RemoveContainerOptionsBuilder::new().force(force).build();
        self.inner
            .remove_container(name, Some(options))
            .await
            .map_err(classify)
    }

    pub async fn restart(&self, name: &str, timeout: Duration) -> Result<()> {
        let options = RestartContainerOptionsBuilder::new()
            .t(timeout.as_secs() as i32)
            .build();
        self.inner
            .restart_container(name, Some(options))
            .await
            .map_err(classify)
    }

    /// Inspect by name or id. `Ok(None)` means it does not exist, a normal
    /// condition for the reconcile loop.
    pub async fn inspect(&self, name: &str) -> Result<Option<ContainerState>> {
        match self.inner.inspect_container(name, None).await {
            Ok(resp) => Ok(Some(resp.into())),
            Err(e) => match classify(e) {
                DockerError::NotFound(_) => Ok(None),
                other => Err(other),
            },
        }
    }

    /// Wait for a container to exit, returning its exit code (used by the
    /// self-update build).
    pub async fn wait(&self, name: &str) -> Result<i64> {
        let options = WaitContainerOptionsBuilder::default().build();
        let mut stream = Box::pin(self.inner.wait_container(name, Some(options)));
        match stream.next().await {
            Some(Ok(resp)) => Ok(resp.status_code),
            // bollard maps a non-zero exit to an error variant carrying the code;
            // report the code rather than failing the caller.
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => Ok(code),
            Some(Err(e)) => Err(classify(e)),
            None => Err(DockerError::Api(bollard::errors::Error::IOError {
                err: std::io::Error::other("wait stream ended with no response"),
            })),
        }
    }

    /// Pull a single file out of a container, un-tarring docker's single-entry
    /// archive (used to fetch the self-update build's binary).
    pub async fn download_file(&self, name: &str, container_path: &str) -> Result<Vec<u8>> {
        let options = DownloadFromContainerOptionsBuilder::default()
            .path(container_path)
            .build();
        let mut stream = Box::pin(self.inner.download_from_container(name, Some(options)));
        let mut archive = Vec::new();
        while let Some(chunk) = stream.next().await {
            archive.extend_from_slice(&chunk.map_err(classify)?);
        }
        untar_single_file(&archive, container_path)
    }

    /// Always asks the engine, and refreshes the cache `list_managed_cached` reads.
    pub async fn list_managed(&self) -> Result<Vec<ContainerState>> {
        let list = self
            .list_with_label(format!("{LABEL_MANAGED}={MANAGED_VALUE}"))
            .await?;
        self.managed_cache.put(std::sync::Arc::new(list.clone()));
        Ok(list)
    }

    /// `list_managed` for the monitoring loops (log watches, shipping, wan): an
    /// answer up to `MANAGED_CACHE_TTL` old is reused, so they share one engine call.
    /// The reconcile loop must keep using `list_managed`, it acts on what it reads.
    pub async fn list_managed_cached(&self) -> Result<std::sync::Arc<Vec<ContainerState>>> {
        if let Some(list) = self.managed_cache.get(MANAGED_CACHE_TTL) {
            return Ok(list);
        }
        let list = std::sync::Arc::new(
            self.list_with_label(format!("{LABEL_MANAGED}={MANAGED_VALUE}"))
                .await?,
        );
        self.managed_cache.put(list.clone());
        Ok(list)
    }

    /// Every container (running or not) that has the label `label` (any value).
    pub async fn list_labelled(&self, label: &str) -> Result<Vec<ContainerState>> {
        self.list_with_label(label.to_string()).await
    }

    async fn list_with_label(&self, filter: String) -> Result<Vec<ContainerState>> {
        let mut filters: HashMap<String, Vec<String>> = HashMap::new();
        filters.insert("label".to_string(), vec![filter]);
        let options = ListContainersOptionsBuilder::new()
            .all(true)
            .filters(&filters)
            .build();
        let summaries = self
            .inner
            .list_containers(Some(options))
            .await
            .map_err(classify)?;
        Ok(summaries.into_iter().map(ContainerState::from).collect())
    }
}

/// How long `list_managed_cached` reuses an answer.
const MANAGED_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(test)]
mod tests {
    #[test]
    fn is_down_accepts_exited_dead_and_absent_only() {
        let mk = |running, status| ContainerState {
            running,
            status,
            ..Default::default()
        };
        assert!(Docker::is_down(None));
        assert!(Docker::is_down(Some(&mk(false, RunState::Exited))));
        assert!(Docker::is_down(Some(&mk(false, RunState::Dead))));
        assert!(!Docker::is_down(Some(&mk(true, RunState::Running))));
        assert!(!Docker::is_down(Some(&mk(false, RunState::Stopping))));
        assert!(!Docker::is_down(Some(&mk(false, RunState::Restarting))));
    }

    use super::*;

    fn base_spec() -> ContainerSpec {
        ContainerSpec {
            name: "web-1".to_string(),
            image: "nginx:1.25".to_string(),
            stack: "blog".to_string(),
            service: "web".to_string(),
            instance: "1".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn log_config_is_passed_to_docker_only_when_set() {
        let mut spec = base_spec();
        assert!(spec
            .to_create_body()
            .host_config
            .unwrap()
            .log_config
            .is_none());
        spec.log_config = Some(LogSpec::capped());
        let log = spec
            .to_create_body()
            .host_config
            .unwrap()
            .log_config
            .unwrap();
        assert_eq!(log.typ.as_deref(), Some("json-file"));
        let config = log.config.unwrap();
        assert_eq!(config["max-size"], "10m");
        assert_eq!(config["max-file"], "3");
    }

    #[test]
    fn a_oneoff_container_has_no_ownership_labels_and_can_join_a_netns() {
        let mut spec = base_spec();
        spec.oneoff = true;
        spec.no_new_privileges = true;
        spec.cap_drop = vec!["ALL".to_string()];
        spec.network = Some("container:blog_web_0".to_string());
        spec.labels
            .insert(LABEL_TERRAFORM_RUN.to_string(), "r1".to_string());
        let body = spec.to_create_body();
        let labels = body.labels.expect("labels");
        assert_eq!(labels.len(), 1);
        assert_eq!(labels.get(LABEL_TERRAFORM_RUN), Some(&"r1".to_string()));
        assert!(!labels.contains_key(LABEL_MANAGED));
        let host = body.host_config.expect("host config");
        assert_eq!(host.network_mode.as_deref(), Some("container:blog_web_0"));
        assert_eq!(
            host.security_opt,
            Some(vec!["no-new-privileges".to_string()])
        );
        assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
    }

    /// The address is decided cluster wide, so the create call must carry it;
    /// letting docker pick would give every node a different answer.
    #[test]
    fn an_allocated_address_is_pinned_on_the_network() {
        let mut spec = base_spec();
        spec.network = Some("blog_default".to_string());
        spec.ip = Some(Ipv4Addr::new(10, 244, 0, 5));

        let body = spec.to_create_body();
        let endpoints = body
            .networking_config
            .expect("networking config")
            .endpoints_config
            .expect("endpoints");
        let ipam = endpoints["blog_default"].ipam_config.clone().expect("ipam");
        assert_eq!(ipam.ipv4_address.as_deref(), Some("10.244.0.5"));
    }

    /// An egress network is always a post-create attachment; the overlay stays
    /// primary at create time (see `Docker::set_default_route` for how egress
    /// still wins the default route).
    #[test]
    fn an_egress_network_does_not_change_the_primary_attachment() {
        let mut spec = base_spec();
        spec.network = Some("blog_default".to_string());
        spec.ip = Some(Ipv4Addr::new(10, 244, 0, 5));
        spec.egress_network = Some("egress_vpn".to_string());

        let body = spec.to_create_body();
        assert_eq!(
            body.host_config
                .expect("host config")
                .network_mode
                .as_deref(),
            Some("blog_default")
        );
    }

    #[test]
    fn user_is_passed_to_docker() {
        let mut spec = base_spec();
        spec.user = Some("1000:1000".to_string());
        assert_eq!(spec.to_create_body().user.as_deref(), Some("1000:1000"));
    }

    #[test]
    fn entrypoint_workdir_caps_and_sysctls_are_passed_to_docker() {
        let mut spec = base_spec();
        spec.entrypoint = Some(vec!["/init".to_string(), "-v".to_string()]);
        spec.working_dir = Some("/srv".to_string());
        spec.cap_add = vec!["NET_ADMIN".to_string()];
        spec.cap_drop = vec!["MKNOD".to_string()];
        spec.sysctls
            .insert("net.ipv4.ip_forward".to_string(), "1".to_string());

        let body = spec.to_create_body();
        assert_eq!(
            body.entrypoint,
            Some(vec!["/init".to_string(), "-v".to_string()])
        );
        assert_eq!(body.working_dir.as_deref(), Some("/srv"));
        let host = body.host_config.expect("host config");
        assert_eq!(host.cap_add, Some(vec!["NET_ADMIN".to_string()]));
        assert_eq!(host.cap_drop, Some(vec!["MKNOD".to_string()]));
        assert_eq!(
            host.sysctls.expect("sysctls").get("net.ipv4.ip_forward"),
            Some(&"1".to_string())
        );
    }

    #[test]
    fn unset_entrypoint_caps_and_sysctls_leave_docker_defaults() {
        let body = base_spec().to_create_body();
        assert_eq!(body.entrypoint, None);
        assert_eq!(body.working_dir, None);
        let host = body.host_config.expect("host config");
        assert_eq!(host.cap_add, None);
        assert_eq!(host.cap_drop, None);
        assert_eq!(host.sysctls, None);
    }

    #[test]
    fn no_user_leaves_docker_to_pick_the_image_default() {
        let body = base_spec().to_create_body();
        assert_eq!(body.user, None);
    }

    #[test]
    fn no_address_leaves_docker_to_pick_one() {
        let mut spec = base_spec();
        spec.network = Some("blog_default".to_string());
        assert!(spec.to_create_body().networking_config.is_none());
    }

    #[test]
    fn the_internal_resolver_is_written_into_the_container() {
        let mut spec = base_spec();
        spec.dns = vec![IpAddr::V4(Ipv4Addr::new(10, 244, 0, 1))];
        spec.dns_search = vec!["int.example.com".to_string()];
        spec.dns_options = vec!["ndots:2".to_string()];

        let host = spec.to_create_body().host_config.expect("host config");
        assert_eq!(host.dns, Some(vec!["10.244.0.1".to_string()]));
        assert_eq!(host.dns_search, Some(vec!["int.example.com".to_string()]));
        assert_eq!(host.dns_options, Some(vec!["ndots:2".to_string()]));
    }

    #[test]
    fn labels_include_ownership_and_user_labels() {
        let mut spec = base_spec();
        spec.labels.insert("team".to_string(), "infra".to_string());
        let body = spec.to_create_body();
        let labels = body.labels.expect("labels set");
        assert_eq!(labels.get(LABEL_STACK), Some(&"blog".to_string()));
        assert_eq!(labels.get(LABEL_SERVICE), Some(&"web".to_string()));
        assert_eq!(labels.get(LABEL_INSTANCE), Some(&"1".to_string()));
        assert_eq!(labels.get(LABEL_MANAGED), Some(&MANAGED_VALUE.to_string()));
        assert_eq!(labels.get("team"), Some(&"infra".to_string()));
    }

    #[test]
    fn user_labels_cannot_override_ownership_labels() {
        let mut spec = base_spec();
        spec.labels
            .insert(LABEL_MANAGED.to_string(), "false".to_string());
        let body = spec.to_create_body();
        let labels = body.labels.expect("labels set");
        assert_eq!(labels.get(LABEL_MANAGED), Some(&MANAGED_VALUE.to_string()));
    }

    #[test]
    fn env_vars_land_in_key_value_form() {
        let mut spec = base_spec();
        spec.env.push(("PORT".to_string(), "8080".to_string()));
        spec.env.push(("DEBUG".to_string(), "true".to_string()));
        let body = spec.to_create_body();
        let env = body.env.expect("env set");
        assert!(env.contains(&"PORT=8080".to_string()));
        assert!(env.contains(&"DEBUG=true".to_string()));
    }

    #[test]
    fn binds_render_host_and_container_paths() {
        let mut spec = base_spec();
        spec.mounts.push(BindMount {
            host_path: "/data/web".to_string(),
            container_path: "/var/www".to_string(),
            read_only: false,
        });
        spec.mounts.push(BindMount {
            host_path: "/etc/certs".to_string(),
            container_path: "/certs".to_string(),
            read_only: true,
        });
        let body = spec.to_create_body();
        let binds = body.host_config.unwrap().binds.expect("binds set");
        assert!(binds.contains(&"/data/web:/var/www".to_string()));
        assert!(binds.contains(&"/etc/certs:/certs:ro".to_string()));
    }

    #[test]
    fn port_bindings_map_container_to_host_port() {
        let mut spec = base_spec();
        spec.ports.push(PortMapping {
            container_port: 80,
            protocol: PortProtocol::Tcp,
            host_port: Some(8080),
            host_ip: Some("0.0.0.0".to_string()),
        });
        let body = spec.to_create_body();
        let host_config = body.host_config.unwrap();
        let bindings = host_config.port_bindings.expect("port bindings set");
        let entries = bindings
            .get("80/tcp")
            .expect("80/tcp present")
            .as_ref()
            .unwrap();
        assert_eq!(entries[0].host_port.as_deref(), Some("8080"));
        assert_eq!(entries[0].host_ip.as_deref(), Some("0.0.0.0"));

        let exposed = body.exposed_ports.expect("exposed ports set");
        assert!(exposed.contains(&"80/tcp".to_string()));
    }

    #[test]
    fn restart_policy_on_failure_carries_retry_count() {
        let mut spec = base_spec();
        spec.restart_policy = RestartPolicy::OnFailure { max_retries: 5 };
        let body = spec.to_create_body();
        let policy = body.host_config.unwrap().restart_policy.unwrap();
        assert_eq!(policy.name, Some(RestartPolicyNameEnum::ON_FAILURE));
        assert_eq!(policy.maximum_retry_count, Some(5));
    }

    #[test]
    fn resource_limits_land_in_host_config() {
        let mut spec = base_spec();
        spec.resources.memory_bytes = Some(256 * 1024 * 1024);
        spec.resources.nano_cpus = Some(500_000_000);
        let body = spec.to_create_body();
        let host_config = body.host_config.unwrap();
        assert_eq!(host_config.memory, Some(256 * 1024 * 1024));
        assert_eq!(host_config.nano_cpus, Some(500_000_000));
    }

    #[test]
    fn devices_and_gpu_requests_land_in_host_config() {
        let mut spec = base_spec();
        let host = spec.to_create_body().host_config.unwrap();
        assert_eq!(host.devices, None);
        assert_eq!(host.device_requests, None);

        spec.devices.push(DeviceMount {
            host_path: "/dev/dri".to_string(),
            container_path: "/dev/dri".to_string(),
            permissions: "rwm".to_string(),
        });
        spec.gpu_requests.push(GpuRequest {
            driver: "nvidia".to_string(),
            count: -1,
            device_ids: vec![],
            capabilities: vec![vec!["gpu".to_string()]],
        });
        spec.gpu_requests.push(GpuRequest {
            driver: "nvidia".to_string(),
            count: 0,
            device_ids: vec!["0".to_string()],
            capabilities: vec![vec!["gpu".to_string()]],
        });
        let host = spec.to_create_body().host_config.unwrap();
        let device = &host.devices.unwrap()[0];
        assert_eq!(device.path_on_host.as_deref(), Some("/dev/dri"));
        assert_eq!(device.path_in_container.as_deref(), Some("/dev/dri"));
        assert_eq!(device.cgroup_permissions.as_deref(), Some("rwm"));
        let requests = host.device_requests.unwrap();
        assert_eq!(requests[0].driver.as_deref(), Some("nvidia"));
        assert_eq!(requests[0].count, Some(-1));
        assert_eq!(requests[0].device_ids, None);
        assert_eq!(
            requests[0].capabilities,
            Some(vec![vec!["gpu".to_string()]])
        );
        assert_eq!(requests[1].device_ids, Some(vec!["0".to_string()]));
    }

    #[test]
    fn healthcheck_converts_durations_to_nanos() {
        let mut spec = base_spec();
        spec.healthcheck = Some(Healthcheck {
            test: vec![
                "CMD".to_string(),
                "curl".to_string(),
                "-f".to_string(),
                "http://localhost".to_string(),
            ],
            interval: Some(Duration::from_secs(5)),
            timeout: Some(Duration::from_secs(2)),
            retries: Some(3),
            start_period: Some(Duration::from_secs(10)),
        });
        let body = spec.to_create_body();
        let hc = body.healthcheck.expect("healthcheck set");
        assert_eq!(hc.interval, Some(5_000_000_000));
        assert_eq!(hc.timeout, Some(2_000_000_000));
        assert_eq!(hc.retries, Some(3));
        assert_eq!(hc.start_period, Some(10_000_000_000));
    }

    #[test]
    fn no_mounts_or_ports_leave_those_fields_unset() {
        let spec = base_spec();
        let body = spec.to_create_body();
        assert!(body.host_config.unwrap().binds.is_none());
        assert!(body.exposed_ports.is_none());
    }

    #[test]
    fn hostname_is_set_on_the_create_body() {
        let mut spec = base_spec();
        spec.hostname = Some("custom-host".to_string());
        let body = spec.to_create_body();
        assert_eq!(body.hostname.as_deref(), Some("custom-host"));
    }

    #[test]
    fn no_hostname_leaves_it_unset() {
        let body = base_spec().to_create_body();
        assert!(body.hostname.is_none());
    }

    #[test]
    fn read_only_sets_the_readonly_rootfs_flag() {
        let mut spec = base_spec();
        spec.read_only = true;
        let body = spec.to_create_body();
        assert_eq!(body.host_config.unwrap().readonly_rootfs, Some(true));
    }

    #[test]
    fn tmpfs_mounts_become_host_config_options() {
        let mut spec = base_spec();
        spec.tmpfs.push(TmpfsMount {
            container_path: "/cache".to_string(),
            size_bytes: Some(64 * 1024 * 1024),
            mode: None,
            uid: None,
            gid: None,
            read_only: false,
        });
        spec.tmpfs.push(TmpfsMount {
            container_path: "/scratch".to_string(),
            size_bytes: None,
            mode: None,
            uid: None,
            gid: None,
            read_only: true,
        });
        spec.tmpfs.push(TmpfsMount {
            container_path: "/tmp".to_string(),
            size_bytes: Some(1024),
            mode: Some(0o1777),
            uid: Some(1000),
            gid: Some(100),
            read_only: false,
        });
        let body = spec.to_create_body();
        let tmpfs = body.host_config.unwrap().tmpfs.expect("tmpfs set");
        assert_eq!(
            tmpfs.get("/cache").map(String::as_str),
            Some("size=67108864")
        );
        assert_eq!(tmpfs.get("/scratch").map(String::as_str), Some("ro"));
        assert_eq!(
            tmpfs.get("/tmp").map(String::as_str),
            Some("size=1024,mode=1777,uid=1000,gid=100")
        );
    }

    fn build_test_tar(name: &str, contents: &[u8]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder.append_data(&mut header, name, contents).unwrap();
        builder.into_inner().unwrap()
    }

    #[test]
    fn untar_single_file_pulls_out_the_only_entry() {
        let archive = build_test_tar("clouduler", b"pretend-binary-bytes");
        let out = untar_single_file(&archive, "/usr/local/bin/clouduler").expect("untar");
        assert_eq!(out, b"pretend-binary-bytes");
    }

    #[test]
    fn path_archive_file_is_cut_to_max_bytes() {
        let archive = build_test_tar("hosts", b"0123456789");
        let read = parse_path_archive(&archive, "/etc/hosts", 4, 10, false).expect("parse");
        assert_eq!(read.kind, PathKind::File);
        assert_eq!(read.size, 10);
        assert_eq!(read.data, b"0123");
        assert!(read.truncated);
    }

    #[test]
    fn path_archive_file_that_fits_is_not_truncated() {
        let archive = build_test_tar("hosts", b"abc");
        let read = parse_path_archive(&archive, "/etc/hosts", 100, 10, false).expect("parse");
        assert_eq!(read.data, b"abc");
        assert!(!read.truncated);
    }

    #[test]
    fn path_archive_directory_lists_immediate_children_only() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_size(0);
        dir.set_mode(0o755);
        dir.set_cksum();
        builder.append_data(&mut dir, "etc/", &b""[..]).unwrap();
        for path in ["etc/hosts", "etc/apt/sources.list", "etc/apt/keys/a"] {
            let mut h = tar::Header::new_gnu();
            h.set_size(1);
            h.set_mode(0o644);
            h.set_cksum();
            builder.append_data(&mut h, path, &b"x"[..]).unwrap();
        }
        let archive = builder.into_inner().unwrap();

        let read = parse_path_archive(&archive, "/etc", 100, 10, false).expect("parse");
        assert_eq!(read.kind, PathKind::Dir);
        assert_eq!(read.entries, vec!["apt", "hosts"]);
        assert!(!read.truncated);

        let limited = parse_path_archive(&archive, "/etc", 100, 1, false).expect("parse");
        assert_eq!(limited.entries, vec!["apt"]);
        assert!(limited.truncated);
    }

    #[test]
    fn untar_an_empty_archive_is_not_found() {
        let archive = tar::Builder::new(Vec::new()).into_inner().unwrap();
        let err = untar_single_file(&archive, "/missing").unwrap_err();
        assert!(matches!(err, DockerError::NotFound(_)));
    }

    #[tokio::test]
    #[ignore = "needs a running docker daemon"]
    async fn create_start_stop_remove_roundtrip() {
        let docker = Docker::connect().expect("connect to docker socket");
        let mut spec = base_spec();
        spec.name = "cl-docker-test-roundtrip".to_string();
        spec.image = "alpine:latest".to_string();
        spec.command = Some(vec!["sleep".to_string(), "30".to_string()]);

        // clean up any leftover container from a previous failed run
        let _ = docker.remove(&spec.name, true).await;

        docker.create(&spec).await.expect("create");
        docker.start(&spec.name).await.expect("start");
        let state = docker
            .inspect(&spec.name)
            .await
            .expect("inspect")
            .expect("exists");
        assert!(state.running);
        docker
            .stop(&spec.name, Duration::from_secs(5))
            .await
            .expect("stop");
        docker.remove(&spec.name, true).await.expect("remove");
        assert!(docker.inspect(&spec.name).await.expect("inspect").is_none());
    }

    #[tokio::test]
    #[ignore = "needs a running docker daemon"]
    async fn inspect_missing_container_returns_none() {
        let docker = Docker::connect().expect("connect to docker socket");
        let result = docker
            .inspect("cl-docker-test-does-not-exist")
            .await
            .expect("inspect");
        assert!(result.is_none());
    }
}
