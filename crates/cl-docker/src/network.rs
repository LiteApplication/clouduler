//! Docker networks backing the container overlay.
//!
//! Docker does not build the network. `cl-net` already made the bridge with a
//! VXLAN device enslaved to it; docker is asked for a network that attaches to
//! it (`com.docker.network.bridge.name`) with the subnet and gateway from the
//! cluster IPAM, so containers land on the overlay, not a node-local island.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use bollard::models::{
    Ipam, IpamConfig, NetworkConnectRequest, NetworkCreateRequest, NetworkDisconnectRequest,
};
use bollard::query_parameters::InspectNetworkOptions;
use ipnet::Ipv6Net;

use crate::client::Docker;
use crate::error::{classify, DockerError, Result};

/// Label marking a network as ours, so sweeps skip hand-made ones.
pub const LABEL_MANAGED: &str = "clouduler.managed";
pub const LABEL_STACK: &str = "clouduler.stack";
pub const MANAGED_VALUE: &str = "true";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSpec {
    /// Docker network name, `<stack>_<network>`.
    pub name: String,
    /// Linux bridge to attach to, already created and carrying the VXLAN.
    pub bridge: String,
    pub subnet: String,
    pub gateway: Ipv4Addr,
    /// Underlay MTU minus VXLAN overhead. A wrong value silently drops large
    /// packets between nodes.
    pub mtu: u16,
    pub stack: String,
    /// Addresses docker's own IPAM must never hand out (a managed network's
    /// node addresses), reserved as auxiliary addresses.
    pub excluded: Vec<Ipv4Addr>,
    /// ULA /64 for the bridge's IPv6 side. Containers take their v6 addresses
    /// from docker IPAM, they are not pinned. `None` leaves the network v4 only.
    pub subnet_v6: Option<Ipv6Net>,
    /// The bridge's address inside `subnet_v6`; required when that is set.
    pub gateway_v6: Option<Ipv6Addr>,
}

/// The v6 `IpamConfig` entry for a network, when one is wanted.
fn ipam_config_v6(subnet: Option<Ipv6Net>, gateway: Option<Ipv6Addr>) -> Option<IpamConfig> {
    let subnet = subnet?;
    Some(IpamConfig {
        subnet: Some(subnet.to_string()),
        gateway: gateway.map(|g| g.to_string()),
        ..Default::default()
    })
}

/// The create request for an overlay-attached network (see `ensure_network`).
fn build_network_request(spec: &NetworkSpec) -> NetworkCreateRequest {
    let mut options = HashMap::new();
    options.insert(
        "com.docker.network.bridge.name".to_string(),
        spec.bridge.clone(),
    );
    // Docker would otherwise add masquerade and inter-container rules for a
    // bridge it does not own.
    options.insert(
        "com.docker.network.bridge.enable_ip_masquerade".to_string(),
        "false".to_string(),
    );
    options.insert(
        "com.docker.network.driver.mtu".to_string(),
        spec.mtu.to_string(),
    );

    let labels = HashMap::from([
        (LABEL_MANAGED.to_string(), MANAGED_VALUE.to_string()),
        (LABEL_STACK.to_string(), spec.stack.clone()),
    ]);

    let mut config = vec![IpamConfig {
        subnet: Some(spec.subnet.clone()),
        gateway: Some(spec.gateway.to_string()),
        auxiliary_addresses: (!spec.excluded.is_empty()).then(|| {
            spec.excluded
                .iter()
                .enumerate()
                .map(|(i, ip)| (format!("reserved{i}"), ip.to_string()))
                .collect()
        }),
        ..Default::default()
    }];
    config.extend(ipam_config_v6(spec.subnet_v6, spec.gateway_v6));

    NetworkCreateRequest {
        name: spec.name.clone(),
        driver: Some("bridge".to_string()),
        options: Some(options),
        labels: Some(labels),
        enable_ipv6: spec.subnet_v6.is_some().then_some(true),
        ipam: Some(Ipam {
            driver: Some("default".to_string()),
            config: Some(config),
            options: None,
        }),
        ..Default::default()
    }
}

/// The create request for a nat network, whose bridge docker owns.
fn build_nat_request(
    name: &str,
    owner: &str,
    subnet: &str,
    gateway: Ipv4Addr,
    subnet_v6: Option<Ipv6Net>,
    gateway_v6: Option<Ipv6Addr>,
) -> NetworkCreateRequest {
    let labels = HashMap::from([
        (LABEL_MANAGED.to_string(), MANAGED_VALUE.to_string()),
        (LABEL_STACK.to_string(), owner.to_string()),
    ]);
    let mut config = vec![IpamConfig {
        subnet: Some(subnet.to_string()),
        gateway: Some(gateway.to_string()),
        ..Default::default()
    }];
    config.extend(ipam_config_v6(subnet_v6, gateway_v6));
    NetworkCreateRequest {
        name: name.to_string(),
        driver: Some("bridge".to_string()),
        labels: Some(labels),
        enable_ipv6: subnet_v6.is_some().then_some(true),
        ipam: Some(Ipam {
            driver: Some("default".to_string()),
            config: Some(config),
            options: None,
        }),
        ..Default::default()
    }
}

impl Docker {
    /// Create the network if it is missing. Idempotent.
    ///
    /// An existing network is left as is: docker cannot change a subnet in place
    /// and deleting one with containers attached fails. Drift is reported so the
    /// operator can remove the stack and redeploy. The one exception is a missing
    /// IPv6 side: that is migrated by force (see `Docker::recreate_network`),
    /// since it is what makes a v4 only egress or nat network speak v6.
    pub async fn ensure_network(&self, spec: &NetworkSpec) -> Result<bool> {
        let request = build_network_request(spec);
        if let Some(existing) = self.inspect_network_opt(&spec.name).await? {
            if lacks_v6(&existing, spec.subnet_v6, spec.gateway_v6) {
                self.recreate_network(&spec.name, &existing, request)
                    .await?;
                return Ok(true);
            }
            return Ok(false);
        }
        self.create_network_request(request).await
    }

    async fn create_network_request(&self, request: NetworkCreateRequest) -> Result<bool> {
        match self.inner.create_network(request).await {
            Ok(_) => Ok(true),
            // Another node's daemon or our previous pass got there first.
            Err(e) if already_exists(&e) => Ok(false),
            Err(e) => Err(classify(e)),
        }
    }

    /// Replace a network that lacks the wanted IPv6 config, keeping its containers.
    ///
    /// Docker cannot add a subnet to a network, and removing one with endpoints
    /// fails. So each attached container is captured (IPv4 pin, interface name,
    /// aliases) and disconnected, the network removed and created from `request`,
    /// and every container reconnected as it was. Containers lose connectivity on
    /// it for the moment between, and any route installed in their netns for it;
    /// the reconcile pass that follows reinstalls those, as after a restart.
    ///
    /// The members are only known from the live network, so a pass that fails
    /// halfway must not lose them: before the old network is gone, any failure
    /// puts the detached containers back on it; after, create and reconnect are
    /// retried and a container that still cannot rejoin is reported as an error.
    /// Either way the caller fails and retries next pass, and the reconcile
    /// loop's attachment catch-up (`reconcile_egress_attachments`) re-attaches
    /// a running container to its nat or egress network if one stayed off.
    async fn recreate_network(
        &self,
        name: &str,
        existing: &bollard::models::NetworkInspect,
        request: NetworkCreateRequest,
    ) -> Result<()> {
        let mut members = Vec::new();
        for (id, ipv4) in pinned_members(existing) {
            members.push(self.capture_member(&id, name, ipv4).await);
        }
        tracing::info!(
            network = name,
            containers = members.len(),
            "recreating the docker network to add its ipv6 subnet"
        );
        let mut detached: Vec<&Member> = Vec::new();
        for member in &members {
            tracing::info!(network = name, container = %member.id, "disconnecting container");
            let disconnect = NetworkDisconnectRequest {
                container: member.id.clone(),
                force: Some(true),
            };
            match self.inner.disconnect_network(name, disconnect).await {
                Ok(()) => detached.push(member),
                Err(e) => match classify(e) {
                    DockerError::NotFound(_) => {}
                    other => {
                        self.restore_members(name, &detached).await;
                        return Err(other);
                    }
                },
            }
        }
        if let Err(e) = self.remove_network(name).await {
            self.restore_members(name, &detached).await;
            return Err(e);
        }
        tracing::info!(network = name, "creating the docker network with ipv6");
        let mut created = Ok(false);
        for attempt in 1..=REJOIN_ATTEMPTS {
            created = self.create_network_request(request.clone()).await;
            if created.is_ok() {
                break;
            }
            tracing::warn!(
                network = name,
                attempt,
                "creating the docker network failed"
            );
            tokio::time::sleep(REJOIN_BACKOFF).await;
        }
        created?;
        let mut stranded = Vec::new();
        for member in &members {
            if !self.rejoin(name, member).await {
                stranded.push(member.id.clone());
            }
        }
        if stranded.is_empty() {
            Ok(())
        } else {
            Err(DockerError::Other(format!(
                "containers {} could not rejoin the recreated network {name}",
                stranded.join(", ")
            )))
        }
    }

    /// A member's endpoint settings worth keeping, from its container inspect.
    /// Best effort: a container that vanished or hides them keeps just its pin.
    async fn capture_member(&self, id: &str, network: &str, ipv4: Option<Ipv4Addr>) -> Member {
        let mut member = Member {
            id: id.to_string(),
            ipv4,
            ifname: None,
            aliases: Vec::new(),
        };
        let Ok(details) = self.inner.inspect_container(id, None).await else {
            return member;
        };
        let endpoint = details
            .network_settings
            .and_then(|s| s.networks)
            .and_then(|mut n| n.remove(network));
        if let Some(endpoint) = endpoint {
            member.ifname = endpoint
                .driver_opts
                .and_then(|o| o.get(IFNAME_OPT).cloned());
            member.aliases = user_aliases(id, endpoint.aliases.unwrap_or_default());
        }
        member
    }

    /// Reconnect one member with its captured settings, retrying. Whether it
    /// ended up attached.
    async fn rejoin(&self, network: &str, member: &Member) -> bool {
        for attempt in 1..=REJOIN_ATTEMPTS {
            tracing::info!(network, container = %member.id, attempt, "reconnecting container");
            match self.connect_member(network, member).await {
                Ok(()) => return true,
                Err(DockerError::NotFound(_)) => return true,
                Err(e) => {
                    tracing::warn!(network, container = %member.id, error = %e, "reconnecting container failed");
                    tokio::time::sleep(REJOIN_BACKOFF).await;
                }
            }
        }
        false
    }

    /// Put detached containers back on the network that was not replaced.
    async fn restore_members(&self, network: &str, detached: &[&Member]) {
        for member in detached {
            if !self.rejoin(network, member).await {
                tracing::error!(network, container = %member.id, "container could not be put back on its network");
            }
        }
    }

    async fn connect_member(&self, network: &str, member: &Member) -> Result<()> {
        let request = NetworkConnectRequest {
            container: member.id.clone(),
            endpoint_config: endpoint_settings(
                member.ipv4,
                member.ifname.as_deref(),
                &member.aliases,
            ),
        };
        match self.inner.connect_network(network, request).await {
            Ok(()) => Ok(()),
            Err(e) if already_connected(&e) => Ok(()),
            Err(e) => Err(classify(e)),
        }
    }

    /// [`Docker::ensure_network`] for a managed private network, whose subnet and
    /// reserved addresses can change in the cluster config. Docker cannot alter
    /// them in place, so a network whose IPAM no longer matches the spec is
    /// removed and created anew, but only while no container is attached; with
    /// containers on it, it is left alone and the drift logged (the config PUT
    /// refuses a subnet change in that case, so this is a stale or hand edited
    /// network).
    pub async fn ensure_managed_network(&self, spec: &NetworkSpec) -> Result<bool> {
        if let Some(existing) = self.inspect_network_opt(&spec.name).await? {
            let drift = ipam_drift(&existing, spec);
            if drift.is_none() {
                forget_drift(&spec.name);
            }
            if let Some(drift) = drift {
                if network_in_use(&existing) {
                    // Reconciled every pass: say it once per distinct drift.
                    if first_report(&spec.name, &drift) {
                        tracing::warn!(
                            network = %spec.name,
                            expected_subnet = %spec.subnet,
                            %drift,
                            "the docker network of a managed network no longer matches its subnet or \
                             reserved addresses, but containers are attached; recreate it once they \
                             are stopped"
                        );
                    }
                    return Ok(false);
                }
                forget_drift(&spec.name);
                tracing::info!(
                    network = %spec.name,
                    subnet = %spec.subnet,
                    "recreating the docker network of a managed network whose subnet changed"
                );
                self.remove_network(&spec.name).await?;
            }
        }
        self.ensure_network(spec).await
    }

    /// Create a nat-kind cluster network if missing. Idempotent, but unlike
    /// `ensure_network` docker builds and owns the bridge: there is no VXLAN
    /// device or fixed egress interface, so plain bridge NAT is wanted.
    ///
    /// `subnet`/`gateway` are still pinned: a client reaching a route on the same
    /// node never leaves it (the kernel delivers the forwarded packet to the local
    /// proxy listener, skipping POSTROUTING), so the proxy sees the container's
    /// raw address. `cl-daemon`'s proxy wiring trusts that subnet, which only
    /// works if every node derives the same one deterministically.
    pub async fn ensure_nat_network(
        &self,
        name: &str,
        owner: &str,
        subnet: &str,
        gateway: Ipv4Addr,
        subnet_v6: Option<Ipv6Net>,
        gateway_v6: Option<Ipv6Addr>,
    ) -> Result<bool> {
        let request = build_nat_request(name, owner, subnet, gateway, subnet_v6, gateway_v6);
        if let Some(existing) = self.inspect_network_opt(name).await? {
            if lacks_v6(&existing, subnet_v6, gateway_v6) {
                self.recreate_network(name, &existing, request).await?;
                return Ok(true);
            }
            warn_on_nat_subnet_drift(name, subnet, subnet_v6, &existing);
            return Ok(false);
        }
        self.create_network_request(request).await
    }

    /// Attach an already-created container to a second network. Docker takes one
    /// network at create time (`HostConfig.network_mode`), so a service's egress
    /// network is always this second attachment (see `Docker::set_default_route`).
    ///
    /// `ipv4` pins the address like create-time `EndpointIpamConfig`; `None` lets
    /// docker pick, normal for an egress network.
    ///
    /// Reconnecting is a 403 from docker, which reads as success because the
    /// reconcile loop calls this on every create.
    pub async fn connect_network(
        &self,
        container: &str,
        network: &str,
        ipv4: Option<Ipv4Addr>,
    ) -> Result<()> {
        self.connect_network_named(container, network, ipv4, None)
            .await
    }

    /// `connect_network`, optionally naming the interface
    /// (`com.docker.network.endpoint.ifname`, docker 28+).
    pub async fn connect_network_named(
        &self,
        container: &str,
        network: &str,
        ipv4: Option<Ipv4Addr>,
        ifname: Option<&str>,
    ) -> Result<()> {
        let endpoint_config = endpoint_settings(ipv4, ifname, &[]);
        let request = NetworkConnectRequest {
            container: container.to_string(),
            endpoint_config,
        };
        match self.inner.connect_network(network, request).await {
            Ok(()) => Ok(()),
            Err(e) if already_connected(&e) => Ok(()),
            Err(e) => Err(classify(e)),
        }
    }

    /// Point a container's default route at `network`'s gateway.
    ///
    /// Docker gives only the primary (create-time) network the default route, and
    /// `GwPriority` exists only on newer daemons. So this finds the container's PID
    /// and replaces the default route in its network namespace from the host,
    /// needing only the daemon's own privileges, not a capability on the workload.
    pub async fn set_default_route(&self, container: &str, network: &str) -> Result<()> {
        let (gateway, gateway_v6) = self.network_gateway(network).await?;
        self.ip_route_in_netns(
            container,
            &["replace", "default", "via", &gateway.to_string()],
        )
        .await?;
        if let Some(gateway_v6) = gateway_v6 {
            self.ip_route_in_netns_v6(
                container,
                &["replace", "default", "via", &gateway_v6.to_string()],
            )
            .await?;
        }
        Ok(())
    }

    /// Keep traffic to `destinations` on the primary (overlay) attachment, via
    /// `gateway`, instead of the default route.
    ///
    /// After `set_default_route` moved the default to an egress network, its
    /// kill-switch drops anything not leaving through its interface, including the
    /// node addresses the reverse proxy answers on. A more specific `/32` route
    /// wins, keeping those reachable.
    pub async fn pin_routes(
        &self,
        container: &str,
        gateway: Ipv4Addr,
        destinations: &[Ipv4Addr],
    ) -> Result<()> {
        for destination in destinations {
            self.ip_route_in_netns(
                container,
                &[
                    "replace",
                    &format!("{destination}/32"),
                    "via",
                    &gateway.to_string(),
                ],
            )
            .await?;
        }
        Ok(())
    }

    /// Run each `ip route` argument list inside the container's network namespace.
    /// Stops at the first failure.
    pub async fn apply_netns_routes(&self, container: &str, routes: &[Vec<String>]) -> Result<()> {
        for route in routes {
            let args: Vec<&str> = route
                .iter()
                .map(String::as_str)
                .skip_while(|a| *a == "route")
                .collect();
            self.ip_route_in_netns(container, &args).await?;
        }
        Ok(())
    }

    /// `ip route <args>` run inside the container's network namespace from the host.
    async fn ip_route_in_netns(&self, container: &str, args: &[&str]) -> Result<()> {
        self.nsenter_ip_route(container, false, args).await
    }

    /// `ip -6 route <args>` run inside the container's network namespace.
    async fn ip_route_in_netns_v6(&self, container: &str, args: &[&str]) -> Result<()> {
        self.nsenter_ip_route(container, true, args).await
    }

    async fn nsenter_ip_route(&self, container: &str, v6: bool, args: &[&str]) -> Result<()> {
        let pid = self.container_pid(container).await?;

        let output = tokio::process::Command::new("nsenter")
            .args(["-t", &pid.to_string(), "-n", "ip"])
            .args(v6.then_some("-6"))
            .arg("route")
            .args(args)
            .output()
            .await
            .map_err(|e| DockerError::Other(format!("running nsenter for {container}: {e}")))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(DockerError::Other(format!(
                "nsenter route {} for {container} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr)
            )))
        }
    }

    /// The network's IPv4 gateway and, when it has an IPv6 side, that gateway.
    async fn network_gateway(&self, network: &str) -> Result<(Ipv4Addr, Option<Ipv6Addr>)> {
        let details = self
            .inner
            .inspect_network(network, None::<InspectNetworkOptions>)
            .await
            .map_err(classify)?;
        gateways(&details)
            .ok_or_else(|| DockerError::Other(format!("network {network} has no ipv4 gateway")))
    }

    async fn container_pid(&self, container: &str) -> Result<i64> {
        let details = self
            .inner
            .inspect_container(container, None)
            .await
            .map_err(classify)?;
        details
            .state
            .and_then(|s| s.pid)
            .filter(|&pid| pid > 0)
            .ok_or_else(|| {
                DockerError::Other(format!("container {container} has no pid, is it running?"))
            })
    }

    /// The containers attached to `name` as `(container id, address)`. Empty when
    /// the network does not exist. Tells stacks sharing an egress bridge apart.
    pub async fn network_members(&self, name: &str) -> Result<Vec<(String, Ipv4Addr)>> {
        let Some(network) = self.inspect_network_opt(name).await? else {
            return Ok(Vec::new());
        };
        Ok(network
            .containers
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(id, member)| {
                let addr = member.ipv4_address?;
                let addr = addr.split('/').next()?.parse().ok()?;
                Some((id, addr))
            })
            .collect())
    }

    /// [`network_members`](Self::network_members) with each container's IPv6
    /// address on the network when it has one.
    pub async fn network_members_dual(
        &self,
        name: &str,
    ) -> Result<Vec<(String, Ipv4Addr, Option<Ipv6Addr>)>> {
        let Some(network) = self.inspect_network_opt(name).await? else {
            return Ok(Vec::new());
        };
        Ok(network
            .containers
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(id, member)| {
                let addr = member.ipv4_address?;
                let addr = addr.split('/').next()?.parse().ok()?;
                let v6 = member
                    .ipv6_address
                    .as_deref()
                    .and_then(|a| a.split('/').next())
                    .and_then(|a| a.parse().ok());
                Some((id, addr, v6))
            })
            .collect())
    }

    pub async fn network_exists(&self, name: &str) -> Result<bool> {
        Ok(self.inspect_network_opt(name).await?.is_some())
    }

    /// The linux bridge behind a docker network, `None` when it does not exist.
    /// A nat network's bridge is named by docker (`br-<id>`), which the NAT66
    /// rules need to match on.
    pub async fn network_bridge_name(&self, name: &str) -> Result<Option<String>> {
        Ok(self
            .inspect_network_opt(name)
            .await?
            .and_then(|n| bridge_of(&n)))
    }

    /// `inspect_network`, but `Ok(None)` when it does not exist.
    async fn inspect_network_opt(
        &self,
        name: &str,
    ) -> Result<Option<bollard::models::NetworkInspect>> {
        match self
            .inner
            .inspect_network(name, None::<InspectNetworkOptions>)
            .await
        {
            Ok(network) => Ok(Some(network)),
            Err(e) => match classify(e) {
                DockerError::NotFound(_) => Ok(None),
                other => Err(other),
            },
        }
    }

    /// Every overlay network this daemon still has, by name, so orphans (networks
    /// of removed stacks) can be swept: left behind they keep their subnet
    /// allocated in docker's IPAM, and a later stack handed the same subnet fails
    /// with a pool-overlap error.
    ///
    /// `exclude_stacks` are `LABEL_STACK` values owned by another reconciler
    /// (egress, wireguard), whose networks must not be mistaken for orphans.
    pub async fn list_managed_networks(&self, exclude_stacks: &[&str]) -> Result<Vec<String>> {
        let mut filters = HashMap::new();
        filters.insert(
            "label".to_string(),
            vec![format!("{LABEL_MANAGED}={MANAGED_VALUE}")],
        );
        let options = bollard::query_parameters::ListNetworksOptionsBuilder::default()
            .filters(&filters)
            .build();

        let networks = self
            .inner
            .list_networks(Some(options))
            .await
            .map_err(classify)?;
        Ok(networks
            .into_iter()
            .filter(|n| {
                n.labels
                    .as_ref()
                    .and_then(|labels| labels.get(LABEL_STACK))
                    .is_none_or(|stack| !exclude_stacks.contains(&stack.as_str()))
            })
            .filter_map(|n| n.name)
            .collect())
    }

    /// Names of the networks labelled as belonging to `stack` (`LABEL_STACK`), for
    /// reconcilers with their own label (egress and nat use `_cluster`) to find
    /// their leftovers.
    pub async fn list_networks_of_stack(&self, stack: &str) -> Result<Vec<String>> {
        let mut filters = HashMap::new();
        filters.insert(
            "label".to_string(),
            vec![
                format!("{LABEL_MANAGED}={MANAGED_VALUE}"),
                format!("{LABEL_STACK}={stack}"),
            ],
        );
        let options = bollard::query_parameters::ListNetworksOptionsBuilder::default()
            .filters(&filters)
            .build();
        let networks = self
            .inner
            .list_networks(Some(options))
            .await
            .map_err(classify)?;
        Ok(networks.into_iter().filter_map(|n| n.name).collect())
    }

    /// Remove a network. A missing one is success; one still in use is reported so
    /// a sweeper can wait rather than pull it from under a running container.
    pub async fn remove_network(&self, name: &str) -> Result<()> {
        match self.inner.remove_network(name).await {
            Ok(()) => Ok(()),
            Err(e) => match classify(e) {
                DockerError::NotFound(_) => Ok(()),
                other => Err(other),
            },
        }
    }
}

/// Logs loudly when an existing nat network lacks the subnet clouduler would now
/// pin it to.
///
/// Docker cannot change a subnet in place, so this cannot self heal: the network
/// predates the pinning (see `ensure_nat_network`) and every route gated on the
/// same-node trust will 403 a same-node peer until an operator removes the stack,
/// deletes the docker network by hand, and lets it be recreated.
fn warn_on_nat_subnet_drift(
    name: &str,
    expected: &str,
    expected_v6: Option<Ipv6Net>,
    existing: &bollard::models::NetworkInspect,
) {
    if let (Some(want), Some(have)) = (expected_v6, v6_config(existing)) {
        // A missing v6 side is migrated; a different one cannot be, short of
        // a rename of the derivation, so only say so.
        if have.subnet.as_deref() != Some(want.to_string().as_str()) {
            tracing::warn!(
                network = name,
                expected_subnet_v6 = %want,
                actual_subnet_v6 = have.subnet.as_deref().unwrap_or("unknown"),
                "nat network's live ipv6 subnet does not match the one clouduler derives; its \
                 NAT66 rules will not cover it until the docker network is removed and recreated"
            );
        }
    }
    let actual = v4_config(existing).and_then(|c| c.subnet.as_deref());
    if actual != Some(expected) {
        tracing::warn!(
            network = name,
            expected_subnet = expected,
            actual_subnet = actual.unwrap_or("unknown"),
            "nat network's live subnet does not match the one clouduler now pins nat networks \
             to; same-node peers on it will be rejected by gated proxy routes until the docker \
             network is removed and recreated"
        );
    }
}

/// Whether the live IPAM (subnet, gateway, auxiliary addresses) differs from
/// what `spec` would create.
#[cfg(test)]
fn ipam_drifted(existing: &bollard::models::NetworkInspect, spec: &NetworkSpec) -> bool {
    ipam_drift(existing, spec).is_some()
}

/// Drifts already logged, per docker network name, so a persistent one is
/// reported once instead of on every reconcile pass.
static REPORTED_DRIFT: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

/// True the first time `drift` is seen for `network` (or when it changed).
fn first_report(network: &str, drift: &str) -> bool {
    let mut seen = REPORTED_DRIFT.lock().unwrap_or_else(|e| e.into_inner());
    match seen.iter_mut().find(|(n, _)| n == network) {
        Some((_, d)) if d == drift => false,
        Some((_, d)) => {
            *d = drift.to_string();
            true
        }
        None => {
            seen.push((network.to_string(), drift.to_string()));
            true
        }
    }
}

fn forget_drift(network: &str) {
    let mut seen = REPORTED_DRIFT.lock().unwrap_or_else(|e| e.into_inner());
    seen.retain(|(n, _)| n != network);
}

/// What differs between the live IPAM and `spec`, or `None` when they match.
fn ipam_drift(existing: &bollard::models::NetworkInspect, spec: &NetworkSpec) -> Option<String> {
    let config = v4_config(existing);
    let Some(config) = config else {
        return Some("no ipam config".to_string());
    };
    let reserved: std::collections::BTreeSet<String> = config
        .auxiliary_addresses
        .iter()
        .flat_map(|aux| aux.values().cloned())
        .collect();
    let wanted: std::collections::BTreeSet<String> =
        spec.excluded.iter().map(|ip| ip.to_string()).collect();
    let mut diffs = Vec::new();
    if config.subnet.as_deref() != Some(spec.subnet.as_str()) {
        diffs.push(format!("subnet {:?} != {}", config.subnet, spec.subnet));
    }
    let gateway = spec.gateway.to_string();
    if config.gateway.as_deref() != Some(gateway.as_str()) {
        diffs.push(format!("gateway {:?} != {gateway}", config.gateway));
    }
    if reserved != wanted {
        diffs.push(format!("reserved {reserved:?} != {wanted:?}"));
    }
    if lacks_v6(existing, spec.subnet_v6, spec.gateway_v6) {
        diffs.push(format!(
            "ipv6 {:?} != {:?}",
            v6_config(existing).and_then(|c| c.subnet.clone()),
            spec.subnet_v6
        ));
    }
    (!diffs.is_empty()).then(|| diffs.join("; "))
}

fn ipam_configs(existing: &bollard::models::NetworkInspect) -> &[IpamConfig] {
    existing
        .ipam
        .as_ref()
        .and_then(|ipam| ipam.config.as_deref())
        .unwrap_or_default()
}

fn is_v6_config(config: &IpamConfig) -> bool {
    config.subnet.as_deref().is_some_and(|s| s.contains(':'))
}

/// The IPv4 entry of the live IPAM. Docker keeps v4 and v6 in one list, in no
/// order we can rely on.
fn v4_config(existing: &bollard::models::NetworkInspect) -> Option<&IpamConfig> {
    ipam_configs(existing).iter().find(|c| !is_v6_config(c))
}

fn v6_config(existing: &bollard::models::NetworkInspect) -> Option<&IpamConfig> {
    ipam_configs(existing).iter().find(|c| is_v6_config(c))
}

/// Whether a network that should have an IPv6 side lacks it: IPv6 disabled, no
/// v6 subnet, or a different subnet or gateway. False when none is wanted, so a
/// network is never flapped back to v4 only.
fn lacks_v6(
    existing: &bollard::models::NetworkInspect,
    subnet: Option<Ipv6Net>,
    gateway: Option<Ipv6Addr>,
) -> bool {
    let Some(subnet) = subnet else {
        return false;
    };
    let Some(config) = v6_config(existing) else {
        return true;
    };
    existing.enable_ipv6 != Some(true)
        || config.subnet.as_deref() != Some(subnet.to_string().as_str())
        || gateway.is_some_and(|g| config.gateway.as_deref() != Some(g.to_string().as_str()))
}

/// The v4 and v6 gateways of a live network; `None` without a v4 one.
fn gateways(existing: &bollard::models::NetworkInspect) -> Option<(Ipv4Addr, Option<Ipv6Addr>)> {
    let v4 = v4_config(existing)?.gateway.as_deref()?.parse().ok()?;
    let v6 = v6_config(existing)
        .and_then(|c| c.gateway.as_deref())
        .and_then(|g| g.split('/').next()?.parse().ok());
    Some((v4, v6))
}

/// Docker's `ifname` endpoint driver option, which names the interface in the container.
const IFNAME_OPT: &str = "com.docker.network.endpoint.ifname";

/// How often a recreated network's create and each reconnect are tried, and the
/// pause between tries (docker is often still releasing the old bridge).
const REJOIN_ATTEMPTS: u32 = 3;
const REJOIN_BACKOFF: std::time::Duration = std::time::Duration::from_millis(500);

/// A container attached to a network about to be recreated, with what it takes
/// to reconnect it as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    id: String,
    ipv4: Option<Ipv4Addr>,
    ifname: Option<String>,
    aliases: Vec<String>,
}

/// The aliases a user or stack set: docker also lists the container's short id,
/// which it re-adds itself.
fn user_aliases(id: &str, aliases: Vec<String>) -> Vec<String> {
    aliases
        .into_iter()
        .filter(|a| a.len() < 12 || !id.starts_with(a.as_str()))
        .collect()
}

/// Endpoint settings for a connect request, `None` when there is nothing to set.
fn endpoint_settings(
    ipv4: Option<Ipv4Addr>,
    ifname: Option<&str>,
    aliases: &[String],
) -> Option<bollard::models::EndpointSettings> {
    if ipv4.is_none() && ifname.is_none() && aliases.is_empty() {
        return None;
    }
    Some(bollard::models::EndpointSettings {
        ipam_config: ipv4.map(|ip| bollard::models::EndpointIpamConfig {
            ipv4_address: Some(ip.to_string()),
            ..Default::default()
        }),
        driver_opts: ifname.map(|n| HashMap::from([(IFNAME_OPT.to_string(), n.to_string())])),
        aliases: (!aliases.is_empty()).then(|| aliases.to_vec()),
        ..Default::default()
    })
}

/// The attached containers with their IPv4 pins, for reconnecting after a
/// network is recreated.
fn pinned_members(existing: &bollard::models::NetworkInspect) -> Vec<(String, Option<Ipv4Addr>)> {
    let mut members: Vec<_> = existing
        .containers
        .iter()
        .flatten()
        .map(|(id, m)| {
            let ip = m
                .ipv4_address
                .as_deref()
                .and_then(|a| a.split('/').next()?.parse().ok());
            (id.clone(), ip)
        })
        .collect();
    members.sort();
    members
}

fn network_in_use(existing: &bollard::models::NetworkInspect) -> bool {
    existing.containers.as_ref().is_some_and(|c| !c.is_empty())
}

/// Docker answers a duplicate create with a 409 and an untyped message.
/// A network's bridge name: the one pinned with `com.docker.network.bridge.name`,
/// else docker's default `br-` plus the first 12 characters of the network id.
fn bridge_of(network: &bollard::models::NetworkInspect) -> Option<String> {
    if let Some(name) = network
        .options
        .as_ref()
        .and_then(|o| o.get("com.docker.network.bridge.name"))
    {
        return Some(name.clone());
    }
    let id = network.id.as_deref()?;
    (id.len() >= 12).then(|| format!("br-{}", &id[..12]))
}

fn already_exists(err: &bollard::errors::Error) -> bool {
    match err {
        bollard::errors::Error::DockerResponseServerError {
            status_code,
            message,
        } => *status_code == 409 || message.contains("already exists"),
        _ => false,
    }
}

/// Reconnecting a connected container is a 403 with the container id only in the message.
fn already_connected(err: &bollard::errors::Error) -> bool {
    match err {
        bollard::errors::Error::DockerResponseServerError {
            status_code,
            message,
        } => *status_code == 403 || message.contains("already exists in network"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bridge_is_the_pinned_name_or_docker_s_default() {
        let mut net = bollard::models::NetworkInspect {
            id: Some("0123456789abcdef0123".into()),
            ..Default::default()
        };
        assert_eq!(bridge_of(&net).as_deref(), Some("br-0123456789ab"));
        net.options = Some(HashMap::from([(
            "com.docker.network.bridge.name".to_string(),
            "clex-vpn".to_string(),
        )]));
        assert_eq!(bridge_of(&net).as_deref(), Some("clex-vpn"));
    }

    fn spec() -> NetworkSpec {
        NetworkSpec {
            name: "blog_default".into(),
            bridge: "cl-br-default".into(),
            subnet: "10.244.1.0/24".into(),
            gateway: Ipv4Addr::new(10, 244, 1, 1),
            mtu: 1450,
            stack: "blog".into(),
            excluded: Vec::new(),
            subnet_v6: None,
            gateway_v6: None,
        }
    }

    fn v6_spec() -> NetworkSpec {
        NetworkSpec {
            subnet_v6: Some("fd63:6c64:7200:f501::/64".parse().unwrap()),
            gateway_v6: Some("fd63:6c64:7200:f501::1".parse().unwrap()),
            ..spec()
        }
    }

    fn with_v6(
        mut net: bollard::models::NetworkInspect,
        subnet: &str,
        gateway: &str,
        enabled: bool,
    ) -> bollard::models::NetworkInspect {
        net.enable_ipv6 = Some(enabled);
        net.ipam
            .as_mut()
            .unwrap()
            .config
            .as_mut()
            .unwrap()
            .push(IpamConfig {
                subnet: Some(subnet.into()),
                gateway: Some(gateway.into()),
                ..Default::default()
            });
        net
    }

    #[test]
    fn a_v4_only_network_drifts_when_v6_is_wanted() {
        let v4 = inspected("10.244.1.0/24", "10.244.1.1", &[], 0);
        assert!(!ipam_drifted(&v4, &spec()));
        let d = ipam_drift(&v4, &v6_spec()).unwrap();
        assert!(d.contains("ipv6"), "{d}");
        assert!(lacks_v6(&v4, v6_spec().subnet_v6, v6_spec().gateway_v6));
        assert!(!lacks_v6(&v4, None, None));
    }

    #[test]
    fn a_matching_v6_side_is_not_drift_whatever_the_config_order() {
        let net = with_v6(
            inspected("10.244.1.0/24", "10.244.1.1", &[], 0),
            "fd63:6c64:7200:f501::/64",
            "fd63:6c64:7200:f501::1",
            true,
        );
        assert!(!ipam_drifted(&net, &v6_spec()));
        // A v6-only-first listing must not be mistaken for the v4 config.
        let mut swapped = net.clone();
        swapped
            .ipam
            .as_mut()
            .unwrap()
            .config
            .as_mut()
            .unwrap()
            .reverse();
        assert!(!ipam_drifted(&swapped, &v6_spec()));
        // Not wanted: an existing v6 side is left alone.
        assert!(!ipam_drifted(&net, &spec()));
    }

    #[test]
    fn a_wrong_or_disabled_v6_side_drifts() {
        let base = inspected("10.244.1.0/24", "10.244.1.1", &[], 0);
        let other = with_v6(
            base.clone(),
            "fd63:6c64:7200:f502::/64",
            "fd63:6c64:7200:f502::1",
            true,
        );
        assert!(ipam_drifted(&other, &v6_spec()));
        let off = with_v6(
            base,
            "fd63:6c64:7200:f501::/64",
            "fd63:6c64:7200:f501::1",
            false,
        );
        assert!(ipam_drifted(&off, &v6_spec()));
    }

    #[test]
    fn the_gateways_are_read_per_family() {
        let net = with_v6(
            inspected("10.244.1.0/24", "10.244.1.1", &[], 0),
            "fd63:6c64:7200:f501::/64",
            "fd63:6c64:7200:f501::1",
            true,
        );
        assert_eq!(
            gateways(&net),
            Some((
                Ipv4Addr::new(10, 244, 1, 1),
                Some("fd63:6c64:7200:f501::1".parse().unwrap())
            ))
        );
        assert_eq!(
            gateways(&inspected("10.0.0.0/24", "10.0.0.1", &[], 0)),
            Some((Ipv4Addr::new(10, 0, 0, 1), None))
        );
    }

    #[test]
    fn requests_enable_ipv6_with_a_second_ipam_entry_only_when_wanted() {
        let v4 = build_network_request(&spec());
        assert_eq!(v4.enable_ipv6, None);
        assert_eq!(v4.ipam.unwrap().config.unwrap().len(), 1);

        let v6 = build_network_request(&v6_spec());
        assert_eq!(v6.enable_ipv6, Some(true));
        let config = v6.ipam.unwrap().config.unwrap();
        assert_eq!(config.len(), 2);
        assert_eq!(
            config[1].subnet.as_deref(),
            Some("fd63:6c64:7200:f501::/64")
        );
        assert_eq!(config[1].gateway.as_deref(), Some("fd63:6c64:7200:f501::1"));

        let nat = build_nat_request(
            "nat_x",
            "_cluster",
            "10.246.1.0/24",
            Ipv4Addr::new(10, 246, 1, 1),
            v6_spec().subnet_v6,
            v6_spec().gateway_v6,
        );
        assert_eq!(nat.enable_ipv6, Some(true));
        assert_eq!(nat.ipam.unwrap().config.unwrap().len(), 2);
    }

    #[test]
    fn members_are_recorded_with_their_ipv4_pins_for_the_reconnect() {
        let mut net = inspected("10.244.1.0/24", "10.244.1.1", &[], 0);
        net.containers = Some(HashMap::from([
            (
                "b".to_string(),
                bollard::models::EndpointResource {
                    ipv4_address: Some("10.244.1.7/24".into()),
                    ..Default::default()
                },
            ),
            ("a".to_string(), Default::default()),
        ]));
        assert_eq!(
            pinned_members(&net),
            vec![
                ("a".to_string(), None),
                ("b".to_string(), Some(Ipv4Addr::new(10, 244, 1, 7)))
            ]
        );
    }

    fn inspected(
        subnet: &str,
        gateway: &str,
        aux: &[&str],
        attached: usize,
    ) -> bollard::models::NetworkInspect {
        bollard::models::NetworkInspect {
            ipam: Some(Ipam {
                config: Some(vec![IpamConfig {
                    subnet: Some(subnet.into()),
                    gateway: Some(gateway.into()),
                    auxiliary_addresses: Some(
                        aux.iter()
                            .enumerate()
                            .map(|(i, a)| (format!("reserved{i}"), a.to_string()))
                            .collect(),
                    ),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            containers: Some(
                (0..attached)
                    .map(|i| (format!("c{i}"), Default::default()))
                    .collect(),
            ),
            ..Default::default()
        }
    }

    #[test]
    fn a_managed_network_drifts_when_its_subnet_gateway_or_reserved_addresses_change() {
        let mut s = spec();
        s.excluded = vec![Ipv4Addr::new(10, 244, 1, 2)];
        assert!(!ipam_drifted(
            &inspected("10.244.1.0/24", "10.244.1.1", &["10.244.1.2"], 0),
            &s
        ));
        assert!(ipam_drifted(
            &inspected("10.244.2.0/24", "10.244.1.1", &["10.244.1.2"], 0),
            &s
        ));
        assert!(ipam_drifted(
            &inspected("10.244.1.0/24", "10.244.1.9", &["10.244.1.2"], 0),
            &s
        ));
        assert!(ipam_drifted(
            &inspected("10.244.1.0/24", "10.244.1.1", &["10.244.1.3"], 0),
            &s
        ));
        assert!(ipam_drifted(
            &inspected("10.244.1.0/24", "10.244.1.1", &[], 0),
            &s
        ));
        assert!(ipam_drifted(
            &bollard::models::NetworkInspect::default(),
            &s
        ));
    }

    #[test]
    fn a_persistent_drift_is_reported_once_until_it_changes() {
        let n = "MNG_test-dedupe";
        forget_drift(n);
        assert!(first_report(n, "a"));
        assert!(!first_report(n, "a"));
        assert!(first_report(n, "b"));
        forget_drift(n);
        assert!(first_report(n, "b"));
        forget_drift(n);
    }

    #[test]
    fn the_drift_names_what_differs() {
        let mut s = spec();
        s.excluded = vec![Ipv4Addr::new(10, 244, 1, 2)];
        let d = ipam_drift(&inspected("10.244.1.0/24", "10.244.1.1", &[], 1), &s).unwrap();
        assert!(d.contains("reserved") && !d.contains("subnet"), "{d}");
    }

    #[test]
    fn a_network_with_containers_attached_is_in_use() {
        assert!(!network_in_use(&inspected(
            "10.0.0.0/24",
            "10.0.0.1",
            &[],
            0
        )));
        assert!(network_in_use(&inspected(
            "10.0.0.0/24",
            "10.0.0.1",
            &[],
            1
        )));
    }

    #[test]
    fn a_conflict_response_reads_as_already_existing() {
        let err = bollard::errors::Error::DockerResponseServerError {
            status_code: 409,
            message: "network with name blog_default already exists".into(),
        };
        assert!(already_exists(&err));
    }

    #[test]
    fn other_server_errors_do_not_read_as_already_existing() {
        let err = bollard::errors::Error::DockerResponseServerError {
            status_code: 500,
            message: "boom".into(),
        };
        assert!(!already_exists(&err));
    }

    #[test]
    fn the_spec_carries_everything_needed_to_reach_the_overlay() {
        let spec = spec();
        // The bridge makes this an overlay network; without it docker makes its
        // own bridge and containers on two nodes cannot see each other.
        assert!(!spec.bridge.is_empty());
        assert!(spec.mtu < 1500, "must leave room for the vxlan header");
    }

    #[test]
    fn endpoint_settings_keep_pin_ifname_and_aliases() {
        assert!(endpoint_settings(None, None, &[]).is_none());
        let e = endpoint_settings(
            Some("10.244.1.5".parse().unwrap()),
            Some("eth7"),
            &["web".to_string()],
        )
        .unwrap();
        assert_eq!(
            e.ipam_config.unwrap().ipv4_address.as_deref(),
            Some("10.244.1.5")
        );
        assert_eq!(e.driver_opts.unwrap()[IFNAME_OPT], "eth7");
        assert_eq!(e.aliases.unwrap(), vec!["web".to_string()]);
        // Aliases alone still produce a request.
        assert!(endpoint_settings(None, None, &["a".to_string()]).is_some());
    }

    #[test]
    fn the_short_container_id_is_not_a_user_alias() {
        let id = "0123456789abcdef0123";
        let aliases = vec!["web".into(), "0123456789ab".into(), id.into()];
        assert_eq!(user_aliases(id, aliases), vec!["web".to_string()]);
    }
}
