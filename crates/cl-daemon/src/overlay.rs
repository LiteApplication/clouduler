//! Wiring the container overlay into the daemon.
//!
//! What has to be true before a container can start on a stack network:
//!
//! 1. the network has a subnet, allocated once for the whole cluster;
//! 2. this node has a bridge holding that subnet's gateway address, with a
//!    VXLAN device enslaved to it and an FDB entry per peer node;
//! 3. docker has a network attached to that bridge, so a container it places
//!    lands on the overlay rather than on a node-local island of its own.
//!
//! Step 1 is the leader's job, through raft, because two nodes allocating
//! independently would hand out the same subnet. Steps 2 and 3 are every
//! node's own job, and are idempotent: the loop re-runs them on a timer and on
//! restart, and doing them twice changes nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use cl_config::{ClusterConfig, NetworkKind, StackFile};
use cl_docker::NetworkSpec;
use cl_net::container_net::container_docker_name;
use cl_net::ipam::{is_managed_key, managed_key, DEFAULT_OVERLAY_NET, DEFAULT_SUBNET_PREFIX};
use cl_net::managed::{node_port_mac, port_peer_name, port_veth_name, reconcile_peer_routes};
use cl_net::vxlan::{allocate_vni, bridge_name, overlay_mtu, vxlan_name, Overlay, VxlanSpec};
use cl_net::Allocations;
use cl_raft::ids::InstanceId;
use cl_raft::node::ClusterNode;
use cl_raft::state::Request;
use cl_sched::run::overlay_name;
use ipnet::IpNet;
use tracing::{debug, info, warn};

/// How often the loop re-checks. The overlay only changes when a stack is
/// deployed or a node joins, so this is a safety net behind those, not the
/// primary path.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(10);

pub fn start(
    cfg: &ClusterConfig,
    node_name: &str,
    cluster: &Arc<ClusterNode>,
    docker: cl_docker::DockerHandle,
) -> tokio::task::JoinHandle<()> {
    let ctx = Context_ {
        node: node_name.to_string(),
        cluster: cluster.clone(),
        docker,
        boot_cfg: cfg.clone(),
    };

    tokio::spawn(async move { ctx.run().await })
}

struct Context_ {
    node: String,
    cluster: Arc<ClusterNode>,
    /// A live view rather than a snapshot: a node started before dockerd was
    /// up, or reconnected later, picks the overlay work back up without a
    /// restart.
    docker: cl_docker::DockerHandle,
    boot_cfg: ClusterConfig,
}

/// Every other node's address on the internal network, used to fill in the
/// VXLAN FDB. Recomputed on every reconcile tick from whatever config is
/// currently live, so a node that joins after this one started still gets an
/// FDB entry without a restart.
fn peers_of(cfg: &ClusterConfig, node_name: &str) -> BTreeSet<Ipv4Addr> {
    cfg.nodes
        .iter()
        .filter(|(name, _)| name.as_str() != node_name)
        .filter_map(|(_, node)| match cfg.internal_ip(node) {
            Some(IpAddr::V4(ip)) => Some(ip),
            _ => None,
        })
        .collect()
}

/// The subnets the overlay pool must not overlap, or a container's route to a
/// peer node collides with its route to another container.
fn cluster_subnets_of(cfg: &ClusterConfig) -> Vec<IpNet> {
    // A container network's `subnet` is the range routed through its router,
    // not one the nodes live in; it must not reserve (or, as `0.0.0.0/0`, starve)
    // the overlay pool, so only subnetted networks of other kinds count.
    cfg.networks
        .values()
        .filter(|n| n.kind != NetworkKind::Container)
        .filter_map(|n| n.subnet)
        .collect()
}

/// One managed network this node implements: what its bridge, tunnel and
/// docker network are built from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedLocal {
    pub name: String,
    pub subnet: ipnet::Ipv4Net,
    /// x
    pub node_addr: Option<Ipv4Addr>,
    /// The addresses of the other nodes on the network, which this node
    /// routes through its node port.
    pub peer_addrs: BTreeSet<Ipv4Addr>,
    /// Every node address on the network, for docker's IPAM to leave alone.
    pub reserved: Vec<Ipv4Addr>,
    /// Internal addresses of the other nodes implementing the network: its tunnel peers.
    pub peers: BTreeSet<Ipv4Addr>,
}

/// The managed networks `node` implements (it lists them, with or without an address).
pub fn managed_local(cfg: &ClusterConfig, node: &str) -> Vec<ManagedLocal> {
    let Some(me) = cfg.node(node) else {
        return Vec::new();
    };
    cfg.managed_networks()
        .into_iter()
        .filter_map(|(name, _, subnet)| {
            match me.network.get(name)? {
                cl_config::NodeAddress::Ip(IpAddr::V4(_)) | cl_config::NodeAddress::None => {}
                _ => return None,
            }
            let node_addr = cfg.node_address_on(node, name);
            let gateway = cl_config::managed_gateway(subnet);
            let mut reserved: Vec<Ipv4Addr> = cfg
                .managed_node_addresses(name)
                .into_values()
                .filter(|ip| *ip != gateway && subnet.contains(ip))
                .collect();
            reserved.sort();
            let peer_addrs = cfg
                .managed_node_addresses(name)
                .into_iter()
                .filter(|(other, ip)| *other != node && *ip != gateway && subnet.contains(ip))
                .map(|(_, ip)| ip)
                .collect();
            let peers = cfg
                .nodes
                .iter()
                .filter(|(other, n)| other.as_str() != node && n.network.contains_key(name))
                .filter_map(|(_, n)| match cfg.internal_ip(n) {
                    Some(IpAddr::V4(ip)) => Some(ip),
                    _ => None,
                })
                .collect();
            Some(ManagedLocal {
                name: name.to_string(),
                subnet,
                node_addr,
                peer_addrs,
                reserved,
                peers,
            })
        })
        .collect()
}

/// What the leader must hold in the address book for one managed network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedWant {
    pub subnet: ipnet::Ipv4Net,
    /// Addresses no instance may take: network, broadcast, gateway, node addresses.
    pub excluded: BTreeSet<Ipv4Addr>,
    /// Every instance whose service lists the network.
    pub instances: BTreeSet<InstanceId>,
}

/// The managed networks of the live config with the instances that need an
/// address on each, keyed by allocation key (`cl_net::managed_key`). Every
/// managed network is present, instances or not.
pub fn managed_wants(
    state: &cl_raft::state::ClusterState,
    cfg: &ClusterConfig,
) -> BTreeMap<String, ManagedWant> {
    let mut out: BTreeMap<String, ManagedWant> = cfg
        .managed_networks()
        .into_iter()
        .map(|(name, _, subnet)| {
            (
                managed_key(name),
                ManagedWant {
                    subnet,
                    excluded: cfg.managed_reserved(name),
                    instances: BTreeSet::new(),
                },
            )
        })
        .collect();
    if out.is_empty() {
        return out;
    }
    for (name, stack) in &state.stacks {
        let Ok(file) = StackFile::parse_shared(&stack.spec) else {
            continue;
        };
        for assignment in state.assignments.values() {
            if assignment.instance.stack != *name {
                continue;
            }
            for net in file.managed_attachments(cfg, &assignment.instance.service) {
                if let Some(want) = out.get_mut(&managed_key(net)) {
                    want.instances.insert(assignment.instance.clone());
                }
            }
        }
    }
    out
}

/// Bring the managed entries of the address book in line with `wants`: drop
/// networks no longer managed, keep subnet and excluded addresses current,
/// release instances that are gone and allocate for new ones. Returns whether
/// the book changed.
fn apply_managed(allocations: &mut Allocations, wants: &BTreeMap<String, ManagedWant>) -> bool {
    let mut changed = false;
    let mut gone: Vec<String> = allocations
        .network_names()
        .filter(|key| is_managed_key(key) && !wants.contains_key(*key))
        .map(str::to_string)
        .collect();
    // A managed network that was renamed shows up as a new key over the very
    // subnet of one that vanished (subnets of managed networks never overlap):
    // it keeps the old one's addresses, so running containers keep theirs.
    for (key, want) in wants {
        if allocations.subnet(key).is_some() {
            continue;
        }
        let Some(position) = gone
            .iter()
            .position(|old| allocations.subnet(old) == Some(want.subnet))
        else {
            continue;
        };
        let old = gone.remove(position);
        if allocations.rename_managed_network(&old, key) {
            changed = true;
            info!(from = %old, to = %key, "moved a renamed managed network's addresses");
        }
    }
    for key in gone {
        allocations.release_network(&key);
        changed = true;
        info!(network = %key, "released a managed network that is no longer managed");
    }
    for (key, want) in wants {
        let sync = allocations.sync_managed_network(key, want.subnet, &want.excluded);
        changed |= sync.changed;
        for instance in &sync.evicted {
            warn!(network = %key, %instance, "an instance lost its managed network address");
        }
        let stale: Vec<InstanceId> = allocations
            .instances(key)
            .filter(|(id, _)| !want.instances.contains(*id))
            .map(|(id, _)| id.clone())
            .collect();
        for instance in stale {
            allocations.release_ip(key, &instance);
            changed = true;
        }
        for instance in &want.instances {
            if allocations.instance_ip(key, instance).is_some() {
                continue;
            }
            match allocations.allocate_ip(key, instance) {
                Ok(ip) => {
                    changed = true;
                    info!(network = %key, %instance, %ip, "allocated a managed network address");
                }
                Err(e) => {
                    warn!(network = %key, %instance, error = %e, "cannot allocate a managed network address")
                }
            }
        }
    }
    changed
}

/// The instances that sit on each container network's segment, keyed by the
/// segment's docker/allocation name (`CTN_<network>`): the router instance
/// (index 0 of the configured stack/service, only once it is assigned) and
/// every instance of a service that lists the network.
pub fn container_members(
    state: &cl_raft::state::ClusterState,
    cfg: &ClusterConfig,
) -> BTreeMap<String, BTreeSet<InstanceId>> {
    let mut out: BTreeMap<String, BTreeSet<InstanceId>> = cfg
        .container_networks()
        .map(|(name, _)| (container_docker_name(name), BTreeSet::new()))
        .collect();
    if out.is_empty() {
        return out;
    }
    for (name, c) in cfg.container_networks() {
        let router = InstanceId::new(c.stack.clone(), c.service.clone(), 0);
        if state.assignments.contains_key(&router) {
            out.entry(container_docker_name(name))
                .or_default()
                .insert(router);
        }
    }
    for (stack, stack_state) in &state.stacks {
        let Ok(file) = StackFile::parse_shared(&stack_state.spec) else {
            continue;
        };
        for service in file.services.keys() {
            for network in file.container_networks(service, cfg) {
                let members = out.entry(container_docker_name(&network)).or_default();
                for assignment in state.assignments.values() {
                    if assignment.instance.stack == *stack
                        && assignment.instance.service == *service
                    {
                        members.insert(assignment.instance.clone());
                    }
                }
            }
        }
    }
    out
}

/// Node names per container segment, for the leader's node-address
/// allocation. Every node of the config gets one on every segment.
fn container_node_names(cfg: &ClusterConfig) -> BTreeMap<String, BTreeSet<String>> {
    let nodes: BTreeSet<String> = cfg.nodes.keys().cloned().collect();
    cfg.container_networks()
        .map(|(name, _)| (container_docker_name(name), nodes.clone()))
        .collect()
}

/// Whether a stack network can only ever have containers on one node, so it needs
/// no cross-node VXLAN. True only for a public network's fallback overlay (see
/// `overlay_network_name`): a node without a per-node address for it is never a
/// placement candidate (`NodeState::implements_network`), so when at most one node
/// declares it nothing else can carry traffic, and a tunnel would force every
/// implementing node to need an internal-network address for no reason.
fn is_single_node_network(cfg: &ClusterConfig, network: &str) -> bool {
    let Some(net) = cfg.networks.get(network) else {
        return false;
    };
    if net.kind != NetworkKind::Public {
        return false;
    }
    cfg.nodes
        .values()
        .filter(|node| node.network.contains_key(network))
        .count()
        <= 1
}

impl Context_ {
    async fn run(self) {
        // Netlink needs CAP_NET_ADMIN. Without it the overlay cannot be built
        // at all, so say so once and clearly rather than warning every tick.
        let netlink = match rtnetlink::new_connection() {
            Ok((connection, handle, _)) => {
                tokio::spawn(connection);
                Some(Overlay::new(handle))
            }
            Err(e) => {
                warn!(error = %e, "no netlink access, containers needing an overlay network will not start");
                None
            }
        };

        let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
        loop {
            ticker.tick().await;
            if let Err(e) = self.reconcile(netlink.as_ref()).await {
                warn!(error = %e, "overlay reconcile failed");
            }
        }
    }

    async fn reconcile(&self, netlink: Option<&Overlay>) -> Result<()> {
        let state = self.cluster.snapshot().await;
        let cfg = crate::daemon::live_config(&state, &self.boot_cfg);

        // Recomputed from the live config every tick, not just once at boot,
        // so a node that gains an internal-network address, or a peer that
        // joins, is picked up without a restart. `None` no longer stops the
        // whole pass: a single-node overlay (see `is_single_node_network`)
        // needs no underlay address at all, so it must still be built even
        // when this node has none.
        let internal_ip = match cfg.node(&self.node).and_then(|node| cfg.internal_ip(node)) {
            Some(IpAddr::V4(ip)) => Some(ip),
            Some(IpAddr::V6(_)) => {
                // The VXLAN device is created with an IPv4 local address. An
                // IPv6 internal network is a real setup, just not one this
                // supports yet, and saying so beats failing later with a
                // netlink error.
                warn!("the internal network is ipv6, the overlay needs an ipv4 underlay");
                None
            }
            None => None,
        };
        let peers = peers_of(&cfg, &self.node);
        let cluster_subnets = cluster_subnets_of(&cfg);
        let managed_local = managed_local(&cfg, &self.node);

        // Every stack network the cluster knows about, with the instances on
        // it, and separately the ones with a container on this node. The
        // leader allocates for all of them, not just its own. `single_node`
        // tracks which of these overlays need no cross-node VXLAN tunnel at
        // all (see `is_single_node_network`).
        let mut all: BTreeMap<String, BTreeSet<InstanceId>> = BTreeMap::new();
        let mut mine = BTreeSet::new();
        let mut single_node: BTreeSet<String> = BTreeSet::new();
        let mut requested: BTreeMap<String, ipnet::Ipv4Net> = BTreeMap::new();

        for (name, stack) in &state.stacks {
            let Ok(file) = StackFile::parse_shared(&stack.spec) else {
                continue;
            };
            // Matches how the scheduler picks a network for a container.
            let Some(network) = cl_sched::run::overlay_network_name(&file, &cfg) else {
                continue;
            };
            let overlay = overlay_name(name, network);
            if let Some(subnet) = cl_sched::run::overlay_subnet_of(&file, &cfg) {
                requested.insert(overlay.clone(), subnet);
            }
            if is_single_node_network(&cfg, network) {
                single_node.insert(overlay.clone());
            }
            let instances = all.entry(overlay.clone()).or_default();

            for assignment in state.assignments.values() {
                if assignment.instance.stack != *name {
                    continue;
                }
                instances.insert(assignment.instance.clone());
                if assignment.node == self.node {
                    mine.insert(overlay.clone());
                }
            }
        }

        // Container-kind segments exist cluster-wide whether or not anything
        // runs on them yet, and on every node (each holds a host port there).
        for (segment, members) in container_members(&state, &cfg) {
            all.entry(segment.clone()).or_default().extend(members);
            mine.insert(segment);
        }
        let node_names = container_node_names(&cfg);

        let mut allocations = load_allocations(state.overlay.as_deref());
        if self.cluster.is_leader() {
            let managed = managed_wants(&state, &cfg);
            self.allocate_missing(
                &mut allocations,
                &all,
                &requested,
                &cluster_subnets,
                &node_names,
                &managed,
            )
            .await?;
        }

        if let Err(e) = self.sweep_orphans(netlink, &all, &managed_local).await {
            // A leftover network is a slow-burn problem (it only bites the
            // next stack unlucky enough to be handed its subnet), not a
            // reason to skip bringing up the networks that are wanted now.
            warn!(error = %e, "sweeping orphaned overlay networks failed");
        }

        for overlay in &mine {
            let needs_vxlan = !single_node.contains(overlay);
            if needs_vxlan && internal_ip.is_none() {
                debug!(network = %overlay, "this node has no address on the internal network yet, skipping this pass");
                continue;
            }
            if let Err(e) = self
                .ensure_network(
                    netlink,
                    &allocations,
                    overlay,
                    needs_vxlan,
                    internal_ip,
                    &peers,
                )
                .await
            {
                // One broken network must not stop the others being built.
                warn!(network = %overlay, error = %e, "cannot bring up the overlay network");
            }
        }

        // Managed networks live on the nodes that list an address on them,
        // whether or not a container runs here yet.
        for local in &managed_local {
            let Some(internal_ip) = internal_ip else {
                debug!(network = %local.name, "this node has no address on the internal network yet, skipping this pass");
                continue;
            };
            if let Err(e) = self
                .ensure_managed(netlink, &allocations, local, internal_ip)
                .await
            {
                warn!(network = %local.name, error = %e, "cannot bring up the managed network");
            }
        }

        // Networks this node still has a bridge for but runs nothing on. They
        // are not swept (that only happens once the stack is gone from the
        // whole cluster), and they keep the anycast gateway address on the
        // shared segment, so they go on answering ARP for it. They must answer
        // with the same MAC as everyone else or they hijack other nodes'
        // containers - see `cl_net::vxlan::gateway_mac`. A leftover tunnel
        // still needs its gateway frames kept local, too.
        if let Some(netlink) = netlink {
            for overlay in all.keys().filter(|overlay| !mine.contains(*overlay)) {
                if let Err(e) = netlink
                    .ensure_existing_bridge_mac(&bridge_name(overlay))
                    .await
                {
                    debug!(network = %overlay, error = %e, "could not pin a leftover bridge's mac");
                }
                if let Err(e) = netlink
                    .keep_gateway_frames_local(&bridge_name(overlay), &vxlan_name(overlay))
                    .await
                {
                    debug!(network = %overlay, error = %e, "could not filter a leftover vxlan device");
                }
            }
        }
        Ok(())
    }

    /// Tear down networks no live stack owns (docker network, bridge, VXLAN device).
    /// A leftover keeps its subnet in docker's IPAM forever; the allocator would
    /// eventually reuse it and fail with a pool-overlap error.
    async fn sweep_orphans(
        &self,
        netlink: Option<&Overlay>,
        wanted: &BTreeMap<String, BTreeSet<InstanceId>>,
        managed: &[ManagedLocal],
    ) -> Result<()> {
        let Some(docker) = self.docker.get().await else {
            return Ok(());
        };
        let implemented: BTreeSet<String> = managed
            .iter()
            .map(|m| cl_net::managed_docker_name(&m.name))
            .collect();
        for name in docker
            .list_managed_networks(&[crate::egress::OWNER])
            .await?
        {
            if let Some(network) = name.strip_prefix(cl_net::ipam::MANAGED_DOCKER_PREFIX) {
                // A managed network lives as long as this node implements it;
                // one it no longer does (the node dropped its address, the
                // network was deleted or renamed) goes, bridge and tunnel
                // too, once nothing is attached to it.
                if implemented.contains(&name) {
                    continue;
                }
                if let Err(e) = docker.remove_network(&name).await {
                    debug!(network = %name, error = %e, "managed network not removed yet");
                    continue;
                }
                if let Some(netlink) = netlink {
                    let key = managed_key(network);
                    netlink.teardown_host_port(&port_veth_name(&key)).await?;
                    netlink
                        .teardown(&bridge_name(&key), &vxlan_name(&key))
                        .await?;
                }
                info!(network = %name, "removed a managed network this node no longer implements");
                continue;
            }
            if wanted.contains_key(&name) {
                continue;
            }
            if let Err(e) = docker.remove_network(&name).await {
                // Still has containers attached, most likely: they haven't
                // been torn down yet, or this stale entry belongs to a
                // network name a live stack coincidentally reuses. Either
                // way, next tick is soon enough to try again.
                debug!(network = %name, error = %e, "orphaned overlay network not removed yet");
                continue;
            }
            if let Some(netlink) = netlink {
                netlink
                    .teardown(&bridge_name(&name), &vxlan_name(&name))
                    .await?;
            }
            info!(network = %name, "removed orphaned overlay network");
        }
        Ok(())
    }

    /// Allocate subnets and addresses and publish them. Done here, not left to docker,
    /// because internal DNS, proxy backends and published ports must name containers
    /// on other nodes.
    async fn allocate_missing(
        &self,
        allocations: &mut Allocations,
        networks: &BTreeMap<String, BTreeSet<InstanceId>>,
        requested: &BTreeMap<String, ipnet::Ipv4Net>,
        cluster_subnets: &[IpNet],
        node_names: &BTreeMap<String, BTreeSet<String>>,
        managed: &BTreeMap<String, ManagedWant>,
    ) -> Result<()> {
        let mut changed = false;

        // A network no longer belonging to any live stack frees its subnet
        // back to the pool, so it can be handed to a new stack instead of
        // sitting reserved forever for a name nothing will ever reconcile
        // again.
        let stale_networks: Vec<String> = allocations
            .network_names()
            .filter(|name| !networks.contains_key(*name) && !is_managed_key(name))
            .map(str::to_string)
            .collect();
        for network in stale_networks {
            allocations.release_network(&network);
            changed = true;
            info!(network = %network, "released an overlay subnet no longer in use");
        }

        // Pinned subnets first, so an automatic pick in this same pass cannot
        // take one before its owner has claimed it.
        for (network, subnet) in requested {
            if networks.contains_key(network) && allocations.subnet(network).is_none() {
                match allocations.allocate_network_in(network, Some(*subnet), cluster_subnets) {
                    Ok(_) => changed = true,
                    Err(e) => {
                        warn!(network = %network, %subnet, error = %e, "cannot claim the pinned subnet")
                    }
                }
            }
        }

        for (network, instances) in networks {
            if allocations.subnet(network).is_none() {
                allocations
                    .allocate_network_in(network, requested.get(network).copied(), cluster_subnets)
                    .with_context(|| format!("allocating a subnet for {network}"))?;
                changed = true;
                info!(
                    network = %network,
                    subnet = ?allocations.subnet(network),
                    "allocated an overlay subnet"
                );
            }

            // An instance that is gone gives its address back, so a stack
            // redeployed often does not exhaust the subnet.
            let stale: Vec<InstanceId> = allocations
                .instances(network)
                .filter(|(id, _)| !instances.contains(*id))
                .map(|(id, _)| id.clone())
                .collect();
            for instance in stale {
                allocations.release_ip(network, &instance);
                changed = true;
            }

            for instance in instances {
                if allocations.instance_ip(network, instance).is_some() {
                    continue;
                }
                let ip = allocations
                    .allocate_ip(network, instance)
                    .with_context(|| format!("allocating an address for {instance}"))?;
                changed = true;
                info!(network = %network, %instance, %ip, "allocated an overlay address");
            }

            // A container segment also gives each node its own host-port
            // address; nodes that left the config give theirs back.
            if let Some(nodes) = node_names.get(network) {
                let gone: Vec<String> = allocations
                    .node_ips(network)
                    .filter(|(node, _)| !nodes.contains(*node))
                    .map(|(node, _)| node.to_string())
                    .collect();
                for node in gone {
                    allocations.release_node_ip(network, &node);
                    changed = true;
                }
                for node in nodes {
                    if allocations.node_ip(network, node).is_some() {
                        continue;
                    }
                    let ip = allocations
                        .allocate_node_ip(network, node)
                        .with_context(|| {
                            format!("allocating a node address for {node} on {network}")
                        })?;
                    changed = true;
                    info!(network = %network, %node, %ip, "allocated a node address");
                }
            }
        }

        // Managed networks have their own subnet and are never swept with the
        // stack overlays; their pass releases the instances that went away.
        changed |= apply_managed(allocations, managed);

        if !changed {
            return Ok(());
        }

        let encoded =
            serde_json::to_string(allocations).context("encoding the overlay allocations")?;
        let response = self
            .cluster
            .submit(Request::SetOverlayAllocations {
                allocations: encoded,
            })
            .await?;
        if let Some(error) = response.error {
            warn!(%error, "could not publish the overlay allocations");
        }
        Ok(())
    }

    /// Bring one managed network up: bridge with the anycast gateway and this
    /// node's own address, the tunnel to the other implementing nodes, then
    /// the docker network (named `MNG_<network>`, which the orphan sweep keeps).
    async fn ensure_managed(
        &self,
        netlink: Option<&Overlay>,
        allocations: &Allocations,
        local: &ManagedLocal,
        internal_ip: Ipv4Addr,
    ) -> Result<()> {
        let key = managed_key(&local.name);
        let (Some(subnet), Some(gateway)) = (allocations.subnet(&key), allocations.gateway(&key))
        else {
            debug!(network = %local.name, "no managed subnet allocated yet");
            return Ok(());
        };
        let Some(netlink) = netlink else {
            return Ok(());
        };
        if let Some(other) = cl_net::vxlan::vni_collides(&key, allocations.network_names()) {
            anyhow::bail!(
                "managed network {} derives the same VXLAN VNI as {other}, and two networks on \
                 one VNI would share a layer 2 segment; not bringing it up, rename one",
                local.name
            );
        }
        let vni = allocate_vni(&key, &BTreeSet::new());
        let underlay = netlink
            .underlay_for(internal_ip)
            .await?
            .with_context(|| format!("no interface holds the internal address {internal_ip}"))?;
        let mtu = overlay_mtu(underlay.mtu, false);
        let bridge = bridge_name(&key);
        let vxlan = vxlan_name(&key);

        let bridge_index = netlink
            .ensure_bridge(&bridge, gateway, subnet.prefix_len(), mtu)
            .await?;
        // The node address is carried by the node port, with a MAC of its own,
        // never by the bridge (whose anycast MAC does not cross the tunnel).
        let vxlan_index = netlink
            .ensure_vxlan(&VxlanSpec {
                name: &vxlan,
                vni,
                underlay_index: underlay.index,
                underlay_ip: internal_ip,
                bridge_index,
                mtu,
            })
            .await?;
        netlink
            .reconcile_fdb(&vxlan, vxlan_index, &local.peers)
            .await?;
        if let Err(e) = netlink.keep_gateway_frames_local(&bridge, &vxlan).await {
            warn!(network = %local.name, error = %e, "cannot keep the gateway's own frames off the vxlan tunnel");
        }
        let (port, port_peer) = (port_veth_name(&key), port_peer_name(&key));
        match local.node_addr {
            Some(addr) => {
                netlink
                    .ensure_node_port(
                        &bridge,
                        &port,
                        &port_peer,
                        node_port_mac(&key, &self.node),
                        addr,
                    )
                    .await?;
                let peers = local.peer_addrs.clone();
                let port = port.clone();
                tokio::task::spawn_blocking(move || reconcile_peer_routes(&port, addr, &peers))
                    .await
                    .context("peer route task panicked")??;
            }
            None => netlink.teardown_host_port(&port).await?,
        }
        // Loose reverse path filtering: a forwarded connection's reply comes
        // back from the hosting node on the underlay while the client's own
        // route may point elsewhere.
        for iface in [&bridge, &underlay.name] {
            if let Err(e) =
                std::fs::write(format!("/proc/sys/net/ipv4/conf/{iface}/rp_filter"), b"2")
            {
                debug!(%iface, error = %e, "cannot loosen rp_filter");
            }
        }

        let Some(docker) = self.docker.get().await else {
            return Ok(());
        };
        let created = docker
            .ensure_managed_network(&NetworkSpec {
                name: cl_net::managed_docker_name(&local.name),
                bridge,
                subnet: subnet.to_string(),
                gateway,
                mtu,
                stack: "managed".to_string(),
                excluded: local.reserved.clone(),
                subnet_v6: None,
                gateway_v6: None,
            })
            .await?;
        if created {
            info!(network = %local.name, %subnet, vni, mtu, peers = local.peers.len(), "managed network up");
        }
        Ok(())
    }

    /// Bring one network up: bridge, (if `needs_vxlan`) vxlan + fdb, then the docker
    /// network. A single-node network skips vxlan/FDB and needs no internal address.
    async fn ensure_network(
        &self,
        netlink: Option<&Overlay>,
        allocations: &Allocations,
        overlay: &str,
        needs_vxlan: bool,
        internal_ip: Option<Ipv4Addr>,
        peers: &BTreeSet<Ipv4Addr>,
    ) -> Result<()> {
        // Nothing to do until the leader has allocated. On a follower that just
        // means waiting a tick.
        let (Some(subnet), Some(gateway)) =
            (allocations.subnet(overlay), allocations.gateway(overlay))
        else {
            debug!(network = %overlay, "no subnet allocated yet");
            return Ok(());
        };

        let bridge = bridge_name(overlay);
        let vxlan = vxlan_name(overlay);

        let Some(netlink) = netlink else {
            return Ok(());
        };

        // The VNI is derived from the network name rather than allocated, so
        // every node computes the same one without another round of
        // consensus. Meaningless off a vxlan device, so only computed - and
        // logged - when one is actually being built.
        //
        // No node can resolve a collision by perturbing the hash (see
        // `allocate_vni`): that needs a taken set all nodes agree on, and
        // renumbering a running network would cut its tunnel. Two stacks on
        // one VNI would instead be a single flooded L2 segment, so the one
        // that sorts later is refused until its stack is renamed.
        if needs_vxlan {
            if let Some(other) = cl_net::vxlan::vni_collides(overlay, allocations.network_names()) {
                anyhow::bail!(
                    "overlay network {overlay} derives the same VXLAN VNI as {other}, and two \
                     networks on one VNI would share a layer 2 segment; not bringing {overlay} \
                     up, rename its stack or network"
                );
            }
        }
        let vxlan_setup = needs_vxlan
            .then(|| internal_ip.context("a vxlan network needs this node's internal address"))
            .transpose()?
            .map(|ip| (ip, allocate_vni(overlay, &BTreeSet::new())));

        let mtu = if let Some((internal_ip, vni)) = vxlan_setup {
            let underlay = netlink.underlay_for(internal_ip).await?.with_context(|| {
                format!("no interface holds the internal address {internal_ip}")
            })?;
            let mtu = overlay_mtu(underlay.mtu, false);

            let bridge_index = netlink
                .ensure_bridge(&bridge, gateway, subnet.prefix_len(), mtu)
                .await?;
            let vxlan_index = netlink
                .ensure_vxlan(&VxlanSpec {
                    name: &vxlan,
                    vni,
                    underlay_index: underlay.index,
                    underlay_ip: internal_ip,
                    bridge_index,
                    mtu,
                })
                .await?;
            netlink.reconcile_fdb(&vxlan, vxlan_index, peers).await?;
            // Not fatal: containers work without it, it only stops this
            // node's own gateway traffic flooding every other node.
            if let Err(e) = netlink.keep_gateway_frames_local(&bridge, &vxlan).await {
                warn!(network = %overlay, error = %e, "cannot keep the gateway's own frames off the vxlan tunnel");
            }
            mtu
        } else {
            let mtu = cl_net::vxlan::DEFAULT_UNDERLAY_MTU;
            netlink
                .ensure_bridge(&bridge, gateway, subnet.prefix_len(), mtu)
                .await?;
            mtu
        };

        let Some(docker) = self.docker.get().await else {
            return Ok(());
        };
        let stack = overlay.split('_').next().unwrap_or(overlay).to_string();
        let created = docker
            .ensure_network(&NetworkSpec {
                name: overlay.to_string(),
                bridge: bridge.clone(),
                subnet: subnet.to_string(),
                gateway,
                mtu,
                stack,
                excluded: Vec::new(),
                subnet_v6: None,
                gateway_v6: None,
            })
            .await?;
        if created {
            info!(network = %overlay, %subnet, %bridge, vni = ?vxlan_setup.map(|(_, vni)| vni), mtu, "overlay network up");
        }
        Ok(())
    }
}

/// Decode the replicated address book, falling back to a fresh one.
///
/// A decode failure means the stored value is from an incompatible version.
/// Starting over is the only option, and it is survivable: the addresses are
/// re-derived, and containers pick them up on their next restart.
fn load_allocations(stored: Option<&str>) -> Allocations {
    let pool = DEFAULT_OVERLAY_NET;
    match stored {
        Some(raw) => serde_json::from_str(raw).unwrap_or_else(|e| {
            warn!(error = %e, "overlay allocations could not be decoded, starting a fresh address book");
            Allocations::new(pool, DEFAULT_SUBNET_PREFIX)
        }),
        None => Allocations::new(pool, DEFAULT_SUBNET_PREFIX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_address_book_starts_empty_rather_than_failing() {
        let allocations = load_allocations(None);
        assert!(allocations.subnet("blog_default").is_none());
    }

    #[test]
    fn a_stored_address_book_round_trips() {
        let mut original = load_allocations(None);
        original
            .allocate_network("blog_default", &[])
            .expect("allocates");
        let encoded = serde_json::to_string(&original).unwrap();

        let restored = load_allocations(Some(&encoded));
        assert_eq!(
            restored.subnet("blog_default"),
            original.subnet("blog_default")
        );
    }

    /// A corrupt or incompatible stored value must not wedge the daemon: the
    /// addresses can be re-derived, a node that refuses to start cannot.
    #[test]
    fn an_undecodable_address_book_falls_back_instead_of_panicking() {
        let allocations = load_allocations(Some("{not json"));
        assert!(allocations.subnet("blog_default").is_none());
    }

    /// Every node has to derive the same VNI for a network, or their VXLAN
    /// devices are on different segments and nothing reaches anything.
    #[test]
    fn the_vni_is_derived_from_the_name_so_every_node_agrees() {
        let a = allocate_vni("blog_default", &BTreeSet::new());
        let b = allocate_vni("blog_default", &BTreeSet::new());
        assert_eq!(a, b);
        assert_ne!(a, allocate_vni("shop_default", &BTreeSet::new()));
    }

    fn cfg() -> ClusterConfig {
        ClusterConfig::parse(include_str!("../../../examples/cluster.yaml"))
            .expect("example parses")
    }

    /// `wan` is declared by both n1 and n2 in the example config, so it needs
    /// a real cross-node overlay.
    #[test]
    fn a_public_network_two_nodes_implement_is_not_single_node() {
        assert!(!is_single_node_network(&cfg(), "wan"));
    }

    /// A public network only one node ever declares can never have a second
    /// replica placed anywhere else, so it needs no vxlan tunnel at all.
    #[test]
    fn a_public_network_only_one_node_implements_is_single_node() {
        let mut solo = cfg();
        solo.nodes.get_mut("n2").unwrap().network.remove("wan");
        assert!(is_single_node_network(&solo, "wan"));
    }

    /// An internal (subnetted) network is never treated as single-node, even
    /// with one node: it is exactly the network the vxlan underlay itself
    /// runs on.
    #[test]
    fn an_internal_network_is_never_single_node() {
        assert!(!is_single_node_network(&cfg(), "tailscale"));
    }

    #[test]
    fn an_unknown_network_is_not_single_node() {
        assert!(!is_single_node_network(&cfg(), "nonexistent"));
    }

    /// `peers_of`/`cluster_subnets_of` are recomputed every reconcile tick from
    /// whatever config is currently live (see `Context_::reconcile`), rather
    /// than frozen once at boot - this is what lets a node added after this
    /// one started get an FDB entry without a restart. Confirms a node absent
    /// from one config but present in another is picked up as soon as it's in
    /// the config handed in.
    #[test]
    fn peers_of_reflects_a_newly_added_node() {
        let mut without_n3 = cfg();
        without_n3.nodes.remove("n3");
        let before = peers_of(&without_n3, "n1");
        assert!(!before.contains(&Ipv4Addr::new(10, 10, 0, 3)));

        let after = peers_of(&cfg(), "n1");
        assert!(after.contains(&Ipv4Addr::new(10, 10, 0, 3)));
    }

    #[test]
    fn peers_of_excludes_the_node_itself() {
        let peers = peers_of(&cfg(), "n1");
        assert!(!peers.contains(&Ipv4Addr::new(10, 10, 0, 1)));
        assert!(peers.contains(&Ipv4Addr::new(10, 10, 0, 2)));
    }

    #[test]
    fn cluster_subnets_of_lists_every_networks_subnet() {
        let subnets = cluster_subnets_of(&cfg());
        assert!(subnets.contains(&"10.10.0.0/24".parse().unwrap()));
        assert!(subnets.contains(&"192.168.1.0/24".parse().unwrap()));
    }

    #[test]
    fn a_container_networks_routed_range_never_reserves_overlay_space() {
        let mut c = cfg();
        c.networks.get_mut("tailnet").unwrap().subnet = Some("0.0.0.0/0".parse().unwrap());
        let subnets = cluster_subnets_of(&c);
        assert!(subnets.iter().all(|s| s.prefix_len() > 0), "{subnets:?}");
        assert!(!subnets.contains(&"100.64.0.0/10".parse().unwrap()));
    }

    #[test]
    fn container_segments_list_the_router_and_the_clients() {
        use cl_raft::state::{ClusterState, Request};
        let c = cfg();
        let mut state = ClusterState::default();
        state.apply(&Request::UpsertNode(cl_raft::state::NodeState {
            name: "n1".into(),
            id: uuid::Uuid::new_v4(),
            role: cl_raft::state::Role::Manager,
            rpc_addr: "10.10.0.1:7373".parse().unwrap(),
            drives: Default::default(),
            availability: cl_raft::state::Availability::Active,
            labels: Default::default(),
            last_resort: false,
            egress_networks: Default::default(),
            networks: Default::default(),
            open_ports: Default::default(),
            open_all_ports: Default::default(),
            arch: Default::default(),
            binary_hash: Default::default(),
            ui_hash: Default::default(),
            started_at: Default::default(),
            node_pubkey: Default::default(),
            memory_total_bytes: Default::default(),
            gpus: Default::default(),
            images: Default::default(),
            version: Default::default(),
        }));
        let spec = |net: &str| {
            format!("networks:\n  {net}: {{}}\nservices:\n  app:\n    image: x\n    networks: [{net}]\n")
        };
        for (name, body) in [
            (
                "tailscale-router",
                "services:\n  tailscale:\n    image: x\n".to_string(),
            ),
            ("web", spec("tailnet")),
            ("other", spec("lan")),
        ] {
            state.apply(&Request::DeployStack {
                name: name.into(),
                spec: body,
                at: 0,
            });
        }
        let assign = |state: &mut ClusterState, stack: &str, service: &str| {
            state.apply(&Request::Assign {
                instance: InstanceId::new(stack, service, 0),
                node: "n1".into(),
                drives: BTreeSet::new(),
            });
        };
        // Nothing assigned yet: the segment exists but has no members.
        assert!(container_members(&state, &c)["CTN_tailnet"].is_empty());
        assign(&mut state, "tailscale-router", "tailscale");
        assign(&mut state, "web", "app");
        assign(&mut state, "other", "app");
        let members = &container_members(&state, &c)["CTN_tailnet"];
        assert_eq!(
            members.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
            vec!["tailscale-router.tailscale.0", "web.app.0"]
        );
    }

    fn managed_cfg() -> ClusterConfig {
        let mut cfg = cfg();
        cfg.networks.insert(
            "mgd".into(),
            serde_yaml::from_str("{ type: private, subnet: 192.168.32.0/24, managed: true }")
                .unwrap(),
        );
        cfg.nodes.get_mut("n1").unwrap().network.insert(
            "mgd".into(),
            cl_config::NodeAddress::Ip("192.168.32.2".parse().unwrap()),
        );
        cfg
    }

    fn managed_state(cfg: &ClusterConfig, replicas: u32) -> cl_raft::state::ClusterState {
        let spec =
            "networks:\n  mgd: {}\nservices:\n  web:\n    image: nginx\n    networks: [mgd]\n";
        let mut state = cl_raft::state::ClusterState::default();
        state.stacks.insert(
            "blog".into(),
            cl_raft::state::StackState {
                name: "blog".into(),
                spec: spec.into(),
                revision: 1,
                configs: Default::default(),
                secrets: Default::default(),
                used_configs: Default::default(),
                used_secrets: Default::default(),
                deployed_at: 0,
                previous_spec: None,
            },
        );
        for index in 0..replicas {
            let instance = InstanceId::new("blog", "web", index);
            state.assignments.insert(
                instance.clone(),
                cl_raft::state::Assignment {
                    instance,
                    node: "n1".into(),
                    desired: cl_raft::state::DesiredState::Running,
                    image_digest: None,
                    migration: None,
                },
            );
        }
        let _ = cfg;
        state
    }

    #[test]
    fn managed_local_lists_only_networks_the_node_has_an_address_on() {
        let mut cfg = managed_cfg();
        let n2 = cfg.nodes.get_mut("n2").expect("n2");
        n2.network.insert(
            "mgd".into(),
            cl_config::NodeAddress::Ip("192.168.32.3".parse().unwrap()),
        );
        let local = managed_local(&cfg, "n1");
        assert_eq!(local.len(), 1);
        let m = &local[0];
        assert_eq!(m.name, "mgd");
        assert_eq!(m.subnet.to_string(), "192.168.32.0/24");
        assert_eq!(m.node_addr, Some(Ipv4Addr::new(192, 168, 32, 2)));
        assert_eq!(
            m.reserved,
            vec![
                Ipv4Addr::new(192, 168, 32, 2),
                Ipv4Addr::new(192, 168, 32, 3)
            ]
        );
        // The tunnel peers are the other implementing node's internal address only.
        let n2_internal = match cfg.internal_ip(cfg.node("n2").unwrap()) {
            Some(IpAddr::V4(ip)) => ip,
            other => panic!("n2 has no internal address: {other:?}"),
        };
        assert_eq!(m.peers, BTreeSet::from([n2_internal]));
        // A listing without an address gets an automatic one from the top of
        // the subnet, distinct from the explicit ones and the gateway.
        let mut access = cfg.clone();
        access
            .nodes
            .get_mut("n1")
            .unwrap()
            .network
            .insert("mgd".into(), cl_config::NodeAddress::None);
        let local = managed_local(&access, "n1");
        assert_eq!(local.len(), 1);
        let auto = local[0].node_addr.expect("an automatic address");
        assert!(local[0].subnet.contains(&auto));
        assert_ne!(auto, Ipv4Addr::new(192, 168, 32, 3));
        assert_ne!(auto, Ipv4Addr::new(192, 168, 32, 1));
        assert_eq!(local[0].reserved.len(), 2);
        assert!(local[0].reserved.contains(&auto));
        assert_eq!(local[0].peers.len(), 1);
        // A node with no address on it, and an unknown node, implement nothing.
        let mut bare = cfg.clone();
        bare.nodes.get_mut("n1").unwrap().network.remove("mgd");
        assert!(managed_local(&bare, "n1").is_empty());
        assert!(managed_local(&cfg, "gone").is_empty());
        // An unmanaged cluster implements nothing.
        let plain = ClusterConfig::parse(include_str!("../../../examples/cluster.yaml")).unwrap();
        assert!(managed_local(&plain, "n1").is_empty());
    }

    #[test]
    fn managed_wants_lists_every_managed_network_and_its_instances() {
        let cfg = managed_cfg();
        let wants = managed_wants(&managed_state(&cfg, 2), &cfg);
        let want = &wants["@mgd"];
        assert_eq!(want.subnet.to_string(), "192.168.32.0/24");
        assert_eq!(want.instances.len(), 2);
        assert!(want.excluded.contains(&Ipv4Addr::new(192, 168, 32, 1)));
        assert!(want.excluded.contains(&Ipv4Addr::new(192, 168, 32, 2)));
        // No instances still lists the network, so its subnet is kept.
        assert!(managed_wants(&managed_state(&cfg, 0), &cfg)["@mgd"]
            .instances
            .is_empty());
        // An unmanaged cluster wants nothing.
        let plain = ClusterConfig::parse(include_str!("../../../examples/cluster.yaml")).unwrap();
        assert!(managed_wants(&managed_state(&cfg, 2), &plain).is_empty());
    }

    #[test]
    fn managed_allocation_follows_instances_and_is_never_swept_as_a_stack_overlay() {
        let cfg = managed_cfg();
        let mut book = Allocations::new(DEFAULT_OVERLAY_NET, DEFAULT_SUBNET_PREFIX);
        let wants = managed_wants(&managed_state(&cfg, 2), &cfg);
        assert!(apply_managed(&mut book, &wants));
        let a = book
            .instance_ip("@mgd", &InstanceId::new("blog", "web", 0))
            .unwrap();
        let b = book
            .instance_ip("@mgd", &InstanceId::new("blog", "web", 1))
            .unwrap();
        assert_eq!(a, Ipv4Addr::new(192, 168, 32, 3));
        assert_eq!(b, Ipv4Addr::new(192, 168, 32, 4));
        assert!(!apply_managed(&mut book, &wants), "idempotent");

        // A scaled-in instance gives its address back.
        let fewer = managed_wants(&managed_state(&cfg, 1), &cfg);
        assert!(apply_managed(&mut book, &fewer));
        assert!(book
            .instance_ip("@mgd", &InstanceId::new("blog", "web", 1))
            .is_none());
        assert_eq!(
            book.instance_ip("@mgd", &InstanceId::new("blog", "web", 0)),
            Some(a)
        );

        // Unmanaging the network drops its entry.
        assert!(apply_managed(&mut book, &BTreeMap::new()));
        assert!(book.subnet("@mgd").is_none());
    }
}
