//! Wiring egress and wireguard networks into the daemon: for every such network
//! this node has a host interface address for, keep its bridge, its kill-switch
//! iptables rules and its docker network up.
//!
//! Unlike `overlay`, this needs no leader-side allocation or per-instance
//! bookkeeping: the bridge's subnet is derived from the network's name alone
//! (`cl_net::egress::egress_subnet`), so every node computes it independently,
//! and the network is brought up whether or not anything is scheduled on it. That
//! is cheap, idempotent, and means a container placed here on the next sweep
//! already has somewhere to attach.
//!
//! The reconcile loop re-reads the cluster config from raft every tick
//! (`RECONCILE_INTERVAL`) rather than using the boot snapshot, so a newly added
//! egress network comes up on the next tick without a restart. See
//! `docs/live-config.md` for what applies live.
//!
//! A wireguard-kind network is an egress network whose interface clouduler itself
//! creates and configures, from a config imported through the api and stored as a
//! sealed secret (`cl_api::wireguard::wireguard_secret_name`). Once up, it is
//! indistinguishable from a plain egress interface to everything below (same
//! bridge, kill-switch and docker network). It additionally gets an ingress
//! ruleset for ports let in through the tunnel and forwarded to this node's own
//! address, where an already-published docker port bind picks them up.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use crate::host_v6::{self, route_plan, RoutePlan};
use crate::restrict::{names_to_resolve, restricted_stacks, restrictions, HostResolver};
use anyhow::{Context, Result};
use cl_api::wireguard::{wireguard_secret_name, WireguardIngressStore};
use cl_config::{ClusterConfig, InterfaceAddress, NetworkKind, NodeAddress, Protocol};
use cl_docker::{Docker, NetworkSpec};
use cl_firewall::egress::{
    container_input_plan, container_input_plan_v6, container_pools, container_pools_v6,
    egress_iptables_plan, egress_iptables_plan_v6, nat66_plan, overlay_pool, overlay_snat_plan,
    HostServices,
};
use cl_firewall::iptables::{apply_plan, ip6tables_available};
use cl_firewall::restrict::{
    forward_plan_wan_v6, forward_plan_with_wan, redirect_plan, Restriction, WanRestriction,
    FORWARD_CHAIN, REDIRECT_CHAIN,
};
use cl_firewall::wireguard::{
    wireguard_ingress_iptables_plan, wireguard_ingress_iptables_plan_v6, IngressRule,
};
use cl_net::egress::{
    egress_bridge_name, egress_docker_name, egress_gateway, egress_subnet, egress_subnet_v6,
    ensure_egress_bridge, nat_docker_name, nat_subnet, nat_subnet_v6, Wanted,
};
use cl_net::vxlan::Overlay;
use cl_net::wireguard::{ensure_wireguard_interface, parse_wg_quick, WireguardConfig};
use cl_raft::node::ClusterNode;
use cl_secret::{ClusterKey, Sealed};
use tracing::{debug, info, warn};

const RECONCILE_INTERVAL: Duration = Duration::from_secs(10);

/// Docker network label for cluster infrastructure that isn't owned by any
/// one stack, so a future per-stack sweep never mistakes it for orphaned.
pub const OWNER: &str = "_cluster";

/// Every egress or wireguard network this node implements, network name -> (kind,
/// address). For wireguard the interface name in the address is still the one in
/// `node.network`, but names a tunnel clouduler manages.
pub fn interfaces_of(
    cfg: &ClusterConfig,
    node_name: &str,
) -> BTreeMap<String, (NetworkKind, InterfaceAddress)> {
    let Some(node) = cfg.nodes.get(node_name) else {
        return BTreeMap::new();
    };
    cfg.networks
        .iter()
        .filter(|(_, net)| matches!(net.kind, NetworkKind::Egress | NetworkKind::Wireguard))
        .filter_map(|(name, net)| match node.network.get(name) {
            Some(NodeAddress::Interface(addr)) => Some((name.clone(), (net.kind, addr.clone()))),
            _ => None,
        })
        .collect()
}

/// The interface a network's traffic should leave through right now. Only an
/// `egress`-kind address with a `fallback` ever probes anything; everything else
/// uses its configured interface unconditionally, so a cluster that never opted
/// in pays nothing per tick.
async fn effective_interface(kind: NetworkKind, addr: &InterfaceAddress, network: &str) -> String {
    if kind != NetworkKind::Egress {
        return addr.interface.clone();
    }
    let Some(fallback) = &addr.fallback else {
        return addr.interface.clone();
    };
    let primary = addr.interface.clone();
    let target = fallback.health_check_ip;
    let primary_iface = primary.clone();
    let reachable = tokio::task::spawn_blocking(move || {
        cl_net::egress::probe_reachable(&primary_iface, target)
    })
    .await
    .unwrap_or(false);
    if reachable {
        primary
    } else {
        warn!(
            network = %network, primary = %primary, fallback = %fallback.interface, target = %target,
            "primary egress interface did not answer a probe, routing out the fallback interface instead",
        );
        fallback.interface.clone()
    }
}

/// Reads the cluster config raft currently carries, parsed as at boot. Falls back
/// to `previous` (the last config this loop parsed, initially the boot one) if
/// raft has nothing yet (new node, mid bootstrap) or the yaml fails to parse
/// (should not happen, since nothing is accepted into raft unvalidated, but the
/// loop must never crash over it).
async fn live_config(cluster: &ClusterNode, previous: &ClusterConfig) -> ClusterConfig {
    let Some(entry) = cluster.read(|s| s.cluster_config.clone()).await else {
        return previous.clone();
    };
    match ClusterConfig::parse_shared(&entry.yaml).map(|c| (*c).clone()) {
        Ok(cfg) => cfg,
        Err(e) => {
            warn!(error = %e, "cluster config in raft failed to parse, reconciling egress networks with the last good config instead");
            previous.clone()
        }
    }
}

pub fn start(
    cfg: &ClusterConfig,
    node_name: &str,
    cluster: &Arc<ClusterNode>,
    docker: cl_docker::DockerHandle,
    key_rx: tokio::sync::watch::Receiver<Option<Arc<ClusterKey>>>,
    wan: Arc<crate::wan::WanFirewall>,
) -> tokio::task::JoinHandle<()> {
    let cluster = cluster.clone();
    let node_name = node_name.to_string();
    let boot_cfg = cfg.clone();

    tokio::spawn(async move {
        // Netlink needs CAP_NET_ADMIN, same requirement as the overlay.
        let netlink = match rtnetlink::new_connection() {
            Ok((connection, handle, _)) => {
                tokio::spawn(connection);
                Some(Overlay::new(handle))
            }
            Err(e) => {
                warn!(error = %e, "no netlink access, egress networks will not come up");
                None
            }
        };

        let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
        let mut cfg = boot_cfg;
        let resolved = spawn_resolver(cluster.clone(), cfg.clone());
        let mut restricted: Vec<Restriction> = Vec::new();
        let mut firewall_clean = false;
        // The docker bridges of nat networks that carry v6, remembered from
        // the passes that created them: the container input filter runs ahead
        // of the docker check and has to name them.
        let mut nat_bridges: BTreeSet<String> = BTreeSet::new();
        let mut wan_wake = wan.subscribe();
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                // A lookup (or a new container) changed what a wan list
                // allows. Nothing else is worth redoing for that, and a
                // lookup is waiting on it.
                Ok(()) = wan_wake.changed() => {
                    let version = wan.version();
                    let wan_rules = wan.restrictions(std::time::Instant::now());
                    match ensure_restrictions(&cfg, &node_name, &restricted, &wan_rules, &mut firewall_clean).await {
                        Ok(()) => wan.mark_applied(version),
                        Err(e) => warn!(error = %e, "cannot apply the wan allowlists"),
                    }
                    continue;
                }
            }
            cfg = live_config(&cluster, &cfg).await;

            let state = cluster.snapshot().await;
            // Unknown state keeps the restrictions applied so far; see
            // `restricted_stacks`.
            if let Some(stacks) = restricted_stacks(&cfg, &state) {
                restricted = restrictions(&stacks, &resolved.borrow());
            }

            // Before the docker check on purpose: the filter protects the host
            // from whatever containers exist, and must not wait for docker to
            // (re)connect to be in place.
            let v6_bridges = v6_input_bridges(&cfg, &node_name, &nat_bridges);
            if let Err(e) =
                ensure_container_input(&state, &cfg, &node_name, &restricted, &v6_bridges).await
            {
                warn!(error = %e, "cannot apply the container input filter");
            }
            let wan_version = wan.version();
            let wan_rules = wan.restrictions(std::time::Instant::now());
            match ensure_restrictions(
                &cfg,
                &node_name,
                &restricted,
                &wan_rules,
                &mut firewall_clean,
            )
            .await
            {
                Ok(()) => wan.mark_applied(wan_version),
                Err(e) => warn!(error = %e, "cannot apply the per-stack network restrictions"),
            }

            let Some(docker) = docker.get().await else {
                continue;
            };

            let interfaces = interfaces_of(&cfg, &node_name);

            // v6 on every nat, egress and wireguard bridge, or on none when the
            // host cannot filter it. The host prepares for forwarding first,
            // so enabling it never costs the node its own default route.
            let wants_v6 =
                !interfaces.is_empty() || cfg.networks.values().any(|n| n.kind == NetworkKind::Nat);
            let v6 = wants_v6 && host_v6::enabled();
            if v6 {
                let guard_bridges = v6_bridges.clone();
                match tokio::task::spawn_blocking(move || host_v6::prepare_host(&guard_bridges))
                    .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => warn!(error = %e, "cannot prepare the host for IPv6 forwarding"),
                    Err(e) => warn!(error = %e, "ipv6 host preparation task panicked"),
                }
            }

            // Nat networks need no per-node interface at all: every node
            // implements them the same way, so this runs regardless of
            // whether the node has any egress/wireguard interfaces below.
            for (network, net) in &cfg.networks {
                if net.kind != NetworkKind::Nat {
                    continue;
                }
                match ensure_nat(&docker, network, v6).await {
                    Ok(Some(bridge)) => {
                        nat_bridges.insert(bridge);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        warn!(network = %network, error = %e, "cannot bring up the nat network")
                    }
                }
            }
            // A nat bridge first seen this pass is not in the filter applied
            // earlier in it: add it now, before any container gets a v6 address
            // there.
            let v6_now = v6_input_bridges(&cfg, &node_name, &nat_bridges);
            if v6 && v6_now != v6_bridges {
                let plan = container_input_plan_v6(&container_pools_v6(), &v6_now);
                // The forward guard names the bridges too.
                let bridges = v6_now.clone();
                match tokio::task::spawn_blocking(move || {
                    apply_plan(&plan).map_err(std::io::Error::other)?;
                    host_v6::prepare_host(&bridges)
                })
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => warn!(error = %e, "cannot apply the v6 container input filter"),
                    Err(e) => warn!(error = %e, "ip6tables task panicked"),
                }
            }

            let marked = cluster
                .read(|state| crate::proxy::marked_overlays(&cfg, state))
                .await;
            if let Err(e) = ensure_overlay_snat(&cfg, &node_name, &marked).await {
                warn!(error = %e, "cannot apply the overlay source NAT towards the other nodes");
            }

            // Only once raft has handed us a config and it names this node: a
            // node missing from a stale or fallback config would otherwise
            // look like "implements nothing" and have everything swept.
            if cluster.read(|s| s.cluster_config.is_some()).await
                && cfg.nodes.contains_key(&node_name)
            {
                sweep_orphans(&cfg, &docker, &interfaces).await;
            }
            if interfaces.is_empty() {
                continue;
            }
            // Read fresh every pass rather than cached: a node started with
            // no key still brings wireguard tunnels up once one is delivered
            // to it, without a restart.
            let key = key_rx.borrow().clone();
            let internal_addr = cfg
                .nodes
                .get(&node_name)
                .zip(cfg.cluster_network())
                .and_then(|(node, (internal, _))| node.ip_on(internal));

            // The v6 address each wireguard tunnel carries, for its route and
            // for the ingress DNAT target.
            let mut tunnel_v6: BTreeMap<String, Option<Ipv6Addr>> = BTreeMap::new();
            let ingress_store = WireguardIngressStore::load(&*cluster.snapshot().await);
            for (network, (kind, addr)) in &interfaces {
                let iface = &addr.interface;
                if *kind == NetworkKind::Wireguard {
                    let ingress = TunnelIngress {
                        internal_addr,
                        iface_addr: addr,
                        store: &ingress_store,
                    };
                    match ensure_tunnel(
                        &cluster,
                        key.as_deref(),
                        &node_name,
                        network,
                        iface,
                        v6,
                        ingress,
                    )
                    .await
                    {
                        Ok(v6_addr) => {
                            tunnel_v6.insert(network.clone(), v6_addr);
                        }
                        Err(e) => {
                            warn!(network = %network, iface = %iface, error = %e, "cannot bring up the wireguard tunnel");
                            continue;
                        }
                    }
                }
                let effective = effective_interface(*kind, addr, network).await;
                let v6_mode = v6.then(|| V6Mode {
                    tunnel_has_v6: tunnel_v6.get(network).is_some_and(Option::is_some),
                });
                let peer_ports = crate::expose::bridge_peer_ports(&state, &node_name, network);
                if let Err(e) = ensure_one(
                    netlink.as_ref(),
                    &docker,
                    network,
                    &effective,
                    *kind,
                    v6_mode,
                    &peer_ports,
                )
                .await
                {
                    warn!(network = %network, iface = %effective, error = %e, "cannot bring up the egress network");
                }
            }

            // Applied whether or not the node has an internal address yet: the
            // default deny must not depend on it, only the DNAT target does.
            for (network, (kind, iface_addr)) in &interfaces {
                if *kind != NetworkKind::Wireguard {
                    continue;
                }
                let iface = &iface_addr.interface;
                let v6_target = v6.then(|| tunnel_v6.get(network).copied().flatten());
                if let Err(e) = apply_ingress(
                    iface,
                    internal_addr,
                    v6_target,
                    network,
                    iface_addr,
                    &ingress_store,
                )
                .await
                {
                    warn!(network = %network, iface = %iface, error = %e, "cannot apply wireguard ingress rules");
                }
            }
        }
    })
}

/// Every container bridge that can carry v6, by interface name: the `clex-`
/// bridge of each egress and wireguard network this node implements, plus the
/// docker bridges of the nat networks already brought up. Sorted and unique so
/// the filter is stable between passes. Listed whether or not v6 ends up on
/// (an unused `-i` rule is harmless); a missing one would leave a link-local
/// container source reaching the host.
fn v6_input_bridges(
    cfg: &ClusterConfig,
    node_name: &str,
    nat_bridges: &BTreeSet<String>,
) -> Vec<String> {
    let mut bridges: BTreeSet<String> = interfaces_of(cfg, node_name)
        .keys()
        .map(|network| egress_bridge_name(network))
        .collect();
    bridges.extend(nat_bridges.iter().cloned());
    bridges.into_iter().collect()
}

/// Keeps containers from reaching the host's own listeners. See
/// `cl_firewall::egress::container_input_plan` for exactly what is let through.
async fn ensure_container_input(
    state: &cl_raft::state::ClusterState,
    cfg: &ClusterConfig,
    node_name: &str,
    restricted: &[Restriction],
    v6_bridges: &[String],
) -> Result<()> {
    let published = open_published_ports(state, cfg, node_name).await;
    let services = HostServices {
        proxy_ports: if cfg.proxy.enabled {
            vec![cfg.proxy.http_port, cfg.proxy.https_port]
        } else {
            Vec::new()
        },
        published,
        restricted: restricted.to_vec(),
        bridges: v6_bridges.to_vec(),
        managed: crate::overlay::managed_local(cfg, node_name)
            .into_iter()
            .map(|m| (m.subnet, cl_config::managed_gateway(m.subnet)))
            .collect(),
    };
    let plan = container_input_plan(overlay_pool(), &container_pools(), &services);
    // Next to its v4 twin and independent of whether a v6 bridge exists yet:
    // the drop only matches the container ULA pool, and has to be there before
    // the first container gets an address in it.
    let plan_v6 =
        ip6tables_available().then(|| container_input_plan_v6(&container_pools_v6(), v6_bridges));
    tokio::task::spawn_blocking(move || {
        apply_plan(&plan)?;
        if let Some(plan_v6) = plan_v6 {
            apply_plan(&plan_v6)?;
        }
        Ok::<_, cl_net::NetError>(())
    })
    .await
    .context("iptables task panicked")?
    .context("applying the container input filter")
}

/// Ports whose last warning is still current, so a held-back port warns once rather than every pass.
static WARNED_BLOCKED: std::sync::Mutex<BTreeSet<u16>> = std::sync::Mutex::new(BTreeSet::new());

/// The published ports containers may reach: every one, except a TCP port some
/// other host process (sshd on 22, say) already listens on. The daemon cannot
/// bind such a port, so opening it would give containers that process. The
/// daemon's own sockets do not count, so a port it has bound stays open.
async fn open_published_ports(
    state: &cl_raft::state::ClusterState,
    cfg: &ClusterConfig,
    node_name: &str,
) -> Vec<(Protocol, u16)> {
    let published = crate::expose::published_ports(state, cfg, node_name);
    if !published.iter().any(|(p, _)| *p == Protocol::Tcp) {
        return published;
    }
    let foreign = match tokio::task::spawn_blocking(cl_net::listeners::foreign_tcp_ports).await {
        Ok(Ok(foreign)) => foreign,
        Ok(Err(e)) => {
            warn!(error = %e, "cannot list the host's listening ports, opening every published port");
            return published;
        }
        Err(_) => return published,
    };
    let stacks = crate::expose::published_stacks(state, cfg, node_name);
    let mut blocked_now = BTreeSet::new();
    let open = published
        .into_iter()
        .filter(|(protocol, port)| {
            if *protocol != Protocol::Tcp || !foreign.contains(port) {
                return true;
            }
            blocked_now.insert(*port);
            let stack = stacks.get(&(*port, *protocol)).map_or("?", String::as_str);
            if WARNED_BLOCKED.lock().is_ok_and(|mut w| w.insert(*port)) {
                warn!(
                    port,
                    stack,
                    "another process on this node already listens on the published tcp port, so containers are not allowed to reach it"
                );
            }
            false
        })
        .collect();
    if let Ok(mut warned) = WARNED_BLOCKED.lock() {
        warned.retain(|port| blocked_now.contains(port));
    }
    open
}

/// Resolves the names of `host:port` entries on its own task, so a slow or
/// dead resolver cannot hold up the egress reconcile that applies the rules.
fn spawn_resolver(
    cluster: Arc<ClusterNode>,
    boot_cfg: ClusterConfig,
) -> tokio::sync::watch::Receiver<BTreeMap<String, Vec<IpAddr>>> {
    let (tx, rx) = tokio::sync::watch::channel(BTreeMap::new());
    tokio::spawn(async move {
        let mut resolver = HostResolver::default();
        let mut cfg = boot_cfg;
        let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
        loop {
            ticker.tick().await;
            cfg = live_config(&cluster, &cfg).await;
            let state = cluster.snapshot().await;
            if let Some(stacks) = restricted_stacks(&cfg, &state) {
                resolver.refresh(&names_to_resolve(&stacks)).await;
                tx.send_replace(resolver.resolved().clone());
            }
        }
    });
    rx
}

/// Applies the routed-traffic filter and the proxy redirect for stacks that
/// declared an `allowed` list, or removes both chains once none does, so a
/// cluster that never uses the feature carries no extra rule at all.
///
/// `clean` remembers that the chains are known to be absent, so the idle case
/// costs nothing per tick; it starts false to clear what a previous daemon run
/// left behind.
async fn ensure_restrictions(
    cfg: &ClusterConfig,
    node_name: &str,
    restricted: &[Restriction],
    wan: &[WanRestriction],
    clean: &mut bool,
) -> Result<()> {
    if restricted.is_empty() && wan.is_empty() {
        if *clean {
            return Ok(());
        }
        tokio::task::spawn_blocking(|| {
            for (table, chain) in [("filter", FORWARD_CHAIN), ("nat", REDIRECT_CHAIN)] {
                if cl_firewall::iptables::list_chains(table)?
                    .iter()
                    .any(|c| c == chain)
                {
                    cl_firewall::iptables::remove_chain(table, chain)?;
                }
            }
            if ip6tables_available() {
                remove_wan_chain_v6()?;
            }
            Ok::<_, cl_net::NetError>(())
        })
        .await
        .context("iptables task panicked")?
        .context("removing the per-stack restriction chains")?;
        *clean = true;
        return Ok(());
    }
    *clean = false;

    let local = cfg
        .nodes
        .get(node_name)
        .and_then(|node| match cfg.internal_ip(node) {
            Some(IpAddr::V4(ip)) => Some(ip),
            _ => None,
        });
    let others: Vec<std::net::Ipv4Addr> = cfg
        .nodes
        .iter()
        .filter(|(name, _)| name.as_str() != node_name)
        .filter_map(|(_, node)| match cfg.internal_ip(node) {
            Some(IpAddr::V4(ip)) => Some(ip),
            _ => None,
        })
        .collect();
    let proxy_ports: Vec<u16> = if cfg.proxy.enabled {
        vec![cfg.proxy.http_port, cfg.proxy.https_port]
    } else {
        Vec::new()
    };
    let forward = forward_plan_with_wan(restricted, wan);
    // The v6 side only exists for wan stacks (the overlay has no v6). Without
    // any v6 source its chain is removed instead of left empty.
    let forward_v6 = forward_plan_wan_v6(wan);
    let has_v6 = forward_v6.chains.iter().any(|c| !c.rules.is_empty());
    // Without this node's own internal address there is nowhere to redirect
    // to; the forward filter alone still keeps the stack in.
    let redirect = local.map(|local| redirect_plan(restricted, &others, local, &proxy_ports));
    tokio::task::spawn_blocking(move || {
        apply_plan(&forward)?;
        if ip6tables_available() {
            if has_v6 {
                apply_plan(&forward_v6)?;
            } else {
                remove_wan_chain_v6()?;
            }
        }
        if let Some(redirect) = redirect {
            apply_plan(&redirect)?;
        }
        Ok::<_, cl_net::NetError>(())
    })
    .await
    .context("iptables task panicked")?
    .context("applying the per-stack network restrictions")
}

/// Removes the v6 wan filter chain, if it is there.
fn remove_wan_chain_v6() -> std::result::Result<(), cl_net::NetError> {
    use cl_firewall::iptables::{list_chains_family, remove_chain_family, Family};
    if list_chains_family(Family::V6, "filter")?
        .iter()
        .any(|c| c == FORWARD_CHAIN)
    {
        remove_chain_family(Family::V6, "filter", FORWARD_CHAIN)?;
    }
    Ok(())
}

/// Keeps an overlay container able to reach the other nodes' addresses on
/// the cluster network, where each node's reverse proxy answers. See
/// `cl_firewall::egress::overlay_snat_plan` for why this needs a source NAT.
async fn ensure_overlay_snat(
    cfg: &ClusterConfig,
    node_name: &str,
    marked: &[(ipnet::Ipv4Net, RangeInclusive<u16>)],
) -> Result<()> {
    let others: Vec<std::net::Ipv4Addr> = cfg
        .nodes
        .iter()
        .filter(|(name, _)| name.as_str() != node_name)
        .filter_map(|(_, node)| match cfg.internal_ip(node) {
            Some(IpAddr::V4(ip)) => Some(ip),
            _ => None,
        })
        .collect();
    // Only the proxy answers on another node for a container, so only its
    // ports (and pings) are worth laundering through this node's address.
    let proxy_ports: Vec<u16> = if cfg.proxy.enabled {
        vec![cfg.proxy.http_port, cfg.proxy.https_port]
    } else {
        Vec::new()
    };
    let plan = overlay_snat_plan(overlay_pool(), &others, &proxy_ports, marked);
    tokio::task::spawn_blocking(move || apply_plan(&plan))
        .await
        .context("iptables task panicked")?
        .context("applying the overlay source NAT")
}

/// The container-kind networks every node implements, with their routing
/// tables, so the sweep keeps their veths, rules and chains.
fn wanted_container_networks(cfg: &ClusterConfig) -> Wanted {
    let mut wanted = Wanted::default();
    for (network, _) in cfg.container_networks() {
        wanted.container_networks.insert(network.clone());
        let (reply, dst) = cl_net::container_net::container_tables(network);
        wanted.container_tables.extend([reply, dst]);
    }
    wanted
}

/// Remove what a network that is gone from this node left behind: its docker
/// network, kill-switch and ingress chains with their jumps, policy route and
/// bridge, and a wireguard tunnel (which would otherwise stay up holding its
/// key, with its ingress ports open).
///
/// The docker network goes first and gates the rest. One that still has
/// containers attached refuses removal, and then its bridge and kill-switch
/// are kept: tearing the drop rule out from under a running container would
/// let it out the host's main route. Everything is retried next tick.
async fn sweep_orphans(
    cfg: &ClusterConfig,
    docker: &Docker,
    interfaces: &BTreeMap<String, (NetworkKind, InterfaceAddress)>,
) {
    let mut wanted = wanted_container_networks(cfg);
    for (network, (kind, addr)) in interfaces {
        wanted.bridges.insert(egress_bridge_name(network));
        if *kind == NetworkKind::Wireguard {
            wanted.wg_ifaces.insert(addr.interface.clone());
        }
    }

    // NAT66 chains are named after the docker bridge of their nat network, so
    // the ones of every nat network still configured stay (see `Wanted`).
    if ip6tables_available() {
        for (network, net) in &cfg.networks {
            if net.kind != NetworkKind::Nat {
                continue;
            }
            if let Ok(Some(bridge)) = docker.network_bridge_name(&nat_docker_name(network)).await {
                wanted.nat_bridges.insert(bridge);
            }
        }
    }

    match docker.list_networks_of_stack(OWNER).await {
        Ok(names) => {
            for name in names {
                if let Some(network) = name.strip_prefix("egress_") {
                    if interfaces.contains_key(network) {
                        continue;
                    }
                    match docker.remove_network(&name).await {
                        Ok(()) => {
                            info!(network = %network, "removed the docker network of an egress network this node no longer implements")
                        }
                        Err(e) => {
                            debug!(network = %network, error = %e, "cannot remove the docker network yet, keeping its bridge and kill-switch");
                            wanted.bridges.insert(egress_bridge_name(network));
                        }
                    }
                } else if let Some(network) = name.strip_prefix("nat_") {
                    let still_nat = cfg
                        .networks
                        .get(network)
                        .is_some_and(|net| net.kind == NetworkKind::Nat);
                    if !still_nat {
                        // Read before the removal: with containers still on it
                        // the network stays, and so must its NAT66 chains.
                        let bridge = docker.network_bridge_name(&name).await.ok().flatten();
                        if let Err(e) = docker.remove_network(&name).await {
                            debug!(network = %network, error = %e, "cannot remove the nat docker network yet");
                            wanted.nat_bridges.extend(bridge);
                        } else {
                            info!(network = %network, "removed the docker network of a nat network that no longer exists");
                        }
                    }
                }
            }
        }
        Err(e) => {
            // Without the list there is no way to tell which bridges are still
            // pinned by a docker network, so sweep nothing this tick.
            debug!(error = %e, "cannot list cluster docker networks, skipping the orphan sweep");
            return;
        }
    }

    let swept = tokio::task::spawn_blocking(move || {
        let host = cl_net::egress::scan_host()?;
        let actions = cl_net::egress::plan_sweep(&host, &wanted);
        Ok::<_, cl_net::NetError>(cl_net::egress::run_sweep(&actions))
    })
    .await;
    match swept {
        Ok(Ok(report)) => {
            for removed in &report.removed {
                info!(%removed, "removed a leftover of a network this node no longer implements");
            }
            for failed in &report.failed {
                warn!(%failed, "cannot remove a leftover of a removed network, will retry");
            }
        }
        Ok(Err(e)) => warn!(error = %e, "cannot scan the host for leftover network objects"),
        Err(e) => warn!(error = %e, "orphan sweep task panicked"),
    }
}

/// What `ensure_tunnel` needs to apply a tunnel's ingress plan before the
/// interface is addressed.
#[derive(Clone, Copy)]
struct TunnelIngress<'a> {
    internal_addr: Option<IpAddr>,
    iface_addr: &'a InterfaceAddress,
    store: &'a WireguardIngressStore,
}

/// Open this node's sealed config for `network` and bring the tunnel
/// interface up from it. A missing secret (nothing imported yet) or missing
/// key both fail closed: no interface, so `ensure_one` below has nothing to
/// route the bridge out of and its kill-switch keeps everything in.
async fn ensure_tunnel(
    cluster: &Arc<ClusterNode>,
    key: Option<&ClusterKey>,
    node_name: &str,
    network: &str,
    iface: &str,
    v6: bool,
    ingress: TunnelIngress<'_>,
) -> Result<Option<Ipv6Addr>> {
    let secret_name = wireguard_secret_name(network, node_name);
    let state = cluster.snapshot().await;
    let entry = state
        .secrets
        .get(&secret_name)
        .with_context(|| format!("no wireguard config imported yet for {network}"))?;
    let key = key.with_context(|| {
        format!("this node holds no cluster key, cannot open the {network} config")
    })?;
    let plaintext = Sealed::from_blob(entry.sealed.clone())
        .open(key, &secret_name)
        .with_context(|| format!("cannot open the {network} wireguard config"))?;
    let text = String::from_utf8(plaintext)
        .with_context(|| format!("{network} wireguard config is not utf8"))?;
    let wg_cfg: WireguardConfig =
        parse_wg_quick(&text).with_context(|| format!("invalid wireguard config for {network}"))?;

    // The tunnel's own v6 address: it is what gets a v6 default route and what
    // the v6 ingress DNATs to. A v4-only tunnel has none.
    let tunnel_v6 = wg_cfg.address_v6().and_then(|net| match net.addr() {
        IpAddr::V6(addr) => Some(addr),
        IpAddr::V4(_) => None,
    });
    // The ingress rules (above all the v6 default deny) go in before the
    // interface carries a v6 address, so peers never get an unfiltered window
    // on first bring-up. Rules naming a not-yet-existing interface are fine.
    apply_ingress(
        iface,
        ingress.internal_addr,
        v6.then_some(tunnel_v6),
        network,
        ingress.iface_addr,
        ingress.store,
    )
    .await
    .with_context(|| format!("applying the {network} ingress rules before bring-up"))?;
    let iface = iface.to_string();
    tokio::task::spawn_blocking(move || ensure_wireguard_interface(&iface, &wg_cfg, v6))
        .await
        .context("wireguard interface task panicked")?
        .with_context(|| format!("bringing up the {network} tunnel"))?;
    Ok(tunnel_v6)
}

/// `v6_target` is `None` when v6 is off on this node, else the node's v6 tunnel
/// address (itself `None` for a v4-only tunnel, which still gets the v6 default
/// deny so nothing arrives unfiltered over v6).
async fn apply_ingress(
    iface: &str,
    addr: Option<IpAddr>,
    v6_target: Option<Option<Ipv6Addr>>,
    network: &str,
    iface_addr: &InterfaceAddress,
    store: &WireguardIngressStore,
) -> Result<()> {
    let mut rules: Vec<IngressRule> = store
        .rules
        .iter()
        .filter(|r| r.network == network)
        .map(|r| IngressRule {
            port: r.port,
            protocol: r.protocol,
            target_port: r.target_port,
        })
        .collect();
    // Ports the node's config marks open on this tunnel (a VPN provider's port
    // forwarding, say) arrive unrewritten at a published port; they are as
    // open as an explicit ingress rule, or the default deny would eat them.
    rules.extend(iface_addr.open_ports.iter().map(|open| IngressRule {
        port: open.port,
        protocol: open.protocol,
        target_port: open.port,
    }));
    let plan = wireguard_ingress_iptables_plan(iface, addr, &rules);
    let plan_v6 = v6_target.map(|target| wireguard_ingress_iptables_plan_v6(iface, target, &rules));
    tokio::task::spawn_blocking(move || -> Result<(), cl_net::NetError> {
        apply_plan(&plan)?;
        if let Some(plan_v6) = plan_v6 {
            apply_plan(&plan_v6)?;
        }
        Ok(())
    })
    .await
    .context("iptables task panicked")??;
    Ok(())
}

/// What an egress or wireguard bridge needs on top of v4 when v6 is on.
#[derive(Debug, Clone, Copy)]
struct V6Mode {
    /// A wireguard tunnel with a v6 address of its own; unused for egress,
    /// whose route comes from the interface's default route.
    tunnel_has_v6: bool,
}

/// The v6 half of an egress bridge: the bridge allowed to carry v6, its policy
/// route and the kill-switch. Returns whether traffic is routed out `iface`.
///
/// Installed before and independent of the v4 half, so a v4 failure never leaves
/// the v6 side without its kill-switch. Without a route the plan is only the
/// bridge-wide drop, as in v4.
async fn ensure_v6_egress(
    network: &str,
    bridge: &str,
    iface: &str,
    kind: NetworkKind,
    mode: V6Mode,
    peer_ports: &[(Protocol, u16)],
) -> Result<()> {
    let table_id = cl_config::egress_table_id(network);
    let subnet = egress_subnet_v6(network);
    let (bridge_owned, iface_owned, network_owned) =
        (bridge.to_string(), iface.to_string(), network.to_string());
    let routed = tokio::task::spawn_blocking(move || -> Result<bool> {
        host_v6::enable_on_bridge(&bridge_owned).ok();
        ensure_policy_route_v6(
            &network_owned,
            &bridge_owned,
            &iface_owned,
            table_id,
            kind == NetworkKind::Wireguard,
            mode.tunnel_has_v6,
        )
    })
    .await
    .context("v6 policy routing task panicked")??;
    if !routed {
        warn!(network = %network, iface = %iface, "no v6 route out of this interface, v6 egress is blocked until it has one");
    }
    let plan = egress_iptables_plan_v6(bridge, subnet, routed.then_some(iface), peer_ports);
    let bridge = bridge.to_string();
    tokio::task::spawn_blocking(move || apply_plan(&plan))
        .await
        .context("iptables task panicked")?
        .with_context(|| format!("applying the v6 kill-switch for {bridge}"))?;
    Ok(())
}

/// The `ip -6` twin of the v4 policy route in `ensure_one`: `default` in the
/// network's own table and the `iif bridge` rule that selects it, idempotent
/// and with stale rules of an older table id removed after. `Ok(false)` means
/// there is no usable route (the rule is dropped, so the bridge cannot fall
/// back to the main table).
fn ensure_policy_route_v6(
    network: &str,
    bridge: &str,
    iface: &str,
    table_id: u32,
    wireguard: bool,
    tunnel_has_v6: bool,
) -> Result<bool> {
    let table = table_id.to_string();
    let ip = |args: &[&str]| std::process::Command::new("ip").args(args).output();
    let existing_rules = String::from_utf8_lossy(&ip(&["-6", "rule", "show"])?.stdout).into_owned();
    let stale = cl_net::egress::plan_stale_rules_v6(
        &cl_net::egress::parse_policy_rules(&existing_rules),
        bridge,
        table_id,
    );
    let remove_stale = || {
        for failed in cl_net::egress::run_sweep(&stale).failed {
            warn!(network = %network, "removing stale v6 egress routing: {failed}");
        }
    };
    let rule_present = existing_rules.contains(&format!("iif {bridge} lookup {table}"));
    let route_show = if wireguard {
        String::new()
    } else {
        String::from_utf8_lossy(&ip(&["-6", "route", "show", "default", "dev", iface])?.stdout)
            .into_owned()
    };
    match route_plan(wireguard, tunnel_has_v6, &route_show) {
        RoutePlan::Blocked => {
            if rule_present {
                ip(&[
                    "-6", "rule", "del", "iif", bridge, "lookup", &table, "priority", "5100",
                ])
                .ok();
            }
            remove_stale();
            Ok(false)
        }
        RoutePlan::Routed { via, onlink } => {
            let mut args = vec!["-6", "route", "replace", "default"];
            if let Some(via) = &via {
                args.extend(["via", via]);
            }
            args.extend(["dev", iface, "table", &table]);
            if onlink && via.is_some() {
                args.push("onlink");
            }
            let out = ip(&args)?;
            if !out.status.success() {
                anyhow::bail!(
                    "ip {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            if !rule_present
                && !ip(&[
                    "-6", "rule", "add", "iif", bridge, "lookup", &table, "priority", "5100",
                ])?
                .status
                .success()
            {
                anyhow::bail!("ip -6 rule add failed");
            }
            remove_stale();
            Ok(true)
        }
    }
}

async fn ensure_one(
    netlink: Option<&Overlay>,
    docker: &Docker,
    network: &str,
    iface: &str,
    kind: NetworkKind,
    v6: Option<V6Mode>,
    peer_ports: &[(Protocol, u16)],
) -> Result<()> {
    let Some(netlink) = netlink else {
        return Ok(());
    };
    let subnet = egress_subnet(network);
    let gateway = egress_gateway(subnet);
    let bridge = ensure_egress_bridge(netlink, network, subnet)
        .await
        .with_context(|| format!("ensuring the {network} egress bridge"))?;

    let iface_owned = iface.to_string();
    let bridge_owned = bridge.clone();
    // Loose reverse-path filtering (2), not strict (1): a reply can arrive on the
    // tunnel while the policy route for the bridge, not the main table, would
    // route its source, and strict mode drops that asymmetric path. The last
    // write sets the host-wide `all` value too and the kernel applies the larger
    // of `all` and the per-interface value, so this deliberately loosens every
    // interface; it is the documented price of policy routing.
    tokio::task::spawn_blocking(move || -> Result<()> {
        std::fs::write(
            format!("/proc/sys/net/ipv4/conf/{bridge_owned}/rp_filter"),
            b"2",
        )?;
        std::fs::write(
            format!("/proc/sys/net/ipv4/conf/{iface_owned}/rp_filter"),
            b"2",
        )?;
        std::fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", b"2")?;
        Ok(())
    })
    .await
    .context("rp_filter task panicked")?
    .context("writing rp_filter sysctls")?;

    if let Some(mode) = v6 {
        ensure_v6_egress(network, &bridge, iface, kind, mode, peer_ports).await?;
    }

    // Shared with config validation, which refuses two networks that land on
    // the same table.
    let table_id = cl_config::egress_table_id(network);

    let iface_for_route = iface.to_string();
    let bridge_for_rule = bridge.clone();
    let network_owned = network.to_string();
    let routed = tokio::task::spawn_blocking(move || -> Result<bool> {
        let table_str = table_id.to_string();
        let rule_pattern = format!("iif {bridge_for_rule} lookup {table_str}");
        let existing_rules = String::from_utf8_lossy(
            &std::process::Command::new("ip")
                .args(["rule", "show"])
                .output()?
                .stdout,
        )
        .to_string();

        // Rules left on this bridge by an older table id would match before
        // the current one; see `plan_stale_rules`.
        let stale_rules = cl_net::egress::plan_stale_rules(
            &cl_net::egress::parse_policy_rules(&existing_rules),
            &bridge_for_rule,
            table_id,
        );
        let remove_stale = |actions: &[cl_net::egress::SweepAction]| {
            for failed in cl_net::egress::run_sweep(actions).failed {
                warn!(network = %network_owned, "removing stale egress routing: {failed}");
            }
        };

        if kind == NetworkKind::Wireguard {
            // A wireguard tunnel does cryptokey routing: there is no next-hop
            // gateway, so the table-scoped default route is a bare device route,
            // not `via`. The interface is clouduler's own (brought up this tick
            // by `ensure_tunnel`), so no up-check is needed.
            let status = std::process::Command::new("ip")
                .args([
                    "route",
                    "replace",
                    "default",
                    "dev",
                    &iface_for_route,
                    "table",
                    &table_str,
                ])
                .status()?;
            if !status.success() {
                anyhow::bail!("ip route replace failed");
            }
        } else {
            // `iface`'s own default route, if any: it must come from a route
            // naming `iface` as its device, never the host's overall default
            // route, since on a multi-homed node the pinned interface may not be
            // the one the host prefers.
            let route_out = std::process::Command::new("ip")
                .args(["route", "show", "default", "dev", &iface_for_route])
                .output()?;
            let route_str = String::from_utf8_lossy(&route_out.stdout);
            let parts: Vec<&str> = route_str.split_whitespace().collect();
            let via = parts
                .iter()
                .position(|&x| x == "via")
                .and_then(|i| parts.get(i + 1))
                .copied();
            // A gateway outside the connected prefix needs `onlink`, or the
            // per-network table (which has no covering route) rejects it.
            let onlink = parts.contains(&"onlink");

            // No gateway found for `iface` (down, no DHCP lease, unplugged): a
            // `dev`-only default route would blackhole every packet from this
            // bridge instead of hitting the kill-switch's DROP, and look healthy.
            // So install no policy route and let the kill-switch's plain `-o
            // iface` FORWARD rule fail to match.
            let Some(via) = via else {
                if existing_rules.contains(&rule_pattern) {
                    std::process::Command::new("ip")
                        .args([
                            "rule",
                            "del",
                            "iif",
                            &bridge_for_rule,
                            "lookup",
                            &table_str,
                            "priority",
                            "5100",
                        ])
                        .status()
                        .ok();
                }
                remove_stale(&stale_rules);
                warn!(
                    network = %network_owned, iface = %iface_for_route,
                    "no default route found on this interface, egress is blocked until it has one",
                );
                // Not an error, but not routed either: the caller locks the
                // bridge down with a plain drop. Without the policy rule the
                // bridge's traffic would take the main routing table out some
                // other interface.
                return Ok(false);
            };

            let mut args = vec![
                "route",
                "replace",
                "default",
                "via",
                via,
                "dev",
                &iface_for_route,
                "table",
                &table_str,
            ];
            if onlink {
                args.push("onlink");
            }
            let out = std::process::Command::new("ip").args(&args).output()?;
            if !out.status.success() {
                anyhow::bail!(
                    "ip {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }

        if !existing_rules.contains(&rule_pattern) {
            let status = std::process::Command::new("ip")
                .args([
                    "rule",
                    "add",
                    "iif",
                    &bridge_for_rule,
                    "lookup",
                    &table_str,
                    "priority",
                    "5100",
                ])
                .status()?;
            if !status.success() {
                anyhow::bail!("ip rule add failed");
            }
        }
        // Only after the current rule is in place, so the bridge is never
        // left without one.
        remove_stale(&stale_rules);
        Ok(true)
    })
    .await
    .context("policy routing task panicked")??;

    // With no route out the plan has no accept at all, only the bridge-wide
    // drop; see `egress_iptables_plan`.
    let plan = egress_iptables_plan(&bridge, subnet, routed.then_some(iface), peer_ports);
    let bridge_for_blocking = bridge.clone();
    tokio::task::spawn_blocking(move || apply_plan(&plan))
        .await
        .context("iptables task panicked")?
        .with_context(|| format!("applying the kill-switch for {bridge_for_blocking}"))?;

    let mtu = std::fs::read_to_string(format!("/sys/class/net/{iface}/mtu"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(1500);

    let subnet_v6 = v6.map(|_| egress_subnet_v6(network));
    let created = docker
        .ensure_network(&NetworkSpec {
            name: egress_docker_name(network),
            bridge: bridge.clone(),
            subnet: subnet.to_string(),
            gateway,
            mtu,
            stack: OWNER.to_string(),
            excluded: Vec::new(),
            subnet_v6,
            gateway_v6: subnet_v6.map(cl_net::egress::gateway_v6),
        })
        .await
        .with_context(|| format!("ensuring the {network} docker network"))?;

    if created {
        info!(network = %network, %subnet, %bridge, iface = %iface, %mtu, "egress network up");
    }

    Ok(())
}

/// Bring up a nat-kind network's docker network: no interface or iptables of our
/// own, docker builds the bridge and NATs out via the host's routing table. The
/// subnet is still ours to pick (see `cl_net::egress::nat_subnet`) so a same-node
/// hairpin back into a gated route can be recognized and trusted
/// (`proxy::trusted_overlay_subnets`).
///
/// With `v6` the network also gets a ULA /64 (`nat_subnet_v6`), and NAT66 is
/// applied for it: docker only masquerades v4. Without a v6 route on the host
/// the traffic just fails, there is nothing to leak.
async fn ensure_nat(docker: &Docker, network: &str, v6: bool) -> Result<Option<String>> {
    let name = nat_docker_name(network);
    let subnet = nat_subnet(network);
    let subnet_v6 = v6.then(|| nat_subnet_v6(network));
    let created = docker
        .ensure_nat_network(
            &name,
            OWNER,
            &subnet.to_string(),
            egress_gateway(subnet),
            subnet_v6,
            subnet_v6.map(cl_net::egress::gateway_v6),
        )
        .await
        .with_context(|| format!("ensuring the {network} nat docker network"))?;
    let mut v6_bridge = None;
    if let Some(subnet_v6) = subnet_v6 {
        let bridge = docker
            .network_bridge_name(&name)
            .await
            .with_context(|| format!("looking up the {network} nat bridge"))?;
        if let Some(bridge) = bridge {
            // Before NAT66 and before any container is attached: the ULA
            // forwarding must never exist without its input filter.
            if let Err(e) = host_v6::enable_on_bridge(&bridge) {
                warn!(network = %network, error = %e, "cannot enable v6 on the nat bridge");
            }
            let plan = nat66_plan(&bridge, subnet_v6);
            v6_bridge = Some(bridge);
            tokio::task::spawn_blocking(move || apply_plan(&plan))
                .await
                .context("iptables task panicked")?
                .with_context(|| format!("applying NAT66 for {network}"))?;
        }
    }
    if created {
        info!(network = %network, docker_name = %name, %subnet, "nat network up");
    }
    Ok(v6_bridge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cl_config::{ClusterConfig, Network};

    fn cfg() -> ClusterConfig {
        let mut cfg = ClusterConfig::parse(include_str!("../../../examples/cluster.yaml"))
            .expect("example parses");
        cfg.networks.insert(
            "vpn".to_string(),
            Network {
                kind: NetworkKind::Egress,
                subnet: None,
                subnets: Vec::new(),
                domain: None,
                publish_dns: true,
                access: None,
                managed: false,
                open_ports: Vec::new(),
                proxy: false,
                shortcut: Default::default(),
                login_bypass: Default::default(),
                container: None,
            },
        );
        cfg.networks.insert(
            "wg".to_string(),
            Network {
                kind: NetworkKind::Wireguard,
                subnet: None,
                subnets: Vec::new(),
                domain: None,
                publish_dns: true,
                access: None,
                managed: false,
                open_ports: Vec::new(),
                proxy: false,
                shortcut: Default::default(),
                login_bypass: Default::default(),
                container: None,
            },
        );
        cfg
    }

    #[test]
    fn a_node_with_an_interface_address_implements_the_network() {
        let mut cfg = cfg();
        cfg.nodes.get_mut("n1").unwrap().network.insert(
            "vpn".to_string(),
            NodeAddress::Interface(cl_config::InterfaceAddress::new("wg0")),
        );
        let interfaces = interfaces_of(&cfg, "n1");
        let (kind, addr) = interfaces.get("vpn").expect("vpn implemented");
        assert_eq!(*kind, NetworkKind::Egress);
        assert_eq!(addr.interface, "wg0");
    }

    #[test]
    fn a_node_with_a_wireguard_address_implements_it_as_wireguard_kind() {
        let mut cfg = cfg();
        cfg.nodes.get_mut("n1").unwrap().network.insert(
            "wg".to_string(),
            NodeAddress::Interface(cl_config::InterfaceAddress::new("wg-wg")),
        );
        let interfaces = interfaces_of(&cfg, "n1");
        let (kind, addr) = interfaces.get("wg").expect("wg implemented");
        assert_eq!(*kind, NetworkKind::Wireguard);
        assert_eq!(addr.interface, "wg-wg");
    }

    #[test]
    fn a_node_without_an_address_on_the_network_implements_nothing() {
        // n3 only has an address on tailscale in the example.
        assert!(interfaces_of(&cfg(), "n3").is_empty());
    }

    #[test]
    fn only_egress_and_wireguard_kind_networks_are_considered() {
        // n2 has addresses on tailscale/lan/wan in the example, neither kind.
        assert!(interfaces_of(&cfg(), "n2").is_empty());
    }

    #[test]
    fn an_unknown_node_implements_nothing() {
        assert!(interfaces_of(&cfg(), "does-not-exist").is_empty());
    }

    #[tokio::test]
    async fn an_egress_address_with_no_fallback_never_probes_and_uses_its_interface() {
        let addr = cl_config::InterfaceAddress::new("wg0");
        assert_eq!(
            effective_interface(NetworkKind::Egress, &addr, "vpn").await,
            "wg0"
        );
    }

    #[tokio::test]
    async fn a_wireguard_address_ignores_any_fallback_and_uses_its_own_interface() {
        let mut addr = cl_config::InterfaceAddress::new("wg-wg");
        addr.fallback = Some(cl_config::EgressFallback {
            interface: "end0".to_string(),
            health_check_ip: "1.1.1.1".parse().unwrap(),
        });
        assert_eq!(
            effective_interface(NetworkKind::Wireguard, &addr, "wg").await,
            "wg-wg"
        );
    }

    #[tokio::test]
    async fn an_egress_address_falls_back_once_the_primary_stops_answering() {
        // "does-not-exist0" can never be a real interface, so the probe
        // behind it always fails closed the same way a genuinely dead
        // interface would, without needing root or a live network.
        let mut addr = cl_config::InterfaceAddress::new("does-not-exist0");
        addr.fallback = Some(cl_config::EgressFallback {
            interface: "end0".to_string(),
            health_check_ip: "1.1.1.1".parse().unwrap(),
        });
        assert_eq!(
            effective_interface(NetworkKind::Egress, &addr, "vpn").await,
            "end0"
        );
    }

    #[test]
    fn the_sweep_keeps_every_configured_container_network() {
        let cfg = ClusterConfig::parse(include_str!("../../../examples/cluster.yaml")).unwrap();
        let wanted = wanted_container_networks(&cfg);
        assert!(wanted.container_networks.contains("tailnet"));
        let (reply, dst) = cl_net::container_net::container_tables("tailnet");
        assert!(wanted.container_tables.contains(&reply) && wanted.container_tables.contains(&dst));
        assert!(wanted.bridges.is_empty());
    }
}
