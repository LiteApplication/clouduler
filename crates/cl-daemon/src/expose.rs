//! Published non-HTTP ports (`x-clouduler.expose`).
//!
//! Every node listens on every published port, and forwards to whichever node
//! currently runs the container: straight to it when this node runs it,
//! through the owning node's relay (`crate::relay`) otherwise. That means a published port
//! answers on any node's address, so the DNS record in front of it does not
//! have to be rewritten every time a container moves.
//!
//! The forwarders are started once per published port and left running; only
//! the backend behind them changes as placement does, which is what keeps an
//! open connection from surviving a move it should not survive.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cl_config::{ClusterConfig, Protocol};
use cl_net::expose::{serve_tcp, serve_tcp_on, serve_udp, serve_udp_on, Routes};
use cl_net::relay::Dialer;
use cl_raft::node::ClusterNode;
use cl_raft::state::ClusterState;
use tracing::{info, warn};

/// How often placement is re-read. Matches the scheduler's own sweep, since
/// that is what moves a backend.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(5);

/// How long a forwarder waits before binding again after its listener
/// stopped, usually because something else already holds the port.
const BIND_RETRY: Duration = Duration::from_secs(30);

pub fn start(
    cfg: &ClusterConfig,
    cluster: &Arc<ClusterNode>,
    node_name: &str,
    dialer: Dialer,
) -> tokio::task::JoinHandle<()> {
    let cfg = cfg.clone();
    let cluster = cluster.clone();
    let node_name = node_name.to_string();
    tokio::spawn(async move { run(cluster, cfg, node_name, dialer).await })
}

async fn run(
    cluster: Arc<ClusterNode>,
    boot_cfg: ClusterConfig,
    node_name: String,
    dialer: Dialer,
) {
    let routes = Routes::new();
    // Keyed by port, protocol, proxy-protocol setting *and* whether it is the
    // IPv6-only listener: see the loop body.
    let mut listening: BTreeMap<(u16, Protocol, bool, bool), tokio::task::JoinHandle<()>> =
        BTreeMap::new();
    let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);

    loop {
        ticker.tick().await;
        let state = cluster.snapshot().await;
        let live = crate::daemon::live_config(&state, &boot_cfg);
        let desired = desired(&state, &live, &node_name);
        // Read every sweep, so a node gaining or losing its public IPv6
        // address starts or stops the `[::]` listeners without a restart.
        let has_v6 = live.node_has_public_v6(&node_name);

        for ((published, protocol), publish) in &desired {
            routes.set(*published, publish.backend);
            // Keyed on `proxy_protocol` as well as the port, so turning it on
            // or off in a stack file takes effect on the next sweep: the old
            // listener is dropped by the retain below and a new one binds
            // with the new behaviour. Only the backend address is live-updated
            // through `routes`; this is baked in when the listener starts.
            for v6 in [false, true] {
                if v6 && !has_v6 {
                    continue;
                }
                let key = (*published, *protocol, publish.proxy_protocol, v6);
                if listening.contains_key(&key) {
                    continue;
                }
                let task = spawn_forwarder(
                    *published,
                    *protocol,
                    publish.proxy_protocol,
                    v6,
                    routes.clone(),
                    dialer.clone(),
                );
                listening.insert(key, task);
            }
        }

        // A port nobody publishes any more stops being listened on, or a
        // later stack could never claim it.
        listening.retain(|key, task| {
            let (published, protocol, proxy_protocol, v6) = *key;
            // Matched on the flag too: a listener still serving the port but
            // with the wrong proxy-protocol behaviour has already been
            // replaced above, and has to go. An IPv6 listener also goes when
            // the node no longer has a public IPv6 address.
            if (!v6 || has_v6)
                && desired
                    .get(&(published, protocol))
                    .is_some_and(|publish| publish.proxy_protocol == proxy_protocol)
            {
                return true;
            }
            task.abort();
            info!(published, protocol = %protocol, v6, "stopped publishing a port");
            false
        });
        for (published, _, _, _) in listening.keys() {
            if !desired.keys().any(|(p, _)| p == published) {
                routes.set(*published, None);
            }
        }
    }
}

/// Where a published port listens: every IPv4 address, or every IPv6 one.
fn bind_addr(published: u16, v6: bool) -> SocketAddr {
    if v6 {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, published))
    } else {
        SocketAddr::from(([0, 0, 0, 0], published))
    }
}

/// A listener on `[::]:port` that accepts only IPv6, so it coexists with the
/// `0.0.0.0` one whatever `net.ipv6.bindv6only` says (same as the proxy's).
fn bind_v6_socket(protocol: Protocol, bind: SocketAddr) -> std::io::Result<socket2::Socket> {
    use socket2::{Domain, Socket, Type};
    let socket = match protocol {
        Protocol::Tcp => Socket::new(Domain::IPV6, Type::STREAM, Some(socket2::Protocol::TCP))?,
        Protocol::Udp => Socket::new(Domain::IPV6, Type::DGRAM, Some(socket2::Protocol::UDP))?,
    };
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    socket.bind(&bind.into())?;
    if protocol == Protocol::Tcp {
        socket.listen(1024)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn spawn_forwarder(
    published: u16,
    protocol: Protocol,
    proxy_protocol: bool,
    v6: bool,
    routes: Routes,
    dialer: Dialer,
) -> tokio::task::JoinHandle<()> {
    let bind = bind_addr(published, v6);
    info!(%bind, %protocol, proxy_protocol, "publishing a port");
    // Retried from inside the task: something else may hold the port for a
    // while, and a forwarder that gave up for good would leave the port
    // unpublished until the daemon restarts.
    tokio::spawn(async move {
        loop {
            let served = match (protocol, v6) {
                (Protocol::Tcp, false) => {
                    serve_tcp(
                        bind,
                        published,
                        routes.clone(),
                        proxy_protocol,
                        dialer.clone(),
                    )
                    .await
                }
                (Protocol::Udp, false) => {
                    serve_udp(bind, published, routes.clone(), dialer.clone()).await
                }
                (Protocol::Tcp, true) => match bind_v6_socket(protocol, bind)
                    .and_then(|s| tokio::net::TcpListener::from_std(s.into()))
                {
                    Ok(listener) => {
                        serve_tcp_on(
                            listener,
                            published,
                            routes.clone(),
                            proxy_protocol,
                            dialer.clone(),
                        )
                        .await
                    }
                    Err(source) => Err(cl_net::error::NetError::Io {
                        context: format!("bind tcp {bind}"),
                        source,
                    }),
                },
                (Protocol::Udp, true) => match bind_v6_socket(protocol, bind)
                    .and_then(|s| tokio::net::UdpSocket::from_std(s.into()))
                {
                    Ok(socket) => {
                        serve_udp_on(socket, published, routes.clone(), dialer.clone()).await
                    }
                    Err(source) => Err(cl_net::error::NetError::Io {
                        context: format!("bind udp {bind}"),
                        source,
                    }),
                },
            };
            if let Err(e) = served {
                warn!(%bind, %protocol, error = %e, "published port stopped");
            }
            tokio::time::sleep(BIND_RETRY).await;
        }
    })
}

/// Every port this node forwards; the host firewall allows containers to reach exactly these.
pub(crate) fn published_ports(
    state: &ClusterState,
    cfg: &ClusterConfig,
    local_node: &str,
) -> Vec<(Protocol, u16)> {
    desired(state, cfg, local_node)
        .keys()
        .map(|(port, protocol)| (*protocol, *port))
        .collect()
}

/// The container ports of the services this node runs on `network`, that the
/// stack `expose`s: what a sibling container on the same node's egress bridge
/// may reach directly. Docker also resolves a container's `hostname` for every
/// container sharing a bridge, so a service that names itself after a public
/// host (a mail server, say) is found there by anything else on the network.
pub(crate) fn bridge_peer_ports(
    state: &ClusterState,
    local_node: &str,
    network: &str,
) -> Vec<(Protocol, u16)> {
    let mut out = std::collections::BTreeSet::new();
    for (stack, desired) in &state.stacks {
        let Ok(file) = cl_config::StackFile::parse_shared(&desired.spec) else {
            continue;
        };
        for (service, spec) in &file.services {
            let Some(extensions) = &spec.x_clouduler else {
                continue;
            };
            if extensions.expose.is_empty()
                || !spec.networks.iter().any(|n| n == network)
                || !crate::placement::service_nodes(state, stack, service).contains(local_node)
            {
                continue;
            }
            out.extend(extensions.expose.iter().map(|e| (e.protocol, e.port)));
        }
    }
    out.into_iter().collect()
}

/// The stack behind each published port on this node, for messages. The first claimant wins, as in `desired`.
pub(crate) fn published_stacks(
    state: &ClusterState,
    cfg: &ClusterConfig,
    local_node: &str,
) -> BTreeMap<(u16, Protocol), String> {
    let mut out = BTreeMap::new();
    for placement in crate::placement::service_placements(state, cfg) {
        let local = binds_here(state, &placement, local_node);
        for entry in &placement.extensions.expose {
            if !entry.all_nodes && !local {
                continue;
            }
            out.entry((entry.published, entry.protocol))
                .or_insert_with(|| placement.stack.to_string());
        }
    }
    out
}

/// One published port: where it forwards, and how it announces the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Publish {
    /// `None` means published but nothing running behind it right now.
    backend: Option<SocketAddr>,
    proxy_protocol: bool,
}

/// Published ports and the backend behind each, from replicated state alone.
///
/// A service with several replicas is forwarded to the first of them rather
/// than balanced: these are raw connections with no notion of a request to
/// spread, and picking the lowest instance keeps every node choosing the same
/// one. `None` means the port is published but nothing is running behind it,
/// which the forwarder answers by refusing the connection rather than hanging.
///
/// An entry with `all_nodes: false` is left out unless `local_node` runs the
/// service, so only those nodes bind it.
fn desired(
    state: &ClusterState,
    cfg: &ClusterConfig,
    local_node: &str,
) -> BTreeMap<(u16, Protocol), Publish> {
    let mut out: BTreeMap<(u16, Protocol), Publish> = BTreeMap::new();

    for placement in crate::placement::service_placements(state, cfg) {
        let local = binds_here(state, &placement, local_node);
        for entry in &placement.extensions.expose {
            if !entry.all_nodes && !local {
                continue;
            }
            let key = (entry.published, entry.protocol);
            let backend = Publish {
                backend: placement
                    .addresses
                    .first()
                    .map(|ip| SocketAddr::from((*ip, entry.port))),
                // Ignored for UDP, which has no stream to put a header at the
                // front of. The stack validator rejects the combination, so
                // reaching here with both set means an older stack stored
                // before that check existed.
                proxy_protocol: entry.proxy_protocol && entry.protocol == Protocol::Tcp,
            };

            match out.get(&key) {
                // Two services claiming one published port is a config the
                // validator does not catch across stacks. Keeping the first
                // by name at least makes every node agree which one wins.
                Some(_) => warn!(
                    published = entry.published,
                    stack = %placement.stack,
                    service = %placement.service,
                    "published port is already claimed, ignoring this one"
                ),
                None => {
                    out.insert(key, backend);
                }
            }
        }
    }
    out
}

/// Whether `local_node` currently runs the service, which is what an
/// `all_nodes: false` entry needs to be bound here.
fn binds_here(
    state: &ClusterState,
    placement: &crate::placement::ServicePlacement,
    local_node: &str,
) -> bool {
    crate::placement::service_nodes(state, &placement.stack, &placement.service)
        .contains(local_node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placement::fixtures::{cluster_config, state_with, SPEC};
    use cl_raft::ids::InstanceId;

    #[test]
    fn a_bridge_peer_may_reach_the_exposed_container_port_of_a_service_on_its_network() {
        let state = state_with(SPEC, 1);
        assert_eq!(
            bridge_peer_ports(&state, "n1", "default"),
            vec![(Protocol::Tcp, 22)]
        );
        // The container port, not the published one, and only on its own network
        // and the node that runs it.
        assert!(bridge_peer_ports(&state, "n1", "other").is_empty());
        assert!(bridge_peer_ports(&state, "n2", "default").is_empty());
    }

    #[test]
    fn an_exposed_port_forwards_to_the_container_port() {
        let desired = desired(&state_with(SPEC, 1), &cluster_config(), "n1");
        let backend = desired[&(2222, Protocol::Tcp)].backend.expect("a backend");
        assert_eq!(backend.port(), 22);
    }

    /// Losing the container must clear the route rather than leave it
    /// pointing at an address nothing answers on.
    #[test]
    fn a_port_with_nothing_running_keeps_listening_with_no_backend() {
        let mut state = state_with(SPEC, 1);
        state.assignments.remove(&InstanceId::new("blog", "web", 0));

        let desired = desired(&state, &cluster_config(), "n1");
        assert!(desired.contains_key(&(2222, Protocol::Tcp)));
        assert_eq!(desired[&(2222, Protocol::Tcp)].backend, None);
    }

    /// Every node picks the same replica, or a client reconnecting to a
    /// different node lands somewhere else for no reason.
    #[test]
    fn replicas_are_picked_deterministically() {
        let state = state_with(SPEC, 3);
        let first = desired(&state, &cluster_config(), "n1");
        assert_eq!(first, desired(&state, &cluster_config(), "n1"));
    }

    #[test]
    fn an_all_nodes_false_port_binds_only_where_the_container_runs() {
        let spec = SPEC.replace(
            "published: 2222",
            "published: 2222\n          all_nodes: false",
        );
        let state = state_with(&spec, 1);
        assert!(desired(&state, &cluster_config(), "n1").contains_key(&(2222, Protocol::Tcp)));
        assert!(desired(&state, &cluster_config(), "n2").is_empty());
    }

    #[test]
    fn a_stack_exposing_nothing_publishes_nothing() {
        let spec = "networks:\n  default: {}\nservices:\n  web:\n    image: nginx\n";
        assert!(desired(&state_with(spec, 1), &cluster_config(), "n1").is_empty());
    }
}
