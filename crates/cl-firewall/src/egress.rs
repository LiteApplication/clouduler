//! The host firewall of egress, nat and overlay networks: the kill-switch, the
//! overlay source NAT and the `INPUT` filter that keeps containers away from
//! the host's own listeners. See [`crate::iptables`] for how plans are applied.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use cl_config::{Protocol, EGRESS_POOL_BASE, NAT_POOL_BASE};
use ipnet::{Ipv4Net, Ipv6Net};

use crate::iptables::{ChainSpec, Family, IptablesPlan, Jump};
use crate::names::{short_name, CHAIN_USABLE};

/// The overlay address pool (`10.244.0.0/16`).
pub const OVERLAY_POOL: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(10, 244, 0, 0), 16);

/// The ULA pool (`fd63:6c64:7200::/48`) every node-local IPv6 container
/// bridge is carved from. Like the v4 egress and nat pools it is never routed
/// between nodes (NAT66 runs on each node), so every node derives the same
/// subnets independently.
pub const CONTAINER_V6_POOL: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0xfd63, 0x6c64, 0x7200, 0, 0, 0, 0, 0), 48);

pub fn egress_nat_chain(bridge: &str) -> String {
    short_name(NAT_CHAIN_PREFIX, bridge, CHAIN_USABLE)
}

pub fn egress_fwd_chain(bridge: &str) -> String {
    short_name(FWD_CHAIN_PREFIX, bridge, CHAIN_USABLE)
}

/// Every address pool container traffic can originate from on this host: the
/// overlay pool, the egress pool and the nat pool. Anything sourced from one
/// of these reaching the host's own `INPUT` chain is a container talking to
/// the host, never a trusted node.
pub fn container_pools() -> Vec<Ipv4Net> {
    vec![
        overlay_pool(),
        Ipv4Net::new_assert(Ipv4Addr::new(10, EGRESS_POOL_BASE, 0, 0), 16),
        Ipv4Net::new_assert(Ipv4Addr::new(10, NAT_POOL_BASE, 0, 0), 16),
    ]
}

pub fn overlay_pool() -> Ipv4Net {
    OVERLAY_POOL
}

/// The v6 counterpart of [`container_pools`]: the overlay has no IPv6, so
/// this is the one ULA pool.
pub fn container_pools_v6() -> Vec<Ipv6Net> {
    vec![CONTAINER_V6_POOL]
}

/// The chain NAT66 of a nat network's bridge lives in. Prefixed like
/// [`egress_nat_chain`] (so the orphan sweep finds it) but under its own name,
/// so it never shares a chain with the egress rules of a bridge.
pub fn nat66_chain(bridge: &str) -> String {
    short_name(NAT_CHAIN_PREFIX, &format!("v6-{bridge}"), CHAIN_USABLE)
}

/// The forward-accept chain that goes with [`nat66_chain`].
pub fn nat66_fwd_chain(bridge: &str) -> String {
    short_name(FWD_CHAIN_PREFIX, &format!("v6-{bridge}"), CHAIN_USABLE)
}

/// The rules that enforce the kill-switch: NAT egress-network traffic out
/// `iface` and nothing else, drop anything from the bridge that doesn't leave
/// that way.
///
/// `iface` is `None` while the interface has no usable route (down, no
/// gateway). The bridge is then locked down completely rather than left to
/// whatever the main routing table would do with it: no masquerade, no
/// accept, just the drop.
///
/// Each network gets its own chain pair, replaced in one atomic
/// `iptables-restore` rather than flushed and appended to, so there is never
/// an instant where the kill-switch is empty.
///
/// The filter chain is jumped to from the top of `DOCKER-USER` (or of
/// `FORWARD` when docker has no such chain). It has to come first: docker's
/// own rules accept forwarded traffic from its bridges, and a kill-switch
/// evaluated after them would never see it.
///
/// `peer_ports` are container ports that other containers on the same bridge
/// may reach (a service's `x-clouduler.expose` ports). Docker filters traffic
/// between two containers of one bridge through this chain too, so without them
/// the final drop would cut a container off from a sibling it shares the
/// bridge with, even though both are on it.
pub fn egress_iptables_plan(
    bridge: &str,
    subnet: Ipv4Net,
    iface: Option<&str>,
    peer_ports: &[(Protocol, u16)],
) -> IptablesPlan {
    egress_plan(bridge, &subnet.to_string(), iface, Family::V4, peer_ports)
}

/// The IPv6 kill-switch of an egress bridge: [`egress_iptables_plan`] in
/// `ip6tables`, with the bridge's ULA `subnet` masqueraded. The chains carry
/// the same names as the v4 ones (the two families keep separate tables), and
/// with no `iface` the bridge is locked down the same way, so a tunnel with no
/// v6 route leaks nothing around it.
pub fn egress_iptables_plan_v6(
    bridge: &str,
    subnet: Ipv6Net,
    iface: Option<&str>,
    peer_ports: &[(Protocol, u16)],
) -> IptablesPlan {
    egress_plan(bridge, &subnet.to_string(), iface, Family::V6, peer_ports)
}

fn egress_plan(
    bridge: &str,
    subnet: &str,
    iface: Option<&str>,
    family: Family,
    peer_ports: &[(Protocol, u16)],
) -> IptablesPlan {
    let nat_name = egress_nat_chain(bridge);
    let fwd_name = egress_fwd_chain(bridge);

    let mut nat = ChainSpec::new("nat", &nat_name);
    let mut fwd = ChainSpec::new("filter", &fwd_name);

    // Replies to connections someone else opened towards a container on this
    // bridge (a docker-published port, say). Running ahead of docker's rules
    // means this chain now has to let those replies out itself, or the
    // bridge-wide drop below would eat them. Restricted to the reply
    // direction so a connection the container itself opened never rides this
    // rule out of the wrong interface.
    fwd.push(&[
        "-i",
        bridge,
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "--ctdir",
        "REPLY",
        "-j",
        "ACCEPT",
    ]);

    if let Some(iface) = iface {
        nat.push(&["-s", subnet, "-o", iface, "-j", "MASQUERADE"]);
        fwd.push(&["-i", bridge, "-o", iface, "-j", "ACCEPT"]);
        fwd.push(&[
            "-i",
            iface,
            "-o",
            bridge,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]);
    }
    // Container to container on this bridge, to the listed ports only. The
    // packet leaves through the bridge it came in on, so it never touches `iface`.
    let peer_ports: BTreeSet<(String, u16)> = peer_ports
        .iter()
        .map(|(protocol, port)| (protocol.to_string(), *port))
        .collect();
    for (protocol, port) in &peer_ports {
        fwd.push(&[
            "-i",
            bridge,
            "-o",
            bridge,
            "-p",
            protocol,
            "--dport",
            &port.to_string(),
            "-j",
            "ACCEPT",
        ]);
    }
    // Anything from the bridge that didn't just get accepted above is dropped
    // here: the kill-switch. No interface, no route out, ever, from this
    // chain's point of view.
    fwd.push(&["-i", bridge, "-j", "DROP"]);

    IptablesPlan {
        family,
        chains: vec![nat, fwd],
        jumps: vec![
            Jump::new("nat", &["POSTROUTING"], &nat_name, false),
            Jump::new("filter", &["DOCKER-USER", "FORWARD"], &fwd_name, true),
        ],
    }
}

/// NAT66 for a nat network's bridge: the v6 side of what docker's masquerade
/// does for v4, which docker leaves to this daemon. Anything from the bridge's
/// ULA `subnet` that leaves by another interface is masqueraded, and the
/// forward chain lets it out and lets its replies back, ahead of docker's own
/// rules (jumped to from the top of `DOCKER-USER`, like the kill-switch).
///
/// `! -o bridge` keeps traffic between containers on the same bridge out of
/// both rules: it is bridged, never routed, and must not be source-rewritten.
///
/// The accept is preceded by a drop of anything the bridge sends into the
/// container ULA pool: another container bridge is "another interface" too,
/// and docker's own isolation rules only run behind `DOCKER-USER`, so without
/// the drop a nat container could reach every other network's containers.
pub fn nat66_plan(bridge: &str, subnet: Ipv6Net) -> IptablesPlan {
    let nat_name = nat66_chain(bridge);
    let fwd_name = nat66_fwd_chain(bridge);
    let subnet = subnet.to_string();

    let mut nat = ChainSpec::new("nat", &nat_name);
    nat.push(&["-s", &subnet, "!", "-o", bridge, "-j", "MASQUERADE"]);

    let mut fwd = ChainSpec::new("filter", &fwd_name);
    fwd.push(&[
        "-i",
        bridge,
        "-d",
        &CONTAINER_V6_POOL.to_string(),
        "-j",
        "DROP",
    ]);
    fwd.push(&["-i", bridge, "!", "-o", bridge, "-j", "ACCEPT"]);
    fwd.push(&[
        "-o",
        bridge,
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ]);

    IptablesPlan {
        family: Family::V6,
        chains: vec![nat, fwd],
        jumps: vec![
            Jump::new("nat", &["POSTROUTING"], &nat_name, false),
            Jump::new("filter", &["DOCKER-USER", "FORWARD"], &fwd_name, true),
        ],
    }
}

pub const OVERLAY_SNAT_CHAIN: &str = "CLDR-OVL-SNAT";

/// Source-NATs a container's overlay address when it talks to another node's
/// proxy on the cluster network.
///
/// Overlay networks are created with docker's own masquerade off, so a packet
/// from an overlay container to a node address (where that node's reverse
/// proxy answers for every route published on the network) leaves this host
/// still carrying the overlay source. The underlay (a tailnet, say) drops it,
/// so the proxy was only reachable on the container's own node. Masquerading
/// `overlay_pool` -> `node_addrs` makes the remote proxy see this node's own
/// internal address, which sits inside the network's subnet and passes the
/// proxy's network gate.
///
/// Only TCP to `proxy_ports` is NATed. That is all this exists for, and
/// masquerading every port would launder a container's traffic into a trusted
/// node address on any service the other node listens on (its API, raft, the
/// drive endpoints), which those services take as proof of a real node. The
/// other node's own `CLDR-IN` filter lets the proxy ports through to
/// containers and nothing else.
///
/// ICMP echo requests are NATed too, so a container can ping every node by
/// its internal address, not only its own. An echo reply is all that comes
/// back, and every node's `CLDR-IN` already accepts echo requests.
///
/// A node's own address is never listed: it is delivered locally, before
/// `POSTROUTING`.
///
/// `marked` are overlay subnets whose containers must not be taken for trusted
/// ones on every route: their connections to a proxy leave from the given
/// source ports, which is all the remote proxy can tell them apart by.
pub fn overlay_snat_plan(
    pool: Ipv4Net,
    node_addrs: &[Ipv4Addr],
    proxy_ports: &[u16],
    marked: &[(Ipv4Net, RangeInclusive<u16>)],
) -> IptablesPlan {
    let mut chain = ChainSpec::new("nat", OVERLAY_SNAT_CHAIN);
    let pool = pool.to_string();
    let ports: BTreeSet<u16> = proxy_ports.iter().copied().collect();
    let ports = ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    for addr in node_addrs {
        let addr = format!("{addr}/32");
        if !ports.is_empty() {
            // Ahead of the pool wide rule, which would keep their own port.
            for (subnet, sources) in marked {
                chain.push(&[
                    "-s",
                    &subnet.to_string(),
                    "-d",
                    &addr,
                    "-p",
                    "tcp",
                    "-m",
                    "multiport",
                    "--dports",
                    &ports,
                    "-j",
                    "MASQUERADE",
                    "--to-ports",
                    &format!("{}-{}", sources.start(), sources.end()),
                ]);
            }
            chain.push(&[
                "-s",
                &pool,
                "-d",
                &addr,
                "-p",
                "tcp",
                "-m",
                "multiport",
                "--dports",
                &ports,
                "-j",
                "MASQUERADE",
            ]);
        }
        chain.push(&[
            "-s",
            &pool,
            "-d",
            &addr,
            "-p",
            "icmp",
            "--icmp-type",
            "echo-request",
            "-j",
            "MASQUERADE",
        ]);
    }
    IptablesPlan {
        family: Default::default(),
        chains: vec![chain],
        jumps: vec![Jump::new(
            "nat",
            &["POSTROUTING"],
            OVERLAY_SNAT_CHAIN,
            false,
        )],
    }
}

pub const CONTAINER_INPUT_CHAIN: &str = "CLDR-IN";

/// Host services a container is allowed to reach, besides DNS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostServices {
    /// TCP ports of the reverse proxy (http and https).
    pub proxy_ports: Vec<u16>,
    /// Non-HTTP ports clouduler itself publishes on every node
    /// (`x-clouduler.expose`).
    pub published: Vec<(Protocol, u16)>,
    /// Stacks whose containers are held to an `allowed` list; their rules come
    /// ahead of the pool-wide ones below. See `crate::restrict`.
    pub restricted: Vec<crate::restrict::Restriction>,
    /// Managed private networks this node implements, as `(subnet, gateway)`:
    /// their containers are held to the same rules as the overlay's, with DNS
    /// answered on the network's own gateway.
    pub managed: Vec<(Ipv4Net, Ipv4Addr)>,
    /// Container bridges by interface name (egress, wireguard and nat). Each
    /// gets a final `-i <bridge> -j DROP` behind the accepts and the pool
    /// drops, so a spoofed source address cannot slip past the pool match.
    pub bridges: Vec<String>,
}

/// The `INPUT` filter that keeps containers away from the host's own listeners.
///
/// Bridges carry host addresses (`10.244.x.1`, `10.245.x.1`, `10.246.x.1`), so
/// anything the host listens on at `0.0.0.0` (the API, the raft RPC, the drive
/// endpoints, a docker socket on tcp) is reachable from every container unless
/// the host refuses. This chain is jumped to from position 1 of `INPUT`, and
/// matches by source subnet (`pools`), not by interface, so a container cannot
/// dodge it by arriving on a bridge nobody listed.
///
/// What a container may reach, and why; everything else from `pools` is
/// dropped:
///
/// * Replies to connections the host opened (`ESTABLISHED,RELATED`): the
///   proxy talking to a container, health checks, `docker exec`.
/// * DNS (udp and tcp 53) to an overlay gateway address: the internal
///   resolver is bound on each overlay bridge's gateway and handed to every
///   container.
/// * The reverse proxy's http and https ports: containers reach routes
///   published on the cluster network through a node address, and the
///   same-node nat hairpin lands here too.
/// * Ports clouduler publishes with `x-clouduler.expose`, whose forwarders
///   listen on every node's addresses.
/// * ICMP echo, so a container can tell whether its gateway is up.
///
/// Docker `-p` published ports are not listed: traffic to them is
/// DNAT-ed in `PREROUTING` and forwarded, never delivered to `INPUT`.
pub fn container_input_plan(
    overlay_pool: Ipv4Net,
    pools: &[Ipv4Net],
    services: &HostServices,
) -> IptablesPlan {
    let mut chain = ChainSpec::new("filter", CONTAINER_INPUT_CHAIN);
    let overlay = overlay_pool.to_string();

    chain.push(&[
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ]);

    let proxy_ports: BTreeSet<u16> = services.proxy_ports.iter().copied().collect();
    let published: BTreeSet<(String, u16)> = services
        .published
        .iter()
        .map(|(proto, port)| (proto.to_string(), *port))
        .collect();

    for rule in crate::restrict::input_rules(
        &services.restricted,
        overlay_pool,
        &services.proxy_ports,
        &services.published,
    ) {
        chain.rules.push(rule.join(" "));
    }

    // Every source pool with where its DNS is answered: the overlay gateways
    // for the node-local pools, a managed network's own gateway for its subnet.
    let managed: BTreeSet<(Ipv4Net, Ipv4Addr)> = services.managed.iter().copied().collect();
    let sources: Vec<(Ipv4Net, String)> = pools
        .iter()
        .map(|pool| (*pool, overlay.clone()))
        .chain(
            managed
                .iter()
                .map(|(subnet, gateway)| (*subnet, format!("{gateway}/32"))),
        )
        .collect();
    for (pool, dns_dst) in &sources {
        let src = pool.to_string();
        for proto in ["udp", "tcp"] {
            chain.push(&[
                "-s", &src, "-d", dns_dst, "-p", proto, "--dport", "53", "-j", "ACCEPT",
            ]);
        }
        if !proxy_ports.is_empty() {
            let ports = proxy_ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",");
            chain.push(&[
                "-s",
                &src,
                "-p",
                "tcp",
                "-m",
                "multiport",
                "--dports",
                &ports,
                "-j",
                "ACCEPT",
            ]);
        }
        for (proto, port) in &published {
            chain.push(&[
                "-s",
                &src,
                "-p",
                proto,
                "--dport",
                &port.to_string(),
                "-j",
                "ACCEPT",
            ]);
        }
        chain.push(&[
            "-s",
            &src,
            "-p",
            "icmp",
            "--icmp-type",
            "echo-request",
            "-j",
            "ACCEPT",
        ]);
    }
    for (pool, _) in &sources {
        chain.push(&["-s", &pool.to_string(), "-j", "DROP"]);
    }
    // Second net behind the source-pool drops, like the v6 chain: whatever
    // arrives on a container bridge and matched no accept rule above.
    for bridge in &services.bridges {
        chain.push(&["-i", bridge, "-j", "DROP"]);
    }

    IptablesPlan {
        family: Default::default(),
        chains: vec![chain],
        jumps: vec![Jump::new("filter", &["INPUT"], CONTAINER_INPUT_CHAIN, true)],
    }
}

/// The IPv6 `CLDR-IN`: containers may reach nothing on the host except replies
/// to what the host opened and the ICMPv6 that neighbour discovery needs
/// (neighbour solicitation and advertisement, router solicitation). Containers
/// keep using IPv4 for DNS and the proxy.
///
/// Without this, every `[::]` listener on the host (the API, raft, sshd) would
/// be reachable from a container. Matching only the ULA source pool is not
/// enough: a container also has an `fe80::` link-local address, and it can
/// reach a host listener with that as its source. So the rules match by input
/// interface for every container `bridges` that carries v6, and the pool
/// match stays behind them as a second net. Same chain name and position as
/// the v4 chain: the top of `INPUT`.
pub fn container_input_plan_v6(pools: &[Ipv6Net], bridges: &[String]) -> IptablesPlan {
    let mut chain = ChainSpec::new("filter", CONTAINER_INPUT_CHAIN);
    chain.push(&[
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ]);
    for bridge in bridges {
        for icmp in [
            "neighbour-solicitation",
            "neighbour-advertisement",
            "router-solicitation",
        ] {
            chain.push(&[
                "-i",
                bridge,
                "-p",
                "ipv6-icmp",
                "--icmpv6-type",
                icmp,
                "-j",
                "ACCEPT",
            ]);
        }
        chain.push(&["-i", bridge, "-j", "DROP"]);
    }
    for pool in pools {
        let src = pool.to_string();
        for icmp in [
            "neighbour-solicitation",
            "neighbour-advertisement",
            "router-solicitation",
        ] {
            chain.push(&[
                "-s",
                &src,
                "-p",
                "ipv6-icmp",
                "--icmpv6-type",
                icmp,
                "-j",
                "ACCEPT",
            ]);
        }
    }
    for pool in pools {
        chain.push(&["-s", &pool.to_string(), "-j", "DROP"]);
    }
    IptablesPlan {
        family: Family::V6,
        chains: vec![chain],
        jumps: vec![Jump::new("filter", &["INPUT"], CONTAINER_INPUT_CHAIN, true)],
    }
}

/// Chain-name prefixes this module and `wireguard` create. The orphan sweep
/// touches chains with these prefixes and nothing else.
pub const NAT_CHAIN_PREFIX: &str = "CLDR-NAT-";

pub const FWD_CHAIN_PREFIX: &str = "CLDR-FWD-";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ruleset_only_accepts_traffic_out_the_named_interface() {
        let plan = egress_iptables_plan(
            "clex-vpn",
            "10.245.7.0/24".parse().unwrap(),
            Some("wg0"),
            &[],
        );
        let fwd = rules(&plan, &egress_fwd_chain("clex-vpn"));
        assert!(fwd
            .iter()
            .any(|r| r.contains("-o wg0") && r.ends_with("-j ACCEPT")));
        // The drop has to come after the accept-out-wg0 rule, or it would
        // never be reached; iptables evaluates in order.
        let drop_pos = fwd.iter().position(|r| r.ends_with("-j DROP")).unwrap();
        let accept_pos = fwd.iter().position(|r| r.contains("-o wg0")).unwrap();
        assert!(accept_pos < drop_pos);
        assert_eq!(drop_pos, fwd.len() - 1, "the drop must be last");
    }

    #[test]
    fn replies_to_inbound_connections_are_let_out_but_only_in_the_reply_direction() {
        let plan = egress_iptables_plan(
            "clex-vpn",
            "10.245.7.0/24".parse().unwrap(),
            Some("wg0"),
            &[],
        );
        let fwd = rules(&plan, &egress_fwd_chain("clex-vpn"));
        assert!(fwd[0].contains("--ctdir REPLY") && fwd[0].contains("-i clex-vpn"));
    }

    #[test]
    fn without_an_interface_the_bridge_is_locked_down() {
        let plan = egress_iptables_plan("clex-vpn", "10.245.7.0/24".parse().unwrap(), None, &[]);
        let fwd = rules(&plan, &egress_fwd_chain("clex-vpn"));
        assert_eq!(fwd.last().unwrap(), "-i clex-vpn -j DROP");
        assert!(!fwd.iter().any(|r| r.contains("-o ")));
        assert!(rules(&plan, &egress_nat_chain("clex-vpn")).is_empty());
    }

    #[test]
    fn the_kill_switch_runs_before_dockers_own_forward_rules() {
        let plan = egress_iptables_plan(
            "clex-vpn",
            "10.245.7.0/24".parse().unwrap(),
            Some("wg0"),
            &[],
        );
        let jump = plan
            .jumps
            .iter()
            .find(|j| j.chain == egress_fwd_chain("clex-vpn"))
            .unwrap();
        assert!(jump.first);
        assert_eq!(jump.parents, vec!["DOCKER-USER", "FORWARD"]);
    }

    #[test]
    fn peer_ports_let_containers_of_one_bridge_reach_each_other_before_the_drop() {
        let ports = [
            (Protocol::Tcp, 993),
            (Protocol::Udp, 53),
            (Protocol::Tcp, 993),
        ];
        let plan = egress_iptables_plan(
            "clex-vpn",
            "10.245.7.0/24".parse().unwrap(),
            Some("wg0"),
            &ports,
        );
        let fwd = rules(&plan, &egress_fwd_chain("clex-vpn"));
        let tcp = fwd
            .iter()
            .position(|r| r == "-i clex-vpn -o clex-vpn -p tcp --dport 993 -j ACCEPT")
            .expect("tcp rule");
        assert!(fwd
            .iter()
            .any(|r| r == "-i clex-vpn -o clex-vpn -p udp --dport 53 -j ACCEPT"));
        // Listed twice, installed once.
        assert_eq!(fwd.iter().filter(|r| r.contains("--dport 993")).count(), 1);
        assert!(tcp < fwd.len() - 1);
        assert_eq!(fwd.last().unwrap(), "-i clex-vpn -j DROP");
        // Only the listed ports: nothing else between two containers.
        assert!(!fwd.iter().any(|r| r == "-i clex-vpn -o clex-vpn -j ACCEPT"));
    }

    #[test]
    fn the_masquerade_rule_scopes_to_the_subnet_and_interface() {
        let plan = egress_iptables_plan(
            "clex-vpn",
            "10.245.7.0/24".parse().unwrap(),
            Some("wg0"),
            &[],
        );
        let nat = rules(&plan, &egress_nat_chain("clex-vpn"));
        assert_eq!(nat, vec!["-s 10.245.7.0/24 -o wg0 -j MASQUERADE"]);
    }

    #[test]
    fn marked_subnets_get_their_source_ports_ahead_of_the_pool_rule() {
        let plan = overlay_snat_plan(
            "10.244.0.0/16".parse().unwrap(),
            &["100.64.0.1".parse().unwrap()],
            &[443],
            &[("10.244.3.0/24".parse().unwrap(), 20000..=20999)],
        );
        let rules = rules(&plan, OVERLAY_SNAT_CHAIN);
        assert_eq!(
            rules[0],
            "-s 10.244.3.0/24 -d 100.64.0.1/32 -p tcp -m multiport --dports 443 -j MASQUERADE --to-ports 20000-20999"
        );
        assert!(rules[1].starts_with("-s 10.244.0.0/16"));
    }

    #[test]
    fn the_overlay_snat_only_masquerades_proxy_ports_and_pings_towards_the_listed_nodes() {
        let plan = overlay_snat_plan(
            "10.244.0.0/16".parse().unwrap(),
            &[Ipv4Addr::new(100, 64, 0, 1), Ipv4Addr::new(100, 64, 0, 2)],
            &[443, 80, 443],
            &[],
        );
        let rules = rules(&plan, OVERLAY_SNAT_CHAIN);
        assert_eq!(
            rules,
            vec![
                "-s 10.244.0.0/16 -d 100.64.0.1/32 -p tcp -m multiport --dports 80,443 -j MASQUERADE",
                "-s 10.244.0.0/16 -d 100.64.0.1/32 -p icmp --icmp-type echo-request -j MASQUERADE",
                "-s 10.244.0.0/16 -d 100.64.0.2/32 -p tcp -m multiport --dports 80,443 -j MASQUERADE",
                "-s 10.244.0.0/16 -d 100.64.0.2/32 -p icmp --icmp-type echo-request -j MASQUERADE",
            ]
        );
        // With the proxy off a node is still pingable.
        let no_proxy = overlay_snat_plan(
            "10.244.0.0/16".parse().unwrap(),
            &[Ipv4Addr::new(100, 64, 0, 1)],
            &[],
            &[],
        );
        assert_eq!(
            self::rules(&no_proxy, OVERLAY_SNAT_CHAIN),
            vec![
                "-s 10.244.0.0/16 -d 100.64.0.1/32 -p icmp --icmp-type echo-request -j MASQUERADE"
            ]
        );
        // No address, no rule: the chain is still replaced so a removed node
        // stops being NATed.
        let empty = overlay_snat_plan("10.244.0.0/16".parse().unwrap(), &[], &[80], &[]);
        assert!(self::rules(&empty, OVERLAY_SNAT_CHAIN).is_empty());
    }

    #[test]
    fn a_managed_subnet_is_a_container_source_with_dns_at_its_gateway() {
        let plan = container_input_plan(
            overlay_pool(),
            &container_pools(),
            &HostServices {
                managed: vec![(
                    "192.168.70.0/24".parse().unwrap(),
                    "192.168.70.1".parse().unwrap(),
                )],
                ..HostServices::default()
            },
        );
        let rules = rules(&plan, CONTAINER_INPUT_CHAIN);
        assert!(
            rules.iter().any(|r| r.contains("-s 192.168.70.0/24")
                && r.contains("-d 192.168.70.1/32")
                && r.contains("--dport 53")),
            "{rules:#?}"
        );
        assert!(rules
            .iter()
            .any(|r| r.contains("-s 192.168.70.0/24") && r.contains("DROP")));
    }

    #[test]
    fn the_container_input_filter_sits_first_in_input() {
        let plan = input_plan();
        assert_eq!(plan.jumps.len(), 1);
        assert_eq!(plan.jumps[0].parents, vec!["INPUT"]);
        assert!(plan.jumps[0].first);
    }

    #[test]
    fn the_container_input_filter_allows_exactly_the_documented_services() {
        let rules = rules(&input_plan(), CONTAINER_INPUT_CHAIN);
        assert_eq!(
            rules[0],
            "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
        );
        let overlay = "-s 10.244.0.0/16";
        assert!(rules.contains(&format!(
            "{overlay} -d 10.244.0.0/16 -p udp --dport 53 -j ACCEPT"
        )));
        assert!(rules.contains(&format!(
            "{overlay} -d 10.244.0.0/16 -p tcp --dport 53 -j ACCEPT"
        )));
        assert!(rules.contains(&format!(
            "{overlay} -p tcp -m multiport --dports 80,443 -j ACCEPT"
        )));
        assert!(rules.contains(&format!("{overlay} -p tcp --dport 2222 -j ACCEPT")));
        assert!(rules.contains(&format!("{overlay} -p udp --dport 51413 -j ACCEPT")));
        // The nat and egress pools get the same treatment.
        assert!(rules.contains(
            &"-s 10.246.0.0/16 -p tcp -m multiport --dports 80,443 -j ACCEPT".to_string()
        ));
        // Nothing accepts a port that was not listed.
        assert!(!rules.iter().any(|r| r.contains("--dport 7000")));
    }

    #[test]
    fn the_container_input_filter_drops_every_pool_after_all_the_accepts() {
        let rules = rules(&input_plan(), CONTAINER_INPUT_CHAIN);
        let drops: Vec<&String> = rules.iter().filter(|r| r.ends_with("-j DROP")).collect();
        assert_eq!(
            drops,
            vec![
                "-s 10.244.0.0/16 -j DROP",
                "-s 10.245.0.0/16 -j DROP",
                "-s 10.246.0.0/16 -j DROP"
            ]
        );
        let first_drop = rules.iter().position(|r| r.ends_with("-j DROP")).unwrap();
        assert!(rules[first_drop..].iter().all(|r| r.ends_with("-j DROP")));
    }

    #[test]
    fn container_bridges_are_dropped_last_by_interface() {
        let plan = container_input_plan(
            overlay_pool(),
            &container_pools(),
            &HostServices {
                proxy_ports: vec![80, 443],
                bridges: vec!["clex-vpn".into(), "clnat-a".into()],
                ..HostServices::default()
            },
        );
        let rules = rules(&plan, CONTAINER_INPUT_CHAIN);
        let n = rules.len();
        assert_eq!(rules[n - 2], "-i clex-vpn -j DROP");
        assert_eq!(rules[n - 1], "-i clnat-a -j DROP");
        // Every accept comes before the first drop.
        let first_drop = rules.iter().position(|r| r.ends_with("-j DROP")).unwrap();
        assert!(rules[first_drop..].iter().all(|r| r.ends_with("-j DROP")));
    }

    #[test]
    fn a_disabled_proxy_opens_no_proxy_port() {
        let plan =
            container_input_plan(overlay_pool(), &container_pools(), &HostServices::default());
        assert!(!rules(&plan, CONTAINER_INPUT_CHAIN)
            .iter()
            .any(|r| r.contains("multiport")));
    }

    fn input_plan() -> IptablesPlan {
        container_input_plan(
            overlay_pool(),
            &container_pools(),
            &HostServices {
                proxy_ports: vec![80, 443],
                published: vec![(Protocol::Tcp, 2222), (Protocol::Udp, 51413)],
                ..HostServices::default()
            },
        )
    }

    fn rules(plan: &IptablesPlan, chain: &str) -> Vec<String> {
        plan.chain(chain)
            .unwrap_or_else(|| panic!("no chain {chain}"))
            .rules
            .clone()
    }

    #[test]
    fn the_v6_kill_switch_mirrors_the_v4_one_in_ip6tables() {
        let subnet: Ipv6Net = "fd63:6c64:7200:f507::/64".parse().unwrap();
        let plan = egress_iptables_plan_v6("clex-vpn", subnet, Some("wg0"), &[]);
        assert_eq!(plan.family, Family::V6);
        assert_eq!(
            rules(&plan, &egress_nat_chain("clex-vpn")),
            vec!["-s fd63:6c64:7200:f507::/64 -o wg0 -j MASQUERADE"]
        );
        let fwd = rules(&plan, &egress_fwd_chain("clex-vpn"));
        assert!(fwd[0].contains("--ctdir REPLY") && fwd[0].contains("-i clex-vpn"));
        assert!(fwd.iter().any(|r| r == "-i clex-vpn -o wg0 -j ACCEPT"));
        assert_eq!(fwd.last().unwrap(), "-i clex-vpn -j DROP");
        let jump = plan
            .jumps
            .iter()
            .find(|j| j.chain == egress_fwd_chain("clex-vpn"))
            .unwrap();
        assert!(jump.first);
        assert_eq!(jump.parents, vec!["DOCKER-USER", "FORWARD"]);
    }

    #[test]
    fn without_a_v6_route_the_v6_bridge_is_locked_down() {
        let subnet: Ipv6Net = "fd63:6c64:7200:f507::/64".parse().unwrap();
        let plan = egress_iptables_plan_v6("clex-vpn", subnet, None, &[]);
        let fwd = rules(&plan, &egress_fwd_chain("clex-vpn"));
        assert_eq!(fwd.last().unwrap(), "-i clex-vpn -j DROP");
        assert!(!fwd.iter().any(|r| r.contains("-o ")));
        assert!(rules(&plan, &egress_nat_chain("clex-vpn")).is_empty());
    }

    #[test]
    fn nat66_masquerades_only_what_leaves_the_bridge() {
        let subnet: Ipv6Net = "fd63:6c64:7200:f607::/64".parse().unwrap();
        let plan = nat66_plan("clex-nat", subnet);
        assert_eq!(plan.family, Family::V6);
        assert_eq!(
            rules(&plan, &nat66_chain("clex-nat")),
            vec!["-s fd63:6c64:7200:f607::/64 ! -o clex-nat -j MASQUERADE"]
        );
        let fwd = rules(&plan, &nat66_fwd_chain("clex-nat"));
        assert_eq!(fwd[1], "-i clex-nat ! -o clex-nat -j ACCEPT");
        assert!(fwd[2].starts_with("-o clex-nat -m conntrack"));
        // Never the chain of an egress bridge of the same name.
        assert_ne!(nat66_chain("clex-nat"), egress_nat_chain("clex-nat"));
        assert!(nat66_chain("clex-nat").starts_with(NAT_CHAIN_PREFIX));
        assert!(nat66_fwd_chain("clex-nat").starts_with(FWD_CHAIN_PREFIX));
        assert!(nat66_chain("clex-a-very-long-nat-network-nam").len() <= CHAIN_USABLE);
    }

    #[test]
    fn the_v6_input_filter_allows_only_replies_and_neighbour_discovery() {
        let plan = container_input_plan_v6(&container_pools_v6(), &[]);
        assert_eq!(plan.family, Family::V6);
        assert_eq!(plan.jumps.len(), 1);
        assert_eq!(plan.jumps[0].parents, vec!["INPUT"]);
        assert!(plan.jumps[0].first);
        let rules = rules(&plan, CONTAINER_INPUT_CHAIN);
        assert_eq!(
            rules,
            vec![
                "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                "-s fd63:6c64:7200::/48 -p ipv6-icmp --icmpv6-type neighbour-solicitation -j ACCEPT",
                "-s fd63:6c64:7200::/48 -p ipv6-icmp --icmpv6-type neighbour-advertisement -j ACCEPT",
                "-s fd63:6c64:7200::/48 -p ipv6-icmp --icmpv6-type router-solicitation -j ACCEPT",
                "-s fd63:6c64:7200::/48 -j DROP",
            ]
        );
    }

    #[test]
    fn the_v6_input_filter_drops_everything_from_a_container_bridge_even_without_a_ula_source() {
        let bridges = vec!["clex-vpn".to_string(), "br-abc".to_string()];
        let plan = container_input_plan_v6(&container_pools_v6(), &bridges);
        let rules = rules(&plan, CONTAINER_INPUT_CHAIN);
        assert_eq!(
            rules[0],
            "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
        );
        for bridge in ["clex-vpn", "br-abc"] {
            let ns = rules
                .iter()
                .position(|r| {
                    r == &format!(
                        "-i {bridge} -p ipv6-icmp --icmpv6-type neighbour-solicitation -j ACCEPT"
                    )
                })
                .expect("neighbour solicitation accepted");
            let drop = rules
                .iter()
                .position(|r| r == &format!("-i {bridge} -j DROP"))
                .expect("bridge dropped");
            assert!(ns < drop);
        }
        // Router advertisements from a container are never accepted.
        assert!(!rules.iter().any(|r| r.contains("router-advertisement")));
        // The source-pool rules stay behind the interface rules.
        let pool_drop = rules
            .iter()
            .position(|r| r == "-s fd63:6c64:7200::/48 -j DROP")
            .unwrap();
        assert!(rules.iter().position(|r| r == "-i br-abc -j DROP").unwrap() < pool_drop);
    }

    #[test]
    fn nat66_never_lets_a_container_into_another_bridges_ula() {
        let subnet: Ipv6Net = "fd63:6c64:7200:f607::/64".parse().unwrap();
        let fwd = rules(
            &nat66_plan("clex-nat", subnet),
            &nat66_fwd_chain("clex-nat"),
        );
        let drop = fwd
            .iter()
            .position(|r| r == "-i clex-nat -d fd63:6c64:7200::/48 -j DROP")
            .expect("ula pool dropped");
        let accept = fwd
            .iter()
            .position(|r| r == "-i clex-nat ! -o clex-nat -j ACCEPT")
            .unwrap();
        assert!(drop < accept);
    }

    #[test]
    fn chain_names_never_exceed_the_iptables_limit() {
        let bridge = "clex-a-very-long-egress-nam";
        assert!(egress_nat_chain(bridge).len() <= CHAIN_USABLE);
        assert!(egress_fwd_chain(bridge).len() <= CHAIN_USABLE);
    }
}
