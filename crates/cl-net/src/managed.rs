//! Node ports and routes of managed private networks (see
//! `cl_config::Network::managed`); their firewall is `cl_firewall::managed`.
//!
//! The node address lives on a **node port** (see [`port_veth_name`]), a veth
//! whose peer is enslaved to the bridge, with a MAC of its own
//! ([`node_port_mac`]) instead of a secondary address on the bridge (whose MAC
//! is the anycast gateway one that never crosses the VXLAN). Every node
//! therefore answers ARP for its own node address with a unique MAC and the
//! node addresses reach each other over the tunnel. A packet that enters a node
//! from outside for **another** node's address is routed out the node port (a
//! /32 route per peer address, see [`route_commands`]).

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use crate::error::Result;

/// Name of the node port (host end of the veth carrying the node address) of
/// a network, from its bridge key (`managed_key`).
pub fn port_veth_name(key: &str) -> String {
    cl_firewall::names::short_name("clmh-", key, 15)
}

/// The end of the node port enslaved to the network's bridge.
pub fn port_peer_name(key: &str) -> String {
    crate::egress::short_name("clmp-", key, 15)
}

/// MAC of a node's port on a managed network: locally administered unicast,
/// unique per `(network, node)`, and never the `0x02` anycast gateway MAC
/// (which the tunnel keeps local), so node addresses reach each other over
/// the VXLAN.
pub fn node_port_mac(key: &str, node: &str) -> [u8; 6] {
    crate::container_net::host_port_mac(key, node)
}

/// The `ip` commands that make the /32 routes of `peers` via `port`, from
/// `src`, exactly the `current` ones (peer addresses already routed there).
pub fn route_commands(
    port: &str,
    src: Ipv4Addr,
    peers: &BTreeSet<Ipv4Addr>,
    current: &BTreeSet<Ipv4Addr>,
) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for stale in current.difference(peers) {
        out.push(
            ["route", "del", &format!("{stale}/32"), "dev", port]
                .map(String::from)
                .to_vec(),
        );
    }
    for missing in peers.difference(current) {
        out.push(
            [
                "route",
                "replace",
                &format!("{missing}/32"),
                "dev",
                port,
                "src",
                &src.to_string(),
                "scope",
                "link",
            ]
            .map(String::from)
            .to_vec(),
        );
    }
    out
}

/// The host routes `ip -4 -o route show dev PORT` lists (`a.b.c.d scope link`
/// or `a.b.c.d/32 ...`).
pub fn parse_routes(listing: &str) -> BTreeSet<Ipv4Addr> {
    listing
        .lines()
        .filter_map(|l| {
            let dest = l.split_whitespace().next()?;
            dest.strip_suffix("/32").unwrap_or(dest).parse().ok()
        })
        .collect()
}

/// Route the addresses of the other nodes through the node port. Blocking.
pub fn reconcile_peer_routes(port: &str, src: Ipv4Addr, peers: &BTreeSet<Ipv4Addr>) -> Result<()> {
    let listing = ip(&["-o", "route", "show", "dev", port], true).unwrap_or_default();
    for command in route_commands(port, src, peers, &parse_routes(&listing)) {
        let args: Vec<&str> = command.iter().map(String::as_str).collect();
        ip(&args, true)?;
    }
    Ok(())
}

fn ip(args: &[&str], v4: bool) -> Result<String> {
    let mut cmd = std::process::Command::new("ip");
    if v4 {
        cmd.arg("-4");
    }
    let out = cmd
        .args(args)
        .output()
        .map_err(|e| crate::error::NetError::Io {
            context: "running ip".to_string(),
            source: e,
        })?;
    if !out.status.success() {
        return Err(crate::error::NetError::Io {
            context: format!("ip {}", args.join(" ")),
            source: std::io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn peer_routes_go_through_the_node_port() {
        let peers: BTreeSet<Ipv4Addr> = [a("192.168.32.121"), a("192.168.32.2")].into();
        let current = parse_routes(
            "192.168.32.2 scope link src 192.168.32.254\n192.168.32.9/32 scope link\n",
        );
        assert_eq!(current, [a("192.168.32.2"), a("192.168.32.9")].into());
        let cmds = route_commands("clmh-@media", a("192.168.32.254"), &peers, &current);
        assert_eq!(
            cmds,
            vec![
                vec!["route", "del", "192.168.32.9/32", "dev", "clmh-@media"],
                vec![
                    "route",
                    "replace",
                    "192.168.32.121/32",
                    "dev",
                    "clmh-@media",
                    "src",
                    "192.168.32.254",
                    "scope",
                    "link"
                ],
            ]
        );
        assert!(route_commands("p", a("1.1.1.1"), &peers, &peers).is_empty());
    }

    #[test]
    fn the_node_port_mac_is_unique_per_node_and_never_the_anycast_one() {
        let m = node_port_mac("@media", "n1");
        assert_eq!(m[0] & 0x03, 0x02, "locally administered unicast");
        assert_eq!(m, node_port_mac("@media", "n1"));
        assert_ne!(m, node_port_mac("@media", "n2"));
        assert_ne!(m, node_port_mac("@other", "n1"));
        assert_ne!(m, crate::vxlan::gateway_mac("clbr-@media"));
        assert_ne!(m[0], crate::vxlan::gateway_mac("clbr-@media")[0]);
        assert_eq!(port_veth_name("@media"), "clmh-@media");
        assert!(port_veth_name("@a-very-long-network-name").len() <= 15);
        assert_ne!(port_veth_name("@media"), port_peer_name("@media"));
    }
}
