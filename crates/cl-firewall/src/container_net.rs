//! The host firewall of container-kind networks: the ingress-from-router
//! filter and NAT chains, the connmark chains and the L2 isolation chain of
//! the shared segment.
//!
//! Connmark/fwmark: [`MARK_BASE`] `|` a 16 bit per-network value, always matched
//! under [`MARK_MASK`] (bits 0-15 and 24-27). Docker does not mark, kube-proxy
//! uses 0x4000/0x8000 and tailscale uses 0x40000/0x80000 (mask 0xff0000), so
//! none of those fall under the mask.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use cl_config::Protocol;
use ipnet::Ipv4Net;

use crate::iptables::{ChainSpec, IptablesPlan, Jump};
use crate::names::{short_name, CHAIN_USABLE};

/// High bits of every container-network mark (bits 24-27 = 0xC).
pub const MARK_BASE: u32 = 0x0C00_0000;

/// The bits of the packet mark this module owns.
pub const MARK_MASK: u32 = 0x0F00_FFFF;

/// The connmark/fwmark of a network: [`MARK_BASE`] plus a deterministic
/// non-zero 16 bit value (`cl_config::container_mark`). Config validation
/// refuses two networks that derive the same one.
pub fn container_mark(network: &str) -> u32 {
    cl_config::container_mark(network)
}

/// Filter chain for traffic arriving from the router, jumped from `INPUT`.
pub fn input_chain(network: &str) -> String {
    short_name("CLDR-CTN-", network, CHAIN_USABLE)
}

/// Filter chain for forwarded traffic from the router, jumped from `DOCKER-USER`.
pub fn forward_chain(network: &str) -> String {
    short_name("CLDR-CTNF-", network, CHAIN_USABLE)
}

/// Nat `PREROUTING` chain (DNAT of opened ports and the proxy).
pub fn nat_chain(network: &str) -> String {
    short_name("CLDR-CTNN-", network, CHAIN_USABLE)
}

/// Nat `POSTROUTING` chain (masquerade).
pub fn masq_chain(network: &str) -> String {
    short_name("CLDR-CTNP-", network, CHAIN_USABLE)
}

/// Mangle `PREROUTING` chain (connmark set + restore).
pub fn mangle_chain(network: &str) -> String {
    short_name("CLDR-CTNM-", network, CHAIN_USABLE)
}

/// Mangle `OUTPUT` chain (connmark restore).
pub fn mangle_output_chain(network: &str) -> String {
    short_name("CLDR-CTNR-", network, CHAIN_USABLE)
}

/// Mangle `POSTROUTING` chain (clears the reply mark before the vxlan sees it).
pub fn mangle_post_chain(network: &str) -> String {
    short_name("CLDR-CTNX-", network, CHAIN_USABLE)
}

/// Raw `PREROUTING` chain (no conntrack for frames the host puts on the segment).
pub fn raw_chain(network: &str) -> String {
    short_name("CLDR-CTNT-", network, CHAIN_USABLE)
}

/// L2 isolation chain of a segment bridge.
pub fn l2_chain(bridge: &str) -> String {
    short_name("CLDR-CTNL2-", bridge, CHAIN_USABLE)
}

/// How a rule recognizes the router's traffic: on the bridge only packets
/// sourced from the router (clients share that bridge and must not be caught),
/// on the host port everything.
fn ingress_matches(bridge: &str, veth: &str, router_ip: Option<Ipv4Addr>) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    if let Some(router) = router_ip {
        out.push(
            ["-i", bridge, "-s", &format!("{router}/32")]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
    }
    out.push(["-i", veth].iter().map(|s| s.to_string()).collect());
    out
}

fn push_with(chain: &mut ChainSpec, prefix: &[String], rest: &[&str]) {
    let mut parts: Vec<&str> = prefix.iter().map(String::as_str).collect();
    parts.extend_from_slice(rest);
    chain.push(&parts);
}

#[derive(Debug, Clone)]
pub struct FilterInput<'a> {
    pub network: &'a str,
    pub bridge: &'a str,
    pub veth: &'a str,
    pub router_ip: Option<Ipv4Addr>,
    pub node_ctn: Ipv4Addr,
    /// `(port, protocol, target_port)`.
    pub open_ports: &'a [(u16, Protocol, u16)],
    /// The node's internal address, the DNAT target of renumbered ports.
    pub target_addr: Option<Ipv4Addr>,
    /// Reverse-proxy ports to open and DNAT to `node_ctn`; empty when
    /// `proxy: false`.
    pub proxy_ports: &'a [u16],
    /// Port of the client DNS server, answering on `node_ctn`; accepted for
    /// UDP and TCP to that address only, and only as input to the node.
    pub dns_port: Option<u16>,
    pub allowed: &'a [Ipv4Net],
}

/// The ingress-from-router rules of one network on one node, as four chains:
///
/// * `input_chain` (filter, from `INPUT`): replies, opened ports, proxy ports,
///   then drop.
/// * `forward_chain` (filter, from `DOCKER-USER`, falling back to `FORWARD`):
///   lets bridged same-segment frames through to the L2 chain, then replies,
///   opened ports (docker `-p` publishes are DNAT-ed and forwarded), proxy
///   ports, forwarding to `allowed`, then drop.
/// * `nat_chain` (nat, from `PREROUTING`): DNAT for renumbered ports and
///   80/443 to `X_ctn` (so the proxy sees a local-subnet peer). Only for
///   `--dst-type LOCAL`: a router forwarding to a LAN host is not captured.
/// * `masq_chain` (nat, from `POSTROUTING`, ahead of the overlay source NAT):
///   accepts what leaves through the segment bridge untouched, then `-o clch ! -s X_ctn` masquerade
///   (stack/host traffic towards the routed subnet gets `X_ctn` as source)
///   and router-sourced traffic towards `allowed` destinations.
///
/// Ports are matched on the original destination port (`--ctorigdstport`),
/// which survives DNAT, so a published port can be opened by its number.
///
/// Ordering note for the caller: the `INPUT` jump must be evaluated before
/// `CLDR-IN`, which drops container pools (the segment lives in one).
pub fn filter_iptables_plan(input: &FilterInput<'_>) -> IptablesPlan {
    let matches = ingress_matches(input.bridge, input.veth, input.router_ip);
    let in_name = input_chain(input.network);
    let fwd_name = forward_chain(input.network);
    let nat_name = nat_chain(input.network);
    let masq_name = masq_chain(input.network);
    let mut inp = ChainSpec::new("filter", &in_name);
    let mut fwd = ChainSpec::new("filter", &fwd_name);
    let mut nat = ChainSpec::new("nat", &nat_name);
    let mut masq = ChainSpec::new("nat", &masq_name);

    // Same-segment bridged frames are the L2 chain's business.
    fwd.push(&["-i", input.bridge, "-o", input.bridge, "-j", "RETURN"]);

    for m in &matches {
        for chain in [&mut inp, &mut fwd] {
            push_with(
                chain,
                m,
                &[
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "ESTABLISHED,RELATED",
                    "-j",
                    "ACCEPT",
                ],
            );
        }
    }

    let mut opened: BTreeSet<(String, u16)> = BTreeSet::new();
    let mut accept_port = |inp: &mut ChainSpec, fwd: &mut ChainSpec, proto: &str, port: u16| {
        if !opened.insert((proto.to_string(), port)) {
            return false;
        }
        for m in &matches {
            for chain in [&mut *inp, &mut *fwd] {
                push_with(
                    chain,
                    m,
                    &[
                        "-p",
                        proto,
                        "-m",
                        "conntrack",
                        "--ctorigdstport",
                        &port.to_string(),
                        "-j",
                        "ACCEPT",
                    ],
                );
            }
        }
        true
    };

    for (port, protocol, target) in input.open_ports {
        let proto = protocol.to_string();
        accept_port(&mut inp, &mut fwd, &proto, *port);
        if let (Some(addr), true) = (input.target_addr, target != port) {
            let dest = format!("{addr}:{target}");
            for m in &matches {
                push_with(
                    &mut nat,
                    m,
                    &[
                        "-p",
                        &proto,
                        "--dport",
                        &port.to_string(),
                        "-m",
                        "addrtype",
                        "--dst-type",
                        "LOCAL",
                        "-j",
                        "DNAT",
                        "--to-destination",
                        &dest,
                    ],
                );
            }
        }
    }
    let ctn = input.node_ctn.to_string();
    let ports: BTreeSet<u16> = input.proxy_ports.iter().copied().collect();
    for port in ports {
        accept_port(&mut inp, &mut fwd, "tcp", port);
        for m in &matches {
            push_with(
                &mut nat,
                m,
                &[
                    "-p",
                    "tcp",
                    "--dport",
                    &port.to_string(),
                    "!",
                    "-d",
                    &format!("{ctn}/32"),
                    "-m",
                    "addrtype",
                    "--dst-type",
                    "LOCAL",
                    "-j",
                    "DNAT",
                    "--to-destination",
                    &ctn,
                ],
            );
        }
    }

    if let Some(port) = input.dns_port {
        for proto in ["udp", "tcp"] {
            for m in &matches {
                push_with(
                    &mut inp,
                    m,
                    &[
                        "-p",
                        proto,
                        "-d",
                        &format!("{ctn}/32"),
                        "--dport",
                        &port.to_string(),
                        "-j",
                        "ACCEPT",
                    ],
                );
            }
        }
    }

    let allowed: BTreeSet<Ipv4Net> = input.allowed.iter().copied().collect();
    for net in &allowed {
        for m in &matches {
            push_with(&mut fwd, m, &["-d", &net.to_string(), "-j", "ACCEPT"]);
        }
    }
    for m in &matches {
        for chain in [&mut inp, &mut fwd] {
            push_with(chain, m, &["-j", "DROP"]);
        }
    }

    // Frames that stay on the segment (bridged out of the bridge) keep their
    // source. The overlay source NAT (`CLDR-OVL-SNAT`) covers the whole
    // overlay pool, which the segment is carved from, and would otherwise
    // replace a router's address with the anycast bridge address on its way to
    // another node's proxy ports: the peer owns that address itself and drops
    // the packet as a martian.
    masq.push(&["-o", input.bridge, "-j", "ACCEPT"]);
    masq.push(&[
        "-o",
        input.veth,
        "!",
        "-s",
        &format!("{ctn}/32"),
        "-j",
        "MASQUERADE",
    ]);
    if let Some(router) = input.router_ip {
        for net in &allowed {
            masq.push(&[
                "-s",
                &format!("{router}/32"),
                "-d",
                &net.to_string(),
                "-j",
                "MASQUERADE",
            ]);
        }
    }

    IptablesPlan {
        family: Default::default(),
        chains: vec![inp, fwd, nat, masq],
        jumps: vec![
            Jump::new("filter", &["INPUT"], &in_name, true)
                .before(crate::egress::CONTAINER_INPUT_CHAIN),
            Jump::new("filter", &["DOCKER-USER", "FORWARD"], &fwd_name, true),
            Jump::new("nat", &["PREROUTING"], &nat_name, false),
            // `first`: a plain `before` is not enough, since a non-first jump
            // is only ever appended and would land behind the overlay NAT.
            Jump::new("nat", &["POSTROUTING"], &masq_name, true)
                .before(crate::egress::OVERLAY_SNAT_CHAIN),
        ],
    }
}

/// Connmark rules of one network: NEW connections arriving from the router
/// (on the bridge from its address, or on the host port) get the network's
/// mark; the mark is restored onto every packet of the connection in
/// `PREROUTING` and `OUTPUT`, where `ip rule fwmark` sends it to the reply
/// table.
pub fn mangle_iptables_plan(
    network: &str,
    bridge: &str,
    veth: &str,
    peer: &str,
    router_ip: Option<Ipv4Addr>,
) -> IptablesPlan {
    let mark = container_mark(network);
    let pre_name = mangle_chain(network);
    let out_name = mangle_output_chain(network);
    let value = format!("{mark:#x}/{MARK_MASK:#x}");
    let mask = format!("{MARK_MASK:#x}");
    let restore = |chain: &mut ChainSpec| {
        chain.push(&[
            "-m",
            "connmark",
            "--mark",
            &value,
            "-j",
            "CONNMARK",
            "--restore-mark",
            "--nfmask",
            &mask,
            "--ctmask",
            &mask,
        ]);
    };
    let mut pre = ChainSpec::new("mangle", &pre_name);
    let mut out = ChainSpec::new("mangle", &out_name);
    // The mark has done its job once the route is chosen. A frame bridged
    // onto the segment keeps it (the restore above runs again for bridged
    // frames), and the vxlan device looks its underlay route up with the
    // frame's mark: the fwmark rule would then send the tunnel's own UDP
    // packet into the segment (the reply table's default route is the
    // router) instead of out of the node. Clear our bits on the way out.
    let post_name = mangle_post_chain(network);
    let mut post = ChainSpec::new("mangle", &post_name);
    post.push(&[
        "-o",
        bridge,
        "-j",
        "MARK",
        "--set-xmark",
        &format!("0x0/{mask}"),
    ]);
    // A reply the host sends to the router leaves through `veth`, which
    // is a bridge port, so the bridge sees the very same packet again with a
    // fresh conntrack lookup. By then a DNAT'd reply carries the original
    // destination as its source, so its tuple is the reverse of the
    // connection's own original tuple and clashes with it: conntrack
    // "resolves" that by renumbering the source port, and the router resets
    // the connection. The frame was already tracked on its way out, so it is
    // not tracked a second time.
    let raw_name = raw_chain(network);
    let mut raw = ChainSpec::new("raw", &raw_name);
    raw.push(&[
        "-i",
        bridge,
        "-m",
        "physdev",
        "--physdev-in",
        peer,
        "-j",
        "CT",
        "--notrack",
    ]);
    restore(&mut pre);
    restore(&mut out);
    for m in ingress_matches(bridge, veth, router_ip) {
        push_with(
            &mut pre,
            &m,
            &[
                "-m",
                "conntrack",
                "--ctstate",
                "NEW",
                "-j",
                "CONNMARK",
                "--set-xmark",
                &value,
            ],
        );
    }
    IptablesPlan {
        family: Default::default(),
        chains: vec![pre, out, post, raw],
        jumps: vec![
            Jump::new("raw", &["PREROUTING"], &raw_name, true),
            Jump::new("mangle", &["PREROUTING"], &pre_name, true),
            Jump::new("mangle", &["OUTPUT"], &out_name, true),
            Jump::new("mangle", &["POSTROUTING"], &post_name, true),
        ],
    }
}

/// Client-to-client isolation on the shared segment: bridged frames
/// (`-i br -o br`, via br_netfilter) between two segment addresses are
/// dropped unless one of them is the router or a node address.
///
/// Only a frame with *both* addresses on the segment is dropped. A client's
/// packet to the routed range has an off-segment destination and a
/// router MAC, and the router's reply to it has an off-segment source and a
/// client destination; dropping everything that is not to or from the router
/// IP killed exactly that traffic, i.e. every client of a `0.0.0.0/0` router.
pub fn l2_isolation_plan(
    bridge: &str,
    subnet: Ipv4Net,
    router_ip: Option<Ipv4Addr>,
    node_ips: &[Ipv4Addr],
) -> IptablesPlan {
    let name = l2_chain(bridge);
    let mut chain = ChainSpec::new("filter", &name);
    let allowed: BTreeSet<Ipv4Addr> = router_ip
        .into_iter()
        .chain(node_ips.iter().copied())
        .collect();
    for ip in allowed {
        let ip = format!("{ip}/32");
        chain.push(&["-i", bridge, "-o", bridge, "-s", &ip, "-j", "ACCEPT"]);
        chain.push(&["-i", bridge, "-o", bridge, "-d", &ip, "-j", "ACCEPT"]);
    }
    let subnet = subnet.to_string();
    chain.push(&[
        "-i", bridge, "-o", bridge, "-s", &subnet, "-d", &subnet, "-j", "DROP",
    ]);
    IptablesPlan {
        family: Default::default(),
        chains: vec![chain],
        jumps: vec![Jump::new(
            "filter",
            &["DOCKER-USER", "FORWARD"],
            &name,
            true,
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }
    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }
    fn rules(plan: &IptablesPlan, chain: &str) -> Vec<String> {
        plan.chain(chain)
            .unwrap_or_else(|| panic!("no chain {chain}"))
            .rules
            .clone()
    }

    #[test]
    fn the_filter_chains_are_scoped_to_the_router_and_end_in_drop() {
        let allowed = [net("192.168.1.0/24")];
        let plan = filter_iptables_plan(&filter_input(
            &[(2222, Protocol::Tcp, 22)],
            &[80, 443],
            &allowed,
        ));
        for name in [input_chain("tn"), forward_chain("tn")] {
            let r = rules(&plan, &name);
            for rule in &r {
                assert!(
                    rule.starts_with("-i clch-tn") || rule.starts_with("-i clbr-x"),
                    "{rule}"
                );
            }
            assert!(r.contains(
                &"-i clbr-x -s 10.244.9.5/32 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
                    .to_string()
            ));
            assert!(r.contains(
                &"-i clch-tn -p tcp -m conntrack --ctorigdstport 2222 -j ACCEPT".to_string()
            ));
            assert!(r.contains(
                &"-i clch-tn -p tcp -m conntrack --ctorigdstport 443 -j ACCEPT".to_string()
            ));
            assert_eq!(r[r.len() - 2], "-i clbr-x -s 10.244.9.5/32 -j DROP");
            assert_eq!(r[r.len() - 1], "-i clch-tn -j DROP");
        }
        let fwd = rules(&plan, &forward_chain("tn"));
        assert_eq!(fwd[0], "-i clbr-x -o clbr-x -j RETURN");
        assert!(fwd.contains(&"-i clch-tn -d 192.168.1.0/24 -j ACCEPT".to_string()));
        // Forwarding to destinations is not an INPUT business.
        assert!(!rules(&plan, &input_chain("tn"))
            .iter()
            .any(|r| r.contains("-d 192.168")));
    }

    #[test]
    fn dnat_for_renumbered_ports_and_the_proxy() {
        let plan = filter_iptables_plan(&filter_input(
            &[(2222, Protocol::Tcp, 22), (53, Protocol::Udp, 53)],
            &[443],
            &[],
        ));
        let nat = rules(&plan, &nat_chain("tn"));
        assert!(nat.contains(
            &"-i clch-tn -p tcp --dport 2222 -m addrtype --dst-type LOCAL -j DNAT --to-destination 192.168.1.2:22"
                .to_string()
        ));
        assert!(nat.contains(
            &"-i clch-tn -p tcp --dport 443 ! -d 10.244.9.2/32 -m addrtype --dst-type LOCAL -j DNAT --to-destination 10.244.9.2"
                .to_string()
        ));
        // Same port number: no DNAT.
        assert!(!nat.iter().any(|r| r.contains("--dport 53")));
        // Without a node address nothing is renumbered.
        let mut i = filter_input(&[(2222, Protocol::Tcp, 22)], &[], &[]);
        i.target_addr = None;
        let plan = filter_iptables_plan(&i);
        assert!(rules(&plan, &nat_chain("tn")).is_empty());
    }

    #[test]
    fn a_proxy_off_network_opens_no_proxy_port() {
        let plan = filter_iptables_plan(&filter_input(&[], &[], &[]));
        assert!(!rules(&plan, &input_chain("tn"))
            .iter()
            .any(|r| r.contains("ctorigdstport")));
        assert!(rules(&plan, &nat_chain("tn")).is_empty());
    }

    #[test]
    fn masquerade_covers_the_routed_subnet_and_router_traffic_to_allowed_nets() {
        let allowed = [net("192.168.1.0/24")];
        let plan = filter_iptables_plan(&filter_input(&[], &[], &allowed));
        assert_eq!(
            rules(&plan, &masq_chain("tn")),
            vec![
                "-o clbr-x -j ACCEPT",
                "-o clch-tn ! -s 10.244.9.2/32 -j MASQUERADE",
                "-s 10.244.9.5/32 -d 192.168.1.0/24 -j MASQUERADE"
            ]
        );
    }

    #[test]
    fn the_jumps_run_ahead_of_dockers_rules_and_fall_back_to_forward() {
        let plan = filter_iptables_plan(&filter_input(&[], &[], &[]));
        let by = |c: String| plan.jumps.iter().find(|j| j.chain == c).unwrap();
        assert_eq!(by(input_chain("tn")).parents, vec!["INPUT"]);
        assert!(by(input_chain("tn")).first);
        assert_eq!(
            by(forward_chain("tn")).parents,
            vec!["DOCKER-USER", "FORWARD"]
        );
        assert!(by(forward_chain("tn")).first);
        assert_eq!(by(nat_chain("tn")).parents, vec!["PREROUTING"]);
        assert_eq!(by(masq_chain("tn")).parents, vec!["POSTROUTING"]);
        assert!(by(masq_chain("tn")).first);
        assert_eq!(
            by(masq_chain("tn")).before.as_deref(),
            Some(crate::egress::OVERLAY_SNAT_CHAIN)
        );
    }

    #[test]
    fn connmark_is_set_on_new_router_connections_and_restored_everywhere() {
        let plan =
            mangle_iptables_plan("tn", "clbr-x", "clch-tn", "clcp-tn", Some(ip("10.244.9.5")));
        let v = format!("{:#x}/{MARK_MASK:#x}", container_mark("tn"));
        let pre = rules(&plan, &mangle_chain("tn"));
        assert!(pre[0].contains("--restore-mark"));
        assert!(pre.contains(&format!(
            "-i clbr-x -s 10.244.9.5/32 -m conntrack --ctstate NEW -j CONNMARK --set-xmark {v}"
        )));
        assert!(pre.contains(&format!(
            "-i clch-tn -m conntrack --ctstate NEW -j CONNMARK --set-xmark {v}"
        )));
        let out = rules(&plan, &mangle_output_chain("tn"));
        assert_eq!(out.len(), 1);
        assert!(out[0].contains("--restore-mark"));
        let parents: Vec<&str> = plan.jumps.iter().map(|j| j.parents[0].as_str()).collect();
        assert_eq!(
            parents,
            vec!["PREROUTING", "PREROUTING", "OUTPUT", "POSTROUTING"]
        );
        assert_eq!(plan.jumps[0].table, "raw");
        assert!(plan.jumps[1..].iter().all(|j| j.table == "mangle"));
        assert_eq!(
            rules(&plan, &raw_chain("tn")),
            vec!["-i clbr-x -m physdev --physdev-in clcp-tn -j CT --notrack"]
        );
        // The mark must not survive onto the segment: the vxlan device routes
        // its own UDP packet with the frame's mark, and the reply table's
        // default route would swallow it.
        let post = rules(&plan, &mangle_post_chain("tn"));
        assert_eq!(
            post,
            vec![format!("-o clbr-x -j MARK --set-xmark 0x0/{MARK_MASK:#x}")]
        );
    }

    #[test]
    fn l2_isolation_drops_only_traffic_between_two_segment_addresses() {
        let plan = l2_isolation_plan(
            "clbr-x",
            net("10.244.9.0/24"),
            Some(ip("10.244.9.5")),
            &[ip("10.244.9.2"), ip("10.244.9.3")],
        );
        let r = rules(&plan, &l2_chain("clbr-x"));
        assert_eq!(r.len(), 3 * 2 + 1);
        assert!(r.contains(&"-i clbr-x -o clbr-x -s 10.244.9.5/32 -j ACCEPT".to_string()));
        assert!(r.contains(&"-i clbr-x -o clbr-x -d 10.244.9.3/32 -j ACCEPT".to_string()));
        // Client to client is dropped; a packet to an address off the segment
        // (routed through the router) and the reply to it are not matched, so
        // they fall through the chain.
        assert_eq!(
            r.last().unwrap(),
            "-i clbr-x -o clbr-x -s 10.244.9.0/24 -d 10.244.9.0/24 -j DROP"
        );
        assert!(r.iter().all(|rule| !rule.ends_with("-o clbr-x -j DROP")));
        assert_eq!(plan.jumps[0].parents, vec!["DOCKER-USER", "FORWARD"]);
        // No router yet: clients can only talk to node addresses.
        let r = rules(
            &l2_isolation_plan("clbr-x", net("10.244.9.0/24"), None, &[]),
            &l2_chain("clbr-x"),
        );
        assert_eq!(
            r,
            vec!["-i clbr-x -o clbr-x -s 10.244.9.0/24 -d 10.244.9.0/24 -j DROP"]
        );
    }

    #[test]
    fn the_input_jump_is_ordered_before_the_container_pool_drop() {
        let plan = filter_iptables_plan(&FilterInput {
            network: "tn",
            bridge: "clbr-x",
            veth: "clch-tn",
            router_ip: None,
            node_ctn: ip("10.244.9.2"),
            open_ports: &[],
            target_addr: None,
            proxy_ports: &[],
            dns_port: None,
            allowed: &[],
        });
        let input = plan
            .jumps
            .iter()
            .find(|j| j.parents == ["INPUT"])
            .expect("an INPUT jump");
        assert_eq!(
            input.before.as_deref(),
            Some(crate::egress::CONTAINER_INPUT_CHAIN)
        );
    }

    fn filter_input<'a>(
        open: &'a [(u16, Protocol, u16)],
        proxy: &'a [u16],
        allowed: &'a [Ipv4Net],
    ) -> FilterInput<'a> {
        FilterInput {
            network: "tn",
            bridge: "clbr-x",
            veth: "clch-tn",
            router_ip: Some(ip("10.244.9.5")),
            node_ctn: ip("10.244.9.2"),
            open_ports: open,
            target_addr: Some(ip("192.168.1.2")),
            proxy_ports: proxy,
            dns_port: None,
            allowed,
        }
    }
}
