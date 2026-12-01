//! The host firewall of WireGuard-kind networks: the default deny on the
//! tunnel interface and the ports opened through it.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};

use cl_config::Protocol;

use crate::iptables::{ChainSpec, Family, IptablesPlan, Jump};
use crate::names::{short_name, CHAIN_USABLE};

/// One allowed inbound port on a wireguard network's tunnel, forwarded to a
/// port on this node, normally a docker container's already-published
/// host port.
#[derive(Debug, Clone, PartialEq)]
pub struct IngressRule {
    pub port: u16,
    pub protocol: Protocol,
    pub target_port: u16,
}

/// Chains `wireguard_ingress_iptables_plan` creates are named with this
/// prefix, in both the filter and nat tables.
pub const INGRESS_CHAIN_PREFIX: &str = "CLDR-WGIN-";

pub fn wireguard_ingress_chain(iface: &str) -> String {
    short_name(INGRESS_CHAIN_PREFIX, iface, CHAIN_USABLE)
}

/// The rules that let specific ports in through `iface` and refuse every
/// other new connection from it.
///
/// A tunnel's far end is not trusted, and docker publishes container ports on
/// every host address, the tunnel's included, so without a default deny every
/// `-p` port is reachable from the VPN. The filter chain ends in `DROP` for
/// anything from `iface` that is not a reply or an opened port, and is jumped
/// to from `INPUT` (local listeners, expose forwarders) and `DOCKER-USER`
/// (docker's DNAT-ed ports, which are forwarded, never input).
///
/// Ports match on the *original* destination port (`--ctorigdstport`), which
/// survives our PREROUTING DNAT and docker's; `--dport` would see the
/// post-DNAT port, so a renumbering rule (2222 -> 22) would never match.
///
/// `target_addr`, when known, is the node's own address, so a docker `-p`
/// bind on `0.0.0.0` answers there without `route_localnet`. Without it only
/// the default deny is installed. Scoped to `-i <iface>` throughout.
pub fn wireguard_ingress_iptables_plan(
    iface: &str,
    target_addr: Option<IpAddr>,
    rules: &[IngressRule],
) -> IptablesPlan {
    let name = wireguard_ingress_chain(iface);
    let mut filter = ChainSpec::new("filter", &name);
    let mut nat = ChainSpec::new("nat", &name);

    filter.push(&[
        "-i",
        iface,
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ]);

    let mut opened = BTreeSet::new();
    for rule in rules {
        let proto = rule.protocol.to_string();
        let port = rule.port.to_string();
        if opened.insert((proto.clone(), rule.port)) {
            filter.push(&[
                "-i",
                iface,
                "-p",
                &proto,
                "-m",
                "conntrack",
                "--ctorigdstport",
                &port,
                "-j",
                "ACCEPT",
            ]);
        }
        if let (Some(target), true) = (target_addr, rule.target_port != rule.port) {
            let dest = match target {
                IpAddr::V4(v4) => format!("{v4}:{}", rule.target_port),
                IpAddr::V6(v6) => format!("[{v6}]:{}", rule.target_port),
            };
            nat.push(&[
                "-i",
                iface,
                "-p",
                &proto,
                "--dport",
                &port,
                "-j",
                "DNAT",
                "--to-destination",
                &dest,
            ]);
        }
    }
    filter.push(&["-i", iface, "-j", "DROP"]);

    IptablesPlan {
        family: Default::default(),
        chains: vec![filter, nat],
        jumps: vec![
            Jump::new("filter", &["INPUT"], &name, true),
            Jump::new("filter", &["DOCKER-USER", "FORWARD"], &name, true),
            Jump::new("nat", &["PREROUTING"], &name, false),
        ],
    }
}

/// The IPv6 twin of [`wireguard_ingress_iptables_plan`], applied with
/// `ip6tables`: the same chain names, ESTABLISHED accept, per-port accepts,
/// DNAT to the node's v6 tunnel address and the default `-i iface -j DROP`.
/// Without it a v6 packet through the tunnel would meet no filter at all.
pub fn wireguard_ingress_iptables_plan_v6(
    iface: &str,
    target_addr: Option<Ipv6Addr>,
    rules: &[IngressRule],
) -> IptablesPlan {
    IptablesPlan {
        family: Family::V6,
        ..wireguard_ingress_iptables_plan(iface, target_addr.map(IpAddr::V6), rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_plan_scopes_every_rule_to_the_tunnel_interface() {
        let plan = plan(&[IngressRule {
            port: 2222,
            protocol: Protocol::Tcp,
            target_port: 22,
        }]);
        for rule in filter_rules(&plan).iter().chain(nat_rules(&plan).iter()) {
            assert!(rule.starts_with("-i wg-vpn "), "{rule}");
        }
        assert_eq!(
            nat_rules(&plan),
            vec!["-i wg-vpn -p tcp --dport 2222 -j DNAT --to-destination 10.10.0.5:22"]
        );
    }

    #[test]
    fn an_opened_port_is_matched_on_its_original_destination_port() {
        // After the DNAT to 22 the packet's own dport is 22, which no rule
        // opens; only the original 2222 does.
        let rules = filter_rules(&plan(&[IngressRule {
            port: 2222,
            protocol: Protocol::Tcp,
            target_port: 22,
        }]));
        assert!(rules
            .contains(&"-i wg-vpn -p tcp -m conntrack --ctorigdstport 2222 -j ACCEPT".to_string()));
        assert!(!rules.iter().any(|r| r.contains("--dport")));
    }

    #[test]
    fn everything_else_new_from_the_tunnel_is_dropped_even_with_no_rules() {
        let rules = filter_rules(&plan(&[]));
        assert_eq!(
            rules,
            vec![
                "-i wg-vpn -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                "-i wg-vpn -j DROP"
            ]
        );
    }

    #[test]
    fn the_default_deny_covers_both_local_and_forwarded_traffic() {
        let plan = plan(&[]);
        let parents: Vec<&[String]> = plan
            .jumps
            .iter()
            .filter(|j| j.table == "filter")
            .map(|j| j.parents.as_slice())
            .collect();
        assert!(parents.iter().any(|p| p == &["INPUT"]));
        assert!(parents.iter().any(|p| p == &["DOCKER-USER", "FORWARD"]));
        assert!(plan
            .jumps
            .iter()
            .filter(|j| j.table == "filter")
            .all(|j| j.first));
    }

    #[test]
    fn ingress_plan_skips_dnat_when_ports_match() {
        let plan = plan(&[IngressRule {
            port: 22,
            protocol: Protocol::Tcp,
            target_port: 22,
        }]);
        assert!(nat_rules(&plan).is_empty());
        assert_eq!(filter_rules(&plan).len(), 3);
    }

    #[test]
    fn without_a_node_address_only_the_default_deny_and_accepts_are_installed() {
        let plan = wireguard_ingress_iptables_plan(
            "wg-vpn",
            None,
            &[IngressRule {
                port: 2222,
                protocol: Protocol::Tcp,
                target_port: 22,
            }],
        );
        assert!(nat_rules(&plan).is_empty());
    }

    #[test]
    fn the_ingress_chain_name_fits_and_is_swept_by_prefix() {
        let chain = wireguard_ingress_chain("wg-a-very-long-wireguard-network-name");
        assert!(chain.len() <= CHAIN_USABLE);
        assert!(chain.starts_with(INGRESS_CHAIN_PREFIX));
    }

    #[test]
    fn the_v6_twin_drops_everything_else_and_dnats_to_a_bracketed_address() {
        let plan = wireguard_ingress_iptables_plan_v6(
            "wg-vpn",
            Some("fd00::5".parse().unwrap()),
            &[IngressRule {
                port: 2222,
                protocol: Protocol::Tcp,
                target_port: 22,
            }],
        );
        assert_eq!(plan.family, Family::V6);
        assert_eq!(
            filter_rules(&plan),
            vec![
                "-i wg-vpn -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                "-i wg-vpn -p tcp -m conntrack --ctorigdstport 2222 -j ACCEPT",
                "-i wg-vpn -j DROP"
            ]
        );
        assert_eq!(
            nat_rules(&plan),
            vec!["-i wg-vpn -p tcp --dport 2222 -j DNAT --to-destination [fd00::5]:22"]
        );
        assert_eq!(plan.jumps.len(), 3);
        // Default deny with no rules and no address, as in v4.
        let bare = wireguard_ingress_iptables_plan_v6("wg-vpn", None, &[]);
        assert_eq!(filter_rules(&bare).last().unwrap(), "-i wg-vpn -j DROP");
        assert!(nat_rules(&bare).is_empty());
    }

    fn plan(rules: &[IngressRule]) -> IptablesPlan {
        wireguard_ingress_iptables_plan("wg-vpn", Some("10.10.0.5".parse().unwrap()), rules)
    }

    fn filter_rules(plan: &IptablesPlan) -> Vec<String> {
        plan.chains
            .iter()
            .find(|c| c.table == "filter")
            .unwrap()
            .rules
            .clone()
    }

    fn nat_rules(plan: &IptablesPlan) -> Vec<String> {
        plan.chains
            .iter()
            .find(|c| c.table == "nat")
            .unwrap()
            .rules
            .clone()
    }
}
