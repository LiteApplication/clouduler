//! Egress networks: a node-local bridge whose only route out is a named host
//! interface (a VPN tunnel, usually), with an iptables kill-switch so nothing
//! from it ever leaves any other way.
//!
//! Unlike the VXLAN overlay this needs no cluster-wide coordination: the
//! bridge never carries traffic between nodes, so each node implementing an
//! egress network just picks its own subnet, deterministically from the
//! network's name, and never has to agree with anyone else about it.
//!
//! The pure logic (naming, subnet derivation, the iptables command list)
//! lives at the top of this file and has no process/netlink dependency, so
//! it is unit tested without privileges. The privileged glue at the bottom
//! needs CAP_NET_ADMIN and a real `iptables` binary.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use cl_config::{EGRESS_POOL_BASE, NAT_POOL_BASE};
use ipnet::{Ipv4Net, Ipv6Net};

use cl_firewall::egress::{
    egress_fwd_chain, egress_nat_chain, nat66_chain, nat66_fwd_chain, CONTAINER_V6_POOL,
    FWD_CHAIN_PREFIX, NAT_CHAIN_PREFIX,
};
use cl_firewall::iptables;
pub(crate) use cl_firewall::names::{short_name, IFNAMSIZ_USABLE};

use crate::error::{NetError, Result};
use crate::vxlan::Overlay;

pub const POLICY_RULE_PRIORITY: u32 = 5100;

/// The docker network name for an egress-kind cluster network. Global, not
/// stack-scoped: unlike an overlay network, an egress network is shared
/// cluster infrastructure that any stack can attach a service to.
pub fn egress_docker_name(network: &str) -> String {
    format!("egress_{network}")
}

/// Docker network name for a nat-kind network; own prefix so the two read apart in `docker network ls`.
pub fn nat_docker_name(network: &str) -> String {
    format!("nat_{network}")
}

pub fn egress_bridge_name(network: &str) -> String {
    short_name("clex-", network, IFNAMSIZ_USABLE)
}

/// A node-local `/24` for this network's bridge, deterministically derived
/// from its name inside the reserved `10.245.0.0/16` pool. No coordination
/// needed: this subnet is never routed to another node. Two names can derive
/// the same subnet; `ClusterConfig::validate` refuses such a config.
pub fn egress_subnet(network: &str) -> Ipv4Net {
    let second_octet = cl_config::subnet_octet(network);
    Ipv4Net::new_assert(Ipv4Addr::new(10, EGRESS_POOL_BASE, second_octet, 0), 24)
}

/// A node-local `/24` for a nat network's docker bridge, derived from its name
/// like `egress_subnet`. Explicit rather than docker IPAM so a same-node client
/// hairpinning back (see `gate_by_network` in `cl-proxy`) arrives from an
/// address every node can compute and trust.
pub fn nat_subnet(network: &str) -> Ipv4Net {
    let second_octet = cl_config::subnet_octet(network);
    Ipv4Net::new_assert(Ipv4Addr::new(10, NAT_POOL_BASE, second_octet, 0), 24)
}

/// First three groups of `CONTAINER_V6_POOL` (`fd63:6c64:7200::/48`), the ULA
/// space every container bridge's IPv6 /64 is carved from.
fn container_v6_prefix() -> [u16; 3] {
    let [a, b, c, ..] = CONTAINER_V6_POOL.network().segments();
    [a, b, c]
}

/// Group four of a v6 container /64: `f5NN` for egress, `f6NN` for nat, `NN`
/// being the same per-network octet the v4 subnets use.
fn container_subnet_v6(group_base: u16, network: &str) -> Ipv6Net {
    let [a, b, c] = container_v6_prefix();
    let group = group_base | u16::from(cl_config::subnet_octet(network));
    Ipv6Net::new_assert(Ipv6Addr::new(a, b, c, group, 0, 0, 0, 0), 64)
}

/// The ULA /64 of an egress network's bridge, the v6 twin of `egress_subnet`.
/// Node-local like the v4 one: NAT66 runs per node and there is no v6 overlay, so
/// every node deriving the same range is harmless.
pub fn egress_subnet_v6(network: &str) -> Ipv6Net {
    container_subnet_v6(0xf500, network)
}

/// The ULA /64 of a nat network's docker bridge, the v6 twin of `nat_subnet`.
pub fn nat_subnet_v6(network: &str) -> Ipv6Net {
    container_subnet_v6(0xf600, network)
}

/// The bridge's own address in a v6 container /64: `::1`.
pub fn gateway_v6(subnet: Ipv6Net) -> Ipv6Addr {
    let mut octets = subnet.network().octets();
    octets[15] = 1;
    Ipv6Addr::from(octets)
}

pub fn egress_gateway(subnet: Ipv4Net) -> Ipv4Addr {
    let base = subnet.network();
    let octets = base.octets();
    Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3] + 1)
}

/// Ensure the node-local bridge exists with the gateway address for `subnet`, up. No VXLAN device.
pub async fn ensure_egress_bridge(
    overlay: &Overlay,
    network: &str,
    subnet: Ipv4Net,
) -> Result<String> {
    let bridge = egress_bridge_name(network);
    let gateway = egress_gateway(subnet);
    overlay
        .ensure_bridge(&bridge, gateway, subnet.prefix_len(), 1500)
        .await?;
    Ok(bridge)
}

/// Short: this runs every reconcile tick and a dead interface must not stall it.
const PROBE_TIMEOUT_SECS: u32 = 2;

/// Args for one ICMP echo sent out `iface` to `target`, to decide whether an egress interface still reaches the internet.
pub fn ping_plan(iface: &str, target: IpAddr) -> Vec<String> {
    argv(&[
        "-I",
        iface,
        "-c",
        "1",
        "-W",
        &PROBE_TIMEOUT_SECS.to_string(),
        &target.to_string(),
    ])
}

/// True if `target` answered one ICMP echo out `iface`. Needs `ping` and
/// CAP_NET_RAW. A missing binary, a permission error and a timeout are
/// deliberately indistinguishable: all mean "cannot confirm", when a caller
/// wants to fail over.
pub fn probe_reachable(iface: &str, target: IpAddr) -> bool {
    Command::new("ping")
        .args(ping_plan(iface, target))
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// `ifalias` clouduler stamps on every wireguard link it creates, so a sweep
/// can tell its tunnels from one the operator made by hand: an egress network
/// may legitimately point at an admin-managed interface that happens to be
/// called `wg-something`.
pub const WIREGUARD_LINK_ALIAS: &str = "clouduler:wireguard";

#[derive(Debug, Clone, Default)]
pub struct Wanted {
    /// Bridge names (`egress_bridge_name`) of every network this node
    /// implements, plus any whose docker network could not be removed yet and
    /// whose kill-switch must therefore stay up.
    pub bridges: BTreeSet<String>,
    pub wg_ifaces: BTreeSet<String>,
    pub container_networks: BTreeSet<String>,
    /// Their routing tables (`container_net::container_tables`, both of each).
    pub container_tables: BTreeSet<u32>,
    /// Bridges of nat networks that carry NAT66 chains (the docker bridge
    /// names, which are not `clex-` ones and so are not in `bridges`).
    pub nat_bridges: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub priority: u32,
    pub iif: String,
    pub table: u32,
}

#[derive(Debug, Clone, Default)]
pub struct HostObjects {
    pub filter_chains: Vec<String>,
    pub nat_chains: Vec<String>,
    pub policy_rules: Vec<PolicyRule>,
    /// The `ip -6 rule` ones; empty on a host without `ip6tables`.
    pub policy_rules_v6: Vec<PolicyRule>,
    pub bridges: Vec<String>,
    pub wg_links: Vec<String>,
    pub mangle_chains: Vec<String>,
    pub raw_chains: Vec<String>,
    pub container_rules: Vec<crate::container_net::IpRule>,
    pub container_links: Vec<String>,
    /// Chains of the `ip6tables` filter and nat tables. Empty on a host
    /// without `ip6tables`.
    pub v6_filter_chains: Vec<String>,
    pub v6_nat_chains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SweepAction {
    RemoveChain {
        table: &'static str,
        chain: String,
    },
    /// The same, in `ip6tables`.
    RemoveChain6 {
        table: &'static str,
        chain: String,
    },
    DelRule(PolicyRule),
    /// The same, in `ip -6 rule`.
    DelRule6(PolicyRule),
    DelIpRule(crate::container_net::IpRule),
    FlushTable(u32),
    /// The same, for the IPv6 routes of the table.
    FlushTable6(u32),
    DelLink(String),
}

fn is_swept_chain(name: &str) -> bool {
    [
        NAT_CHAIN_PREFIX,
        FWD_CHAIN_PREFIX,
        cl_firewall::wireguard::INGRESS_CHAIN_PREFIX,
        crate::container_net::CHAIN_PREFIX,
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

/// Decide what to remove. Pure, so it is tested without root.
///
/// Conservative on purpose: only objects with clouduler's own naming prefixes
/// (and, for wireguard links, its alias) are ever considered, and only those
/// whose network is not in `wanted`. Removal is ordered chains, ip rules,
/// routing tables, then links, so nothing is deleted while something still
/// refers to it.
pub fn plan_sweep(host: &HostObjects, wanted: &Wanted) -> Vec<SweepAction> {
    let mut wanted_chains: BTreeSet<String> = BTreeSet::new();
    for bridge in &wanted.bridges {
        wanted_chains.insert(egress_nat_chain(bridge));
        wanted_chains.insert(egress_fwd_chain(bridge));
    }
    for iface in &wanted.wg_ifaces {
        wanted_chains.insert(cl_firewall::wireguard::wireguard_ingress_chain(iface));
    }

    for network in &wanted.container_networks {
        for (_, chain) in crate::container_net::all_chains(network) {
            wanted_chains.insert(chain);
        }
    }
    // The v6 chains share the names of the v4 egress and wireguard ones, plus
    // NAT66's own for nat bridges.
    let mut wanted_chains_v6 = wanted_chains.clone();
    for bridge in &wanted.nat_bridges {
        wanted_chains_v6.insert(nat66_chain(bridge));
        wanted_chains_v6.insert(nat66_fwd_chain(bridge));
    }

    let mut actions = Vec::new();
    for (table, chains) in [
        ("filter", &host.filter_chains),
        ("nat", &host.nat_chains),
        ("mangle", &host.mangle_chains),
        ("raw", &host.raw_chains),
    ] {
        for chain in chains {
            if is_swept_chain(chain) && !wanted_chains.contains(chain) {
                actions.push(SweepAction::RemoveChain {
                    table,
                    chain: chain.clone(),
                });
            }
        }
    }

    for (table, chains) in [
        ("filter", &host.v6_filter_chains),
        ("nat", &host.v6_nat_chains),
    ] {
        for chain in chains {
            if is_swept_chain(chain) && !wanted_chains_v6.contains(chain) {
                actions.push(SweepAction::RemoveChain6 {
                    table,
                    chain: chain.clone(),
                });
            }
        }
    }

    let mut flushed = BTreeSet::new();
    for rule in &host.policy_rules {
        if rule.priority == POLICY_RULE_PRIORITY
            && rule.iif.starts_with("clex-")
            && !wanted.bridges.contains(&rule.iif)
        {
            actions.push(SweepAction::DelRule(rule.clone()));
            if flushed.insert(rule.table) {
                actions.push(SweepAction::FlushTable(rule.table));
            }
        }
    }

    // The v6 policy rules of egress bridges, same conditions, own tables.
    let mut flushed6 = BTreeSet::new();
    for rule in &host.policy_rules_v6 {
        if rule.priority == POLICY_RULE_PRIORITY
            && rule.iif.starts_with("clex-")
            && !wanted.bridges.contains(&rule.iif)
        {
            actions.push(SweepAction::DelRule6(rule.clone()));
            if flushed6.insert(rule.table) {
                actions.push(SweepAction::FlushTable6(rule.table));
            }
        }
    }

    // Container-network rules. A rule that looks up a table is stale when the
    // table is not wanted; the main-table ones (exemptions, suppress) carry no
    // network, so they go only once no container network is wanted at all
    // (the reconcile loop's own diff handles finer changes).
    for rule in &host.container_rules {
        use crate::container_net::RuleAction;
        if !rule.is_container_rule() {
            continue;
        }
        let stale = match &rule.action {
            RuleAction::Lookup(table) => !wanted.container_tables.contains(table),
            _ => wanted.container_networks.is_empty(),
        };
        if stale {
            actions.push(SweepAction::DelIpRule(rule.clone()));
            if let RuleAction::Lookup(table) = rule.action {
                if flushed.insert(table) {
                    actions.push(SweepAction::FlushTable(table));
                }
            }
        }
    }

    for bridge in &host.bridges {
        if bridge.starts_with("clex-") && !wanted.bridges.contains(bridge) {
            actions.push(SweepAction::DelLink(bridge.clone()));
        }
    }
    for link in &host.wg_links {
        if !wanted.wg_ifaces.contains(link) {
            actions.push(SweepAction::DelLink(link.clone()));
        }
    }
    let wanted_veths: BTreeSet<String> = wanted
        .container_networks
        .iter()
        .map(|n| crate::container_net::host_veth_name(n))
        .collect();
    for link in &host.container_links {
        if link.starts_with(crate::container_net::VETH_PREFIX) && !wanted_veths.contains(link) {
            actions.push(SweepAction::DelLink(link.clone()));
        }
    }
    actions
}

/// Decide which stale rules `bridge` has left over. A table id is derived from
/// the network name, so a rule from an older id can outlive a daemon upgrade,
/// match first and keep sending the bridge down an un-updated route. Pure, and
/// scoped like [`plan_sweep`]: only priority [`POLICY_RULE_PRIORITY`] rules on
/// this `clex-` bridge that point at a table other than `table`, never the
/// table range alone. A stale table is flushed only once, and only when no
/// rule that stays still looks it up.
pub fn plan_stale_rules(rules: &[PolicyRule], bridge: &str, table: u32) -> Vec<SweepAction> {
    let is_stale = |rule: &PolicyRule| {
        rule.priority == POLICY_RULE_PRIORITY
            && rule.iif == bridge
            && rule.iif.starts_with("clex-")
            && rule.table != table
    };
    let mut actions = Vec::new();
    let mut flushed = BTreeSet::new();
    for rule in rules.iter().filter(|r| is_stale(r)) {
        actions.push(SweepAction::DelRule(rule.clone()));
        let still_used = rules.iter().any(|r| !is_stale(r) && r.table == rule.table);
        if !still_used && flushed.insert(rule.table) {
            actions.push(SweepAction::FlushTable(rule.table));
        }
    }
    actions
}

/// [`plan_stale_rules`] for the `ip -6 rule` side: the same decision, carried
/// out against the v6 rules and routing table.
pub fn plan_stale_rules_v6(rules: &[PolicyRule], bridge: &str, table: u32) -> Vec<SweepAction> {
    plan_stale_rules(rules, bridge, table)
        .into_iter()
        .map(|action| match action {
            SweepAction::DelRule(rule) => SweepAction::DelRule6(rule),
            SweepAction::FlushTable(table) => SweepAction::FlushTable6(table),
            other => other,
        })
        .collect()
}

/// Parse `ip rule show`: `5100:\tfrom all iif clex-vpn lookup 5123`.
pub fn parse_policy_rules(output: &str) -> Vec<PolicyRule> {
    output
        .lines()
        .filter_map(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let priority = tokens.first()?.strip_suffix(':')?.parse().ok()?;
            let after = |key: &str| {
                tokens
                    .iter()
                    .position(|t| *t == key)
                    .and_then(|i| tokens.get(i + 1))
            };
            Some(PolicyRule {
                priority,
                iif: (*after("iif")?).to_string(),
                table: after("lookup")?.parse().ok()?,
            })
        })
        .collect()
}

pub fn scan_host() -> Result<HostObjects> {
    let rules = Command::new("ip")
        .args(["rule", "show"])
        .output()
        .map_err(|e| NetError::Io {
            context: "ip rule show".to_string(),
            source: e,
        })?;
    let mut host = HostObjects {
        filter_chains: iptables::list_chains("filter")?,
        nat_chains: iptables::list_chains("nat")?,
        mangle_chains: iptables::list_chains("mangle")?,
        raw_chains: iptables::list_chains("raw")?,
        policy_rules: parse_policy_rules(&String::from_utf8_lossy(&rules.stdout)),
        container_rules: crate::container_net::parse_ip_rules(&String::from_utf8_lossy(
            &rules.stdout,
        ))
        .into_iter()
        .filter(|r| r.is_container_rule())
        .collect(),
        ..HostObjects::default()
    };
    if iptables::ip6tables_available() {
        host.v6_filter_chains = iptables::list_chains_family(iptables::Family::V6, "filter")?;
        host.v6_nat_chains = iptables::list_chains_family(iptables::Family::V6, "nat")?;
        // Best effort: a host whose `ip -6` fails simply has no v6 rules to sweep.
        if let Ok(rules6) = Command::new("ip").args(["-6", "rule", "show"]).output() {
            host.policy_rules_v6 = parse_policy_rules(&String::from_utf8_lossy(&rules6.stdout));
        }
    }
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if name.starts_with("clex-") && path.join("bridge").exists() {
                host.bridges.push(name.clone());
            }
            if name.starts_with(crate::container_net::VETH_PREFIX) {
                host.container_links.push(name.clone());
            }
            let alias = std::fs::read_to_string(path.join("ifalias")).unwrap_or_default();
            if alias.trim() == WIREGUARD_LINK_ALIAS {
                host.wg_links.push(name);
            }
        }
    }
    Ok(host)
}

#[derive(Debug, Default)]
pub struct SweepReport {
    pub removed: Vec<String>,
    pub failed: Vec<String>,
}

/// Carry out [`plan_sweep`]'s actions. A failed step is retried next tick.
pub fn run_sweep(actions: &[SweepAction]) -> SweepReport {
    let mut report = SweepReport::default();
    for action in actions {
        let (what, result) = match action {
            SweepAction::RemoveChain { table, chain } => (
                format!("{table} chain {chain}"),
                iptables::remove_chain(table, chain).map_err(NetError::from),
            ),
            SweepAction::RemoveChain6 { table, chain } => (
                format!("ip6 {table} chain {chain}"),
                iptables::remove_chain_family(iptables::Family::V6, table, chain)
                    .map_err(NetError::from),
            ),
            SweepAction::DelRule(rule) => (
                format!("ip rule for {}", rule.iif),
                run_ip(&[
                    "rule",
                    "del",
                    "iif",
                    &rule.iif,
                    "lookup",
                    &rule.table.to_string(),
                    "priority",
                    &rule.priority.to_string(),
                ]),
            ),
            SweepAction::DelRule6(rule) => (
                format!("ip -6 rule for {}", rule.iif),
                run_ip(&[
                    "-6",
                    "rule",
                    "del",
                    "iif",
                    &rule.iif,
                    "lookup",
                    &rule.table.to_string(),
                    "priority",
                    &rule.priority.to_string(),
                ]),
            ),
            SweepAction::DelIpRule(rule) => {
                let mut args = vec!["rule", "del"];
                let spec = rule.spec_args();
                args.extend(spec.iter().map(String::as_str));
                (format!("ip rule {}", spec.join(" ")), run_ip(&args))
            }
            SweepAction::FlushTable(table) => (
                format!("routing table {table}"),
                run_ip(&["route", "flush", "table", &table.to_string()]),
            ),
            SweepAction::FlushTable6(table) => (
                format!("ipv6 routing table {table}"),
                run_ip(&["-6", "route", "flush", "table", &table.to_string()]),
            ),
            SweepAction::DelLink(name) => (format!("link {name}"), run_ip(&["link", "del", name])),
        };
        match result {
            Ok(()) => report.removed.push(what),
            Err(e) => report.failed.push(format!("{what}: {e}")),
        }
    }
    report
}

fn run_ip(args: &[&str]) -> Result<()> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| NetError::Io {
            context: format!("ip {}", args.join(" ")),
            source: e,
        })?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Already gone is the goal, not a failure.
    if stderr.contains("Cannot find device") || stderr.contains("No such file") {
        return Ok(());
    }
    Err(NetError::Io {
        context: format!("ip {}: {stderr}", args.join(" ")),
        source: std::io::Error::other("ip exited non-zero"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v6_subnets_are_ula_slash_64s_keyed_by_the_v4_octet() {
        let octet = cl_config::subnet_octet("vpn");
        let e = egress_subnet_v6("vpn");
        let n = nat_subnet_v6("vpn");
        assert_eq!(e.prefix_len(), 64);
        assert_eq!(
            e.network(),
            Ipv6Addr::new(
                0xfd63,
                0x6c64,
                0x7200,
                0xf500 | u16::from(octet),
                0,
                0,
                0,
                0
            )
        );
        assert_eq!(
            n.network(),
            Ipv6Addr::new(
                0xfd63,
                0x6c64,
                0x7200,
                0xf600 | u16::from(octet),
                0,
                0,
                0,
                0
            )
        );
        assert_ne!(e, n);
        assert_eq!(
            gateway_v6(e),
            Ipv6Addr::new(
                0xfd63,
                0x6c64,
                0x7200,
                0xf500 | u16::from(octet),
                0,
                0,
                0,
                1
            )
        );
    }
    use cl_firewall::egress::{
        container_pools, overlay_pool, CONTAINER_INPUT_CHAIN, OVERLAY_SNAT_CHAIN,
    };

    #[test]
    fn a_short_network_name_passes_through() {
        assert_eq!(egress_bridge_name("vpn"), "clex-vpn");
        assert_eq!(egress_docker_name("vpn"), "egress_vpn");
        assert_eq!(nat_docker_name("vpn"), "nat_vpn");
    }

    #[test]
    fn a_long_network_name_is_truncated_with_a_hash_suffix() {
        let name = egress_bridge_name("a-very-long-egress-network-name");
        assert!(name.len() <= IFNAMSIZ_USABLE, "{name} exceeds IFNAMSIZ");
        assert!(name.starts_with("clex-"));
    }

    #[test]
    fn truncation_counts_bytes_not_characters() {
        let name = egress_bridge_name("ééééééééééééé");
        assert!(
            name.len() <= IFNAMSIZ_USABLE,
            "{name} is {} bytes",
            name.len()
        );
    }

    #[test]
    fn the_subnet_is_deterministic_and_inside_the_reserved_pool() {
        let a = egress_subnet("vpn");
        let b = egress_subnet("vpn");
        assert_eq!(a, b);
        assert!(a.addr().octets()[0] == 10 && a.addr().octets()[1] == EGRESS_POOL_BASE);
        assert_eq!(a.prefix_len(), 24);
    }

    #[test]
    fn two_different_networks_usually_get_different_subnets() {
        assert_ne!(egress_subnet("vpn"), egress_subnet("vpn2"));
    }

    #[test]
    fn a_nat_subnet_is_deterministic_and_never_collides_with_egress() {
        let a = nat_subnet("home");
        let b = nat_subnet("home");
        assert_eq!(a, b);
        assert!(a.addr().octets()[0] == 10 && a.addr().octets()[1] == NAT_POOL_BASE);
        assert_ne!(NAT_POOL_BASE, EGRESS_POOL_BASE);
    }

    #[test]
    fn the_container_pools_cover_every_subnet_a_bridge_can_be_given() {
        let pools = container_pools();
        assert!(pools.iter().any(|p| p.contains(&egress_subnet("vpn"))));
        assert!(pools.iter().any(|p| p.contains(&nat_subnet("home"))));
        assert!(pools.iter().any(|p| p.contains(&overlay_pool())));
    }

    #[test]
    fn the_gateway_is_the_first_host_address() {
        let subnet: Ipv4Net = "10.245.7.0/24".parse().unwrap();
        assert_eq!(egress_gateway(subnet), Ipv4Addr::new(10, 245, 7, 1));
    }

    #[test]
    fn the_ping_plan_binds_to_the_given_interface() {
        let plan = ping_plan("wg0", "1.1.1.1".parse().unwrap());
        assert!(plan.windows(2).any(|w| w == ["-I", "wg0"]));
        assert!(plan.last().map(|s| s == "1.1.1.1").unwrap_or(false));
    }

    #[test]
    fn a_missing_ping_binary_is_treated_as_unreachable_not_a_panic() {
        // Regardless of environment, this must never panic; on a host with no
        // `ping` on PATH it also exercises the "missing binary" fallback.
        let _ = probe_reachable("lo", "127.0.0.1".parse().unwrap());
    }

    fn host() -> HostObjects {
        let live_bridge = egress_bridge_name("live");
        let dead_bridge = egress_bridge_name("dead");
        HostObjects {
            filter_chains: vec![
                egress_fwd_chain(&live_bridge),
                egress_fwd_chain(&dead_bridge),
                cl_firewall::wireguard::wireguard_ingress_chain("wg-dead"),
                "DOCKER-USER".into(),
                CONTAINER_INPUT_CHAIN.into(),
                "CLDR-IN-OTHER".into(),
                "ufw-before-input".into(),
            ],
            nat_chains: vec![
                egress_nat_chain(&live_bridge),
                egress_nat_chain(&dead_bridge),
                OVERLAY_SNAT_CHAIN.into(),
            ],
            policy_rules: parse_policy_rules(
                "0:\tfrom all lookup local\n\
                 5100:\tfrom all iif clex-live lookup 5001\n\
                 5100:\tfrom all iif clex-dead lookup 5002\n\
                 5100:\tfrom all iif eth9 lookup 5003\n\
                 5200:\tfrom all iif clex-dead lookup 5004\n\
                 32766:\tfrom all lookup main\n",
            ),
            bridges: vec![live_bridge, dead_bridge],
            wg_links: vec!["wg-live".into(), "wg-dead".into()],
            ..HostObjects::default()
        }
    }

    fn wanted() -> Wanted {
        Wanted {
            bridges: [egress_bridge_name("live")].into(),
            wg_ifaces: ["wg-live".to_string()].into(),
            ..Wanted::default()
        }
    }

    #[test]
    fn the_v6_sweep_removes_dead_bridge_rules_and_their_tables() {
        let host = HostObjects {
            policy_rules_v6: parse_policy_rules(
                "5100:\tfrom all iif clex-live lookup 5001\n\
                 5100:\tfrom all iif clex-dead lookup 5002\n\
                 5100:\tfrom all iif eth9 lookup 5003\n",
            ),
            ..HostObjects::default()
        };
        let actions = plan_sweep(&host, &wanted());
        let dead = PolicyRule {
            priority: 5100,
            iif: "clex-dead".into(),
            table: 5002,
        };
        assert_eq!(
            actions,
            vec![SweepAction::DelRule6(dead), SweepAction::FlushTable6(5002)]
        );
    }

    #[test]
    fn stale_v6_rules_are_planned_as_v6_actions() {
        let rules = parse_policy_rules("5100:\tfrom all iif clex-live lookup 5777\n");
        let actions = plan_stale_rules_v6(&rules, "clex-live", 5001);
        assert!(matches!(actions[0], SweepAction::DelRule6(_)));
        assert_eq!(actions[1], SweepAction::FlushTable6(5777));
    }

    #[test]
    fn the_v6_sweep_removes_only_unwanted_prefixed_chains() {
        let live = egress_bridge_name("live");
        let dead = egress_bridge_name("dead");
        let host = HostObjects {
            v6_filter_chains: vec![
                egress_fwd_chain(&live),
                egress_fwd_chain(&dead),
                nat66_fwd_chain("br-live"),
                nat66_fwd_chain("br-dead"),
                CONTAINER_INPUT_CHAIN.into(),
                "DOCKER-USER".into(),
            ],
            v6_nat_chains: vec![egress_nat_chain(&dead), nat66_chain("br-live")],
            ..HostObjects::default()
        };
        let wanted = Wanted {
            nat_bridges: ["br-live".to_string()].into(),
            ..wanted()
        };
        assert_eq!(
            plan_sweep(&host, &wanted),
            vec![
                SweepAction::RemoveChain6 {
                    table: "filter",
                    chain: egress_fwd_chain(&dead)
                },
                SweepAction::RemoveChain6 {
                    table: "filter",
                    chain: nat66_fwd_chain("br-dead")
                },
                SweepAction::RemoveChain6 {
                    table: "nat",
                    chain: egress_nat_chain(&dead)
                },
            ]
        );
    }

    #[test]
    fn a_stale_rule_on_a_wanted_bridge_is_removed_with_its_table() {
        let rules = parse_policy_rules(
            "5100:\tfrom all iif clex-live lookup 5001\n\
             5100:\tfrom all iif clex-live lookup 5777\n\
             5100:\tfrom all iif clex-other lookup 5002\n",
        );
        let stale = PolicyRule {
            priority: 5100,
            iif: "clex-live".into(),
            table: 5777,
        };
        assert_eq!(
            plan_stale_rules(&rules, "clex-live", 5001),
            vec![SweepAction::DelRule(stale), SweepAction::FlushTable(5777)]
        );
    }

    #[test]
    fn stale_rule_planning_leaves_foreign_rules_and_tables_alone() {
        let rules = parse_policy_rules(
            "5100:\tfrom all iif clex-live lookup 5001\n\
             5200:\tfrom all iif clex-live lookup 5003\n\
             5100:\tfrom all iif eth9 lookup 5004\n\
             5100:\tfrom all iif clex-other lookup 5005\n\
             5100:\tfrom all iif clex-live lookup 5005\n",
        );
        // The table is also used by clex-other's rule, so it is not flushed.
        assert_eq!(
            plan_stale_rules(&rules, "clex-live", 5001),
            vec![SweepAction::DelRule(PolicyRule {
                priority: 5100,
                iif: "clex-live".into(),
                table: 5005,
            })]
        );
        assert!(plan_stale_rules(&rules, "eth9", 5001).is_empty());
        assert!(plan_stale_rules(&rules[..1], "clex-live", 5001).is_empty());
    }

    #[test]
    fn the_sweep_removes_only_what_belongs_to_a_network_that_is_gone() {
        let actions = plan_sweep(&host(), &wanted());
        let dead_bridge = egress_bridge_name("dead");
        assert_eq!(
            actions,
            vec![
                SweepAction::RemoveChain {
                    table: "filter",
                    chain: egress_fwd_chain(&dead_bridge)
                },
                SweepAction::RemoveChain {
                    table: "filter",
                    chain: cl_firewall::wireguard::wireguard_ingress_chain("wg-dead")
                },
                SweepAction::RemoveChain {
                    table: "nat",
                    chain: egress_nat_chain(&dead_bridge)
                },
                SweepAction::DelRule(PolicyRule {
                    priority: 5100,
                    iif: "clex-dead".into(),
                    table: 5002
                }),
                SweepAction::FlushTable(5002),
                SweepAction::DelLink(dead_bridge),
                SweepAction::DelLink("wg-dead".into()),
            ]
        );
    }

    #[test]
    fn the_sweep_orders_chains_before_rules_before_links() {
        let actions = plan_sweep(&host(), &wanted());
        let rank = |a: &SweepAction| match a {
            SweepAction::RemoveChain { .. } | SweepAction::RemoveChain6 { .. } => 0,
            SweepAction::DelRule(_) | SweepAction::DelRule6(_) | SweepAction::DelIpRule(_) => 1,
            SweepAction::FlushTable(_) | SweepAction::FlushTable6(_) => 2,
            SweepAction::DelLink(_) => 3,
        };
        assert!(actions.windows(2).all(|w| rank(&w[0]) <= rank(&w[1])));
    }

    #[test]
    fn a_sweep_with_everything_wanted_does_nothing() {
        let mut wanted = wanted();
        wanted.bridges.insert(egress_bridge_name("dead"));
        wanted.wg_ifaces.insert("wg-dead".into());
        assert!(plan_sweep(&host(), &wanted).is_empty());
    }

    #[test]
    fn policy_rules_are_parsed_from_ip_rule_show() {
        let parsed = parse_policy_rules(
            "5100:\tfrom all iif clex-a lookup 5123\n0:\tfrom all lookup local\n",
        );
        assert_eq!(
            parsed,
            vec![PolicyRule {
                priority: 5100,
                iif: "clex-a".into(),
                table: 5123
            }]
        );
    }

    fn container_host() -> HostObjects {
        use crate::container_net as c;
        let (live_reply, live_dst) = c::container_tables("live");
        let (dead_reply, dead_dst) = c::container_tables("dead");
        let rule = |priority, selector, action| c::IpRule {
            priority,
            selector,
            action,
        };
        HostObjects {
            filter_chains: vec![
                cl_firewall::container_net::input_chain("live"),
                cl_firewall::container_net::input_chain("dead"),
                cl_firewall::container_net::forward_chain("dead"),
                cl_firewall::container_net::l2_chain(&c::container_bridge_name("dead")),
                "DOCKER-USER".into(),
            ],
            nat_chains: vec![
                cl_firewall::container_net::nat_chain("live"),
                cl_firewall::container_net::masq_chain("dead"),
            ],
            mangle_chains: vec![
                cl_firewall::container_net::mangle_chain("live"),
                cl_firewall::container_net::mangle_output_chain("dead"),
                cl_firewall::container_net::mangle_post_chain("dead"),
            ],
            raw_chains: vec![
                cl_firewall::container_net::raw_chain("live"),
                cl_firewall::container_net::raw_chain("dead"),
            ],
            container_rules: vec![
                rule(
                    5050,
                    c::RuleSelector::Fwmark {
                        mark: cl_firewall::container_net::container_mark("live"),
                        mask: cl_firewall::container_net::MARK_MASK,
                    },
                    c::RuleAction::Lookup(live_reply),
                ),
                rule(
                    5050,
                    c::RuleSelector::Fwmark {
                        mark: cl_firewall::container_net::container_mark("dead"),
                        mask: cl_firewall::container_net::MARK_MASK,
                    },
                    c::RuleAction::Lookup(dead_reply),
                ),
                rule(5211, c::RuleSelector::All, c::RuleAction::Lookup(live_dst)),
                rule(5211, c::RuleSelector::All, c::RuleAction::Lookup(dead_dst)),
                rule(
                    5210,
                    c::RuleSelector::All,
                    c::RuleAction::LookupMainSuppress(10),
                ),
            ],
            container_links: vec!["clch-live".into(), "clch-dead".into()],
            ..HostObjects::default()
        }
    }

    fn container_wanted(names: &[&str]) -> Wanted {
        let mut w = Wanted::default();
        for n in names {
            w.container_networks.insert(n.to_string());
            let (a, b) = crate::container_net::container_tables(n);
            w.container_tables.extend([a, b]);
        }
        w
    }

    #[test]
    fn the_sweep_removes_everything_of_a_gone_container_network() {
        use crate::container_net as c;
        let actions = plan_sweep(&container_host(), &container_wanted(&["live"]));
        let (dead_reply, dead_dst) = c::container_tables("dead");
        let removed_chains: BTreeSet<String> = actions
            .iter()
            .filter_map(|a| match a {
                SweepAction::RemoveChain { chain, .. } => Some(chain.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            removed_chains,
            [
                cl_firewall::container_net::input_chain("dead"),
                cl_firewall::container_net::forward_chain("dead"),
                cl_firewall::container_net::l2_chain(&c::container_bridge_name("dead")),
                cl_firewall::container_net::masq_chain("dead"),
                cl_firewall::container_net::mangle_output_chain("dead"),
                cl_firewall::container_net::mangle_post_chain("dead"),
                cl_firewall::container_net::raw_chain("dead"),
            ]
            .into()
        );
        assert!(actions.contains(&SweepAction::DelLink("clch-dead".into())));
        assert!(!actions.contains(&SweepAction::DelLink("clch-live".into())));
        assert!(actions.contains(&SweepAction::FlushTable(dead_reply)));
        assert!(actions.contains(&SweepAction::FlushTable(dead_dst)));
        let removed_rules = actions
            .iter()
            .filter(|a| matches!(a, SweepAction::DelIpRule(_)))
            .count();
        assert_eq!(removed_rules, 2, "only the dead network's table rules");
    }

    #[test]
    fn the_sweep_drops_the_main_table_rules_once_no_container_network_is_left() {
        let actions = plan_sweep(&container_host(), &container_wanted(&[]));
        let removed_rules = actions
            .iter()
            .filter(|a| matches!(a, SweepAction::DelIpRule(_)))
            .count();
        assert_eq!(removed_rules, 5);
        assert!(actions.contains(&SweepAction::DelLink("clch-live".into())));
    }

    #[test]
    fn a_sweep_with_all_container_networks_wanted_does_nothing() {
        let mut host = container_host();
        host.filter_chains = vec![
            cl_firewall::container_net::input_chain("live"),
            cl_firewall::container_net::forward_chain("dead"),
        ];
        host.nat_chains = vec![cl_firewall::container_net::masq_chain("dead")];
        host.mangle_chains = vec![cl_firewall::container_net::mangle_chain("live")];
        host.raw_chains = vec![cl_firewall::container_net::raw_chain("live")];
        assert!(plan_sweep(&host, &container_wanted(&["live", "dead"])).is_empty());
    }
}
