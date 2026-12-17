//! Container-kind networks: traffic to a routed subnet is sent through a
//! router container that sits on a cluster-wide L2 segment.
//!
//! Like `egress` and `wireguard`, everything here is pure: names, the policy
//! routing plan as data, the iptables chains and the routes pushed into
//! container network namespaces. The daemon's reconcile loop owns applying
//! them. The two applying helpers at the bottom ([`apply_routing`],
//! [`scan_routing`]) shell out to `ip` and need CAP_NET_ADMIN.
//!
//! # Marks and priorities
//!
//! * Connmark/fwmark: [`MARK_BASE`] `|` a 16 bit per-network value, always
//!   matched under [`MARK_MASK`] (bits 0-15 and 24-27). Docker does not mark,
//!   kube-proxy uses 0x4000/0x8000 and tailscale uses 0x40000/0x80000 (mask
//!   0xff0000), so none of those fall under the mask.
//! * `ip rule` priorities: [`FWMARK_PRIORITY`] (5050) for the reply path,
//!   then [`EXEMPT_PRIORITY`] (5200, 5201), [`SUPPRESS_PRIORITY`] (5300) and
//!   [`LOOKUP_PRIORITY`] (5301). All come after egress's 5100, so an egress
//!   bridge keeps winning.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::process::Command;

use ipnet::Ipv4Net;

use cl_firewall::container_net::{
    container_mark, forward_chain, input_chain, l2_chain, mangle_chain, mangle_output_chain,
    mangle_post_chain, masq_chain, nat_chain, raw_chain, MARK_BASE, MARK_MASK,
};
use cl_firewall::names::{short_name, IFNAMSIZ_USABLE};

use crate::error::{NetError, Result};
use cl_config::EGRESS_TABLE_BASE;

/// Every chain this module creates starts with this prefix; the orphan sweep
/// relies on it (and `CLDR-CTN-` etc. cannot be confused with any other
/// clouduler chain).
pub const CHAIN_PREFIX: &str = "CLDR-CTN";
/// Prefix of the host-side veth. The sweep removes `clch-*` links of networks
/// that are no longer wanted.
pub const VETH_PREFIX: &str = "clch-";
const PEER_PREFIX: &str = "clcp-";

/// `ip rule` priority of the reply-path fwmark rule.
pub const FWMARK_PRIORITY: u32 = 5050;
/// Exemptions: `from <router ip>` (5200) and `iif <router bridge>` (5201),
/// both to the main table.
pub const EXEMPT_PRIORITY: u32 = 5200;
pub const EXEMPT_IIF_PRIORITY: u32 = 5201;
/// `lookup main suppress_prefixlength N` of the network with rank 0. Network
/// `r` uses `SUPPRESS_PRIORITY + RANK_STRIDE * r` for its per-source
/// (suppress, lookup) pairs and the two slots after them for the host
/// (`from all`) pair, so several networks evaluate as ordered pairs; see
/// [`routing_ranks`]. The kernel treats an unspecified selector as a
/// wildcard, so a `from all` rule can never share a priority and table with a
/// per-source rule (add fails with EEXIST, del removes the wrong rule).
pub const SUPPRESS_PRIORITY: u32 = 5300;
/// `lookup <dst table>` of the network with rank 0.
pub const LOOKUP_PRIORITY: u32 = 5301;
/// Where the pairs used to start. Tailscale owns 5210, 5230, 5250 and 5270,
/// and the kernel refuses a second rule at a priority whose existing rule it
/// considers equal, so the pairs moved. Rules left here by older versions are
/// still recognised so they get removed.
const LEGACY_SUPPRESS_PRIORITY: u32 = 5210;
/// How many container networks get their own priority pair; further ones
/// share the last pair.
pub const MAX_RANKS: u32 = 64;
/// Priorities per rank: per-source suppress/lookup, then host suppress/lookup.
pub const RANK_STRIDE: u32 = 4;
/// Offset of the host (`from all`) pair inside a rank's slots.
const HOST_SLOT: u32 = 2;

/// The rank of every container network, given `(name, longest routed prefix)`.
///
/// Longer prefixes rank first (so a `/24` behind one router wins over a
/// `/10` behind another, and `0.0.0.0/0` is always last), ties break on the
/// name. Every node computes it from the same config, so they agree.
pub fn routing_ranks<'a>(
    networks: impl IntoIterator<Item = (&'a str, u8)>,
) -> BTreeMap<String, u32> {
    let mut all: Vec<(&str, u8)> = networks.into_iter().collect();
    all.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    all.into_iter()
        .enumerate()
        .map(|(i, (name, _))| (name.to_string(), (i as u32).min(MAX_RANKS - 1)))
        .collect()
}

/// The suppress priority of the rank-0 pair `priority` belongs to, if any.
fn pair_base(priority: u32) -> Option<u32> {
    // Pairs lived at 5210 until 0.27.3; the cleanup of those rules is dropped after 0.27.
    let legacy = cl_config::legacy_active!("0.27").then_some(LEGACY_SUPPRESS_PRIORITY);
    [Some(SUPPRESS_PRIORITY), legacy]
        .into_iter()
        .flatten()
        .find(|base| (*base..*base + RANK_STRIDE * MAX_RANKS).contains(&priority))
}

/// Docker/overlay key of a container network's cluster-wide segment.
///
/// Stack names are lowercase (`validate_stack_name`), so an overlay named
/// `<stack>_<network>` never starts with an uppercase letter; the `CTN_`
/// prefix can therefore never collide with one. It is still a valid docker
/// network name (starts with an alphanumeric).
pub fn container_docker_name(network: &str) -> String {
    format!("CTN_{network}")
}

pub fn container_bridge_name(network: &str) -> String {
    crate::vxlan::bridge_name(&container_docker_name(network))
}

pub fn container_vxlan_name(network: &str) -> String {
    crate::vxlan::vxlan_name(&container_docker_name(network))
}

pub fn host_veth_name(network: &str) -> String {
    short_name(VETH_PREFIX, network, IFNAMSIZ_USABLE)
}

pub fn host_peer_name(network: &str) -> String {
    short_name(PEER_PREFIX, network, IFNAMSIZ_USABLE)
}

pub fn all_chains(network: &str) -> Vec<(&'static str, String)> {
    vec![
        ("filter", input_chain(network)),
        ("filter", forward_chain(network)),
        ("filter", l2_chain(&container_bridge_name(network))),
        ("nat", nat_chain(network)),
        ("nat", masq_chain(network)),
        ("mangle", mangle_chain(network)),
        ("mangle", mangle_output_chain(network)),
        ("mangle", mangle_post_chain(network)),
        ("raw", raw_chain(network)),
    ]
}

pub fn container_tables(network: &str) -> (u32, u32) {
    cl_config::container_table_ids(network)
}

/// MAC of a node's host port on a segment: locally administered unicast
/// (`0x0a` prefix, so it can never equal `gateway_mac`'s `0x02` one), unique
/// per `(network, node)` so a router can reach a specific remote node over
/// VXLAN.
pub fn host_port_mac(network: &str, node: &str) -> [u8; 6] {
    let hash = cl_config::fnv1a(format!("{network}/{node}").as_bytes()).to_be_bytes();
    [0x0a, hash[1], hash[2], hash[3], hash[4], hash[5]]
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleSelector {
    All,
    From(Ipv4Net),
    Iif(String),
    Fwmark { mark: u32, mask: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleAction {
    Lookup(u32),
    LookupMain,
    LookupMainSuppress(u8),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IpRule {
    pub priority: u32,
    pub selector: RuleSelector,
    pub action: RuleAction,
}

impl IpRule {
    pub fn spec_args(&self) -> Vec<String> {
        let mut a = vec!["priority".to_string(), self.priority.to_string()];
        match &self.selector {
            RuleSelector::All => {}
            RuleSelector::From(net) => {
                a.push("from".into());
                a.push(net.to_string());
            }
            RuleSelector::Iif(i) => {
                a.push("iif".into());
                a.push(i.clone());
            }
            RuleSelector::Fwmark { mark, mask } => {
                a.push("fwmark".into());
                a.push(format!("{mark:#x}/{mask:#x}"));
            }
        }
        a.push("lookup".into());
        match &self.action {
            RuleAction::Lookup(t) => a.push(t.to_string()),
            RuleAction::LookupMain => a.push("main".into()),
            RuleAction::LookupMainSuppress(n) => {
                a.push("main".into());
                a.push("suppress_prefixlength".into());
                a.push(n.to_string());
            }
        }
        a
    }

    /// Is this rule one this module installs (see the priority list above)?
    ///
    /// Priority alone is not enough: other software owns rules in the same
    /// range (Tailscale uses 5210, 5230, 5250 and 5270, the last one looking
    /// up table 52). So the shape must match too, and a table lookup must
    /// point into the range clouduler derives its tables from.
    pub fn is_container_rule(&self) -> bool {
        let ours_table = |t: u32| (EGRESS_TABLE_BASE..EGRESS_TABLE_BASE + 1000).contains(&t);
        match self.priority {
            FWMARK_PRIORITY => matches!(
                (&self.selector, &self.action),
                (RuleSelector::Fwmark { mark, mask }, RuleAction::Lookup(t))
                    if *mask == MARK_MASK && mark & 0x0F00_0000 == MARK_BASE && ours_table(*t)
            ),
            EXEMPT_PRIORITY | EXEMPT_IIF_PRIORITY => {
                matches!(self.action, RuleAction::LookupMain)
                    && matches!(self.selector, RuleSelector::From(_) | RuleSelector::Iif(_))
            }
            p if pair_base(p).is_some() => {
                if (p - pair_base(p).unwrap_or(SUPPRESS_PRIORITY)).is_multiple_of(2) {
                    matches!(self.action, RuleAction::LookupMainSuppress(_))
                } else {
                    matches!(self.action, RuleAction::Lookup(t) if ours_table(t))
                }
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TableRoute {
    pub table: u32,
    pub dest: Ipv4Net,
    pub via: Ipv4Addr,
    pub dev: String,
    pub src: Option<Ipv4Addr>,
    pub onlink: bool,
}

impl TableRoute {
    fn dest_arg(&self) -> String {
        dest_arg(self.dest)
    }

    pub fn replace_args(&self) -> Vec<String> {
        let mut a = vec![
            "route".to_string(),
            "replace".into(),
            self.dest_arg(),
            "via".into(),
            self.via.to_string(),
            "dev".into(),
            self.dev.clone(),
        ];
        if let Some(src) = self.src {
            a.push("src".into());
            a.push(src.to_string());
        }
        if self.onlink {
            a.push("onlink".into());
        }
        a.push("table".into());
        a.push(self.table.to_string());
        a
    }

    pub fn del_args(&self) -> Vec<String> {
        vec![
            "route".into(),
            "del".into(),
            self.dest_arg(),
            "table".into(),
            self.table.to_string(),
        ]
    }
}

fn dest_arg(net: Ipv4Net) -> String {
    if net.prefix_len() == 0 {
        "default".to_string()
    } else {
        net.to_string()
    }
}

/// What a node wants for its policy routing: rules, routes, and the tables
/// it manages (even when a table currently has no route, so stale routes in
/// it get removed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingPlan {
    pub rules: Vec<IpRule>,
    pub routes: Vec<TableRoute>,
    pub tables: BTreeSet<u32>,
}

impl RoutingPlan {
    pub fn extend(&mut self, other: RoutingPlan) {
        for rule in other.rules {
            if !self.rules.contains(&rule) {
                self.rules.push(rule);
            }
        }
        for route in other.routes {
            if !self.routes.contains(&route) {
                self.routes.push(route);
            }
        }
        self.tables.extend(other.tables);
    }
}

#[derive(Debug, Clone)]
pub struct RoutingInput {
    pub network: String,
    /// Every routed range, never empty.
    pub subnets: Vec<Ipv4Net>,
    /// The router's address on the segment; `None` while it has none, which
    /// yields an empty plan (so every rule and route is removed).
    pub router_ip: Option<Ipv4Addr>,
    /// Bridge of the router stack's own overlay network (exempt from our rules).
    pub router_bridge: Option<String>,
    pub node_ctn: Ipv4Addr,
    /// Position among the container networks ([`routing_ranks`]); picks the
    /// suppress/lookup priority pair.
    pub rank: u32,
    /// Overlay subnets of stacks that sit on an allowed network.
    pub stack_sources: Vec<Ipv4Net>,
    pub host_listed: bool,
    pub router_running: bool,
}

pub fn node_routing_plan(input: &RoutingInput) -> RoutingPlan {
    let (reply, dst) = container_tables(&input.network);
    let mut plan = RoutingPlan {
        tables: [reply, dst].into(),
        ..RoutingPlan::default()
    };
    let Some(router) = input.router_ip else {
        return plan;
    };
    let veth = host_veth_name(&input.network);

    plan.routes.push(TableRoute {
        table: reply,
        dest: DEFAULT_ROUTE,
        via: router,
        dev: veth.clone(),
        src: None,
        onlink: true,
    });
    for subnet in &input.subnets {
        plan.routes.push(TableRoute {
            table: dst,
            dest: *subnet,
            via: router,
            dev: veth.clone(),
            src: Some(input.node_ctn),
            onlink: true,
        });
    }
    plan.rules.push(IpRule {
        priority: FWMARK_PRIORITY,
        selector: RuleSelector::Fwmark {
            mark: container_mark(&input.network),
            mask: MARK_MASK,
        },
        action: RuleAction::Lookup(reply),
    });

    let mut sources: Vec<RuleSelector> = input
        .stack_sources
        .iter()
        .map(|s| RuleSelector::From(*s))
        .collect();
    let hosts_active = input.host_listed && input.router_running;
    if hosts_active {
        sources.push(RuleSelector::All);
    }
    if sources.is_empty() {
        return plan;
    }

    // Exemptions come first: the router itself, and traffic entering from the
    // router stack's own overlay, must never be sent back to the router.
    plan.rules.push(IpRule {
        priority: EXEMPT_PRIORITY,
        selector: RuleSelector::From(Ipv4Net::from(router)),
        action: RuleAction::LookupMain,
    });
    if let Some(bridge) = &input.router_bridge {
        plan.rules.push(IpRule {
            priority: EXEMPT_IIF_PRIORITY,
            selector: RuleSelector::Iif(bridge.clone()),
            action: RuleAction::LookupMain,
        });
    }
    // Main routes at least as specific as the shortest routed prefix stay
    // visible; with several ranges the loosest one decides.
    let suppress = input
        .subnets
        .iter()
        .map(|s| s.prefix_len())
        .min()
        .unwrap_or(0);
    let rank_offset = RANK_STRIDE * input.rank.min(MAX_RANKS - 1);
    for selector in sources {
        let offset = if selector == RuleSelector::All {
            rank_offset + HOST_SLOT
        } else {
            rank_offset
        };
        plan.rules.push(IpRule {
            priority: SUPPRESS_PRIORITY + offset,
            selector: selector.clone(),
            action: RuleAction::LookupMainSuppress(suppress),
        });
        plan.rules.push(IpRule {
            priority: LOOKUP_PRIORITY + offset,
            selector,
            action: RuleAction::Lookup(dst),
        });
    }
    plan
}

#[derive(Debug, Clone, Default)]
pub struct HostRouting {
    pub rules: Vec<IpRule>,
    pub routes: BTreeMap<u32, Vec<TableRoute>>,
}

/// Parse `ip rule show`. Lines that are not in a shape this module produces
/// (`iif`, `from`, `fwmark` selectors and `lookup`) are skipped.
pub fn parse_ip_rules(output: &str) -> Vec<IpRule> {
    output.lines().filter_map(parse_ip_rule).collect()
}

fn parse_ip_rule(line: &str) -> Option<IpRule> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let priority: u32 = tokens.first()?.strip_suffix(':')?.parse().ok()?;
    let after = |key: &str| {
        tokens
            .iter()
            .position(|t| *t == key)
            .and_then(|i| tokens.get(i + 1))
            .copied()
    };
    let selector = if let Some(iif) = after("iif") {
        RuleSelector::Iif(iif.to_string())
    } else if let Some(fw) = after("fwmark") {
        let (mark, mask) = match fw.split_once('/') {
            Some((m, k)) => (parse_hex(m)?, parse_hex(k)?),
            None => (parse_hex(fw)?, u32::MAX),
        };
        RuleSelector::Fwmark { mark, mask }
    } else {
        match after("from")? {
            "all" => RuleSelector::All,
            f => RuleSelector::From(parse_net(f)?),
        }
    };
    let table = after("lookup")?;
    let action = if table == "main" {
        match after("suppress_prefixlength") {
            Some(n) => RuleAction::LookupMainSuppress(n.parse().ok()?),
            None => RuleAction::LookupMain,
        }
    } else {
        RuleAction::Lookup(table.parse().ok()?)
    };
    Some(IpRule {
        priority,
        selector,
        action,
    })
}

fn parse_hex(s: &str) -> Option<u32> {
    u32::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).ok()
}

const DEFAULT_ROUTE: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 0);

fn parse_net(s: &str) -> Option<Ipv4Net> {
    if s == "default" {
        return Some(DEFAULT_ROUTE);
    }
    s.parse::<Ipv4Net>().ok().or_else(|| {
        s.parse::<Ipv4Addr>()
            .ok()
            .and_then(|a| Ipv4Net::new(a, 32).ok())
    })
}

/// Parse `ip route show table N` into the routes this module writes
/// (`<dest> via <ip> dev <if> [src <ip>] [onlink]`). Other lines are skipped.
pub fn parse_table_routes(table: u32, output: &str) -> Vec<TableRoute> {
    output
        .lines()
        .filter_map(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let after = |key: &str| {
                tokens
                    .iter()
                    .position(|t| *t == key)
                    .and_then(|i| tokens.get(i + 1))
                    .copied()
            };
            Some(TableRoute {
                table,
                dest: parse_net(tokens.first()?)?,
                via: after("via")?.parse().ok()?,
                dev: after("dev")?.to_string(),
                src: after("src").and_then(|s| s.parse().ok()),
                onlink: tokens.contains(&"onlink"),
            })
        })
        .collect()
}

/// The `ip` argument vectors that turn `host` into `plan`. Additions first
/// (routes, then rules), removals of stale owned rules and stale routes in
/// managed tables last, so there is never a window with the new state missing.
pub fn diff_routing(plan: &RoutingPlan, host: &HostRouting) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut present_routes: BTreeSet<&TableRoute> = BTreeSet::new();
    for table in &plan.tables {
        if let Some(routes) = host.routes.get(table) {
            present_routes.extend(routes.iter());
        }
    }
    for route in &plan.routes {
        if !present_routes.contains(route) {
            commands.push(route.replace_args());
        }
    }
    for rule in &plan.rules {
        if !host.rules.contains(rule) {
            let mut a = vec!["rule".to_string(), "add".into()];
            a.extend(rule.spec_args());
            commands.push(a);
        }
    }
    for rule in &host.rules {
        if rule.is_container_rule() && !plan.rules.contains(rule) {
            let mut a = vec!["rule".to_string(), "del".into()];
            a.extend(rule.spec_args());
            commands.push(a);
        }
    }
    for route in present_routes {
        if !plan.routes.contains(route) {
            commands.push(route.del_args());
        }
    }
    commands
}

pub fn scan_routing(tables: &BTreeSet<u32>) -> Result<HostRouting> {
    let rules = run_ip_output(&["rule", "show"])?;
    let mut host = HostRouting {
        rules: parse_ip_rules(&rules),
        routes: BTreeMap::new(),
    };
    for table in tables {
        // A table that was never written reports an error; that is "empty".
        let out =
            run_ip_output(&["route", "show", "table", &table.to_string()]).unwrap_or_default();
        host.routes.insert(*table, parse_table_routes(*table, &out));
    }
    Ok(host)
}

/// Every command is tried; failures come back as one error. Deleting a stale
/// `from all` rule can take a same-priority per-source rule with it (kernel
/// wildcard match), so a second pass re-scans and restores anything that
/// went missing.
pub fn apply_routing(plan: &RoutingPlan) -> Result<()> {
    let mut last = Ok(());
    for _ in 0..2 {
        let host = scan_routing(&plan.tables)?;
        if diff_routing(plan, &host).is_empty() {
            return Ok(());
        }
        last = apply_routing_once(plan, &host);
    }
    last
}

fn apply_routing_once(plan: &RoutingPlan, host: &HostRouting) -> Result<()> {
    let mut failures = Vec::new();
    for command in diff_routing(plan, host) {
        let args: Vec<&str> = command.iter().map(String::as_str).collect();
        // A rule that already exists is only fine when the scan saw it; a
        // `File exists` for a rule we believe missing means the kernel took
        // another rule for its twin, so it has to surface.
        let strict = command.first().map(String::as_str) == Some("rule")
            && command.get(1).map(String::as_str) == Some("add");
        if let Err(e) = run_ip_with(&args, !strict) {
            failures.push(e.to_string());
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(NetError::Io {
            context: failures.join("; "),
            source: std::io::Error::other("ip failed"),
        })
    }
}

fn run_ip_with(args: &[&str], tolerate_exists: bool) -> Result<()> {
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
    // Already gone / already there is the goal, not a failure.
    if stderr.contains("Cannot find device")
        || stderr.contains("No such file")
        || stderr.contains("No such process")
        || (tolerate_exists && stderr.contains("File exists"))
    {
        return Ok(());
    }
    Err(NetError::Io {
        context: format!("ip {}: {stderr}", args.join(" ")),
        source: std::io::Error::other("ip exited non-zero"),
    })
}

fn run_ip_output(args: &[&str]) -> Result<String> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| NetError::Io {
            context: format!("ip {}", args.join(" ")),
            source: e,
        })?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(NetError::Io {
            context: format!(
                "ip {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr)
            ),
            source: std::io::Error::other("ip exited non-zero"),
        })
    }
}

/// `ip route` args (without the leading `ip`) for a client container's
/// namespace, one per routed range: `replace <subnet>|default via <router>`,
/// or `replace prohibit <subnet>` while the router has no address (fail
/// closed).
pub fn client_netns_routes(subnets: &[Ipv4Net], router_ip: Option<Ipv4Addr>) -> Vec<Vec<String>> {
    subnets
        .iter()
        .map(|subnet| {
            let dest = dest_arg(*subnet);
            match router_ip {
                Some(ip) => vec![
                    "route".into(),
                    "replace".into(),
                    dest,
                    "via".into(),
                    ip.to_string(),
                ],
                None => vec!["route".into(), "replace".into(), "prohibit".into(), dest],
            }
        })
        .collect()
}

/// Routes for the router container's namespace: each node's addresses on the
/// allowed networks straight to that node's `X_ctn` (VXLAN to the node,
/// source kept), and the allowed subnets via the local node (masqueraded
/// there).
pub fn router_netns_routes(
    node_dests: &[(Ipv4Addr, Ipv4Addr)],
    allowed_subnets: &[Ipv4Net],
    local_node_ctn: Ipv4Addr,
) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for (dest, via) in node_dests.iter().collect::<BTreeSet<_>>() {
        out.push(vec![
            "route".to_string(),
            "replace".into(),
            format!("{dest}/32"),
            "via".into(),
            via.to_string(),
        ]);
    }
    for net in allowed_subnets.iter().collect::<BTreeSet<_>>() {
        out.push(vec![
            "route".to_string(),
            "replace".into(),
            dest_arg(*net),
            "via".into(),
            local_node_ctn.to_string(),
        ]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cl_firewall::names::CHAIN_USABLE;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }
    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    #[test]
    fn the_docker_key_cannot_be_a_stack_overlay_name() {
        let key = container_docker_name("tailnet");
        assert_eq!(key, "CTN_tailnet");
        // A valid stack name starts with a lowercase letter or digit.
        assert!(cl_config::validate_stack_name(&key).is_err());
        assert!(!key.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit()));
    }

    #[test]
    fn interface_and_chain_names_fit() {
        for n in [
            "tn",
            "a-very-long-container-network-name-indeed",
            "éééééééééééé",
        ] {
            for name in [
                container_bridge_name(n),
                container_vxlan_name(n),
                host_veth_name(n),
                host_peer_name(n),
            ] {
                assert!(name.len() <= IFNAMSIZ_USABLE, "{name}");
            }
            for (_, chain) in all_chains(n) {
                assert!(chain.len() <= CHAIN_USABLE, "{chain}");
                assert!(chain.starts_with(CHAIN_PREFIX));
            }
        }
        assert_eq!(host_veth_name("tn"), "clch-tn");
        assert_eq!(host_peer_name("tn"), "clcp-tn");
        assert_eq!(input_chain("tn"), "CLDR-CTN-tn");
        assert_eq!(nat_chain("tn"), "CLDR-CTNN-tn");
        assert_eq!(mangle_chain("tn"), "CLDR-CTNM-tn");
        assert_eq!(l2_chain("clbr-x"), "CLDR-CTNL2-clbr-x");
    }

    #[test]
    fn names_of_different_networks_differ_after_truncation() {
        let a = host_veth_name("a-very-long-container-network-one");
        let b = host_veth_name("a-very-long-container-network-two");
        assert_ne!(a, b);
    }

    #[test]
    fn the_mark_is_deterministic_in_range_and_outside_known_marks() {
        let m = container_mark("tn");
        assert_eq!(m, container_mark("tn"));
        assert_eq!(m & 0x0F00_0000, MARK_BASE);
        assert_ne!(m & 0xFFFF, 0);
        // kube-proxy and tailscale marks are outside the mask.
        for foreign in [0x4000u32, 0x8000, 0x40000, 0x80000, 0xca6c] {
            assert_ne!(foreign & MARK_MASK, m & MARK_MASK);
        }
        assert_eq!(0x40000 & MARK_MASK, 0);
        assert_eq!(0x80000 & MARK_MASK, 0);
    }

    #[test]
    fn the_host_port_mac_is_unicast_local_unique_and_not_the_gateway_mac() {
        let m = host_port_mac("tn", "n1");
        assert_eq!(m[0] & 0x01, 0, "unicast");
        assert_eq!(m[0] & 0x02, 0x02, "locally administered");
        assert_eq!(m, host_port_mac("tn", "n1"));
        assert_ne!(m, host_port_mac("tn", "n2"));
        assert_ne!(m, host_port_mac("tn2", "n1"));
        let gw = crate::vxlan::gateway_mac(&container_bridge_name("tn"));
        assert_ne!(m[0], gw[0]);
    }

    fn input() -> RoutingInput {
        RoutingInput {
            network: "tn".into(),
            subnets: vec![net("100.64.0.0/10")],
            router_ip: Some(ip("10.244.9.5")),
            router_bridge: Some("clbr-ts_default".into()),
            node_ctn: ip("10.244.9.2"),
            rank: 0,
            stack_sources: vec![net("10.244.3.0/24")],
            host_listed: true,
            router_running: true,
        }
    }

    #[test]
    fn the_routing_plan_has_reply_and_dst_tables() {
        let plan = node_routing_plan(&input());
        let (reply, dst) = container_tables("tn");
        assert_eq!(plan.tables, [reply, dst].into());
        assert!(plan.routes.contains(&TableRoute {
            table: reply,
            dest: net("0.0.0.0/0"),
            via: ip("10.244.9.5"),
            dev: "clch-tn".into(),
            src: None,
            onlink: true,
        }));
        assert!(plan.routes.contains(&TableRoute {
            table: dst,
            dest: net("100.64.0.0/10"),
            via: ip("10.244.9.5"),
            dev: "clch-tn".into(),
            src: Some(ip("10.244.9.2")),
            onlink: true,
        }));
        assert!(plan.rules.contains(&IpRule {
            priority: 5050,
            selector: RuleSelector::Fwmark {
                mark: container_mark("tn"),
                mask: MARK_MASK
            },
            action: RuleAction::Lookup(reply),
        }));
    }

    #[test]
    fn suppress_then_lookup_for_each_source_and_for_the_host() {
        let plan = node_routing_plan(&input());
        let (_, dst) = container_tables("tn");
        for (sel, off) in [
            (RuleSelector::From(net("10.244.3.0/24")), 0),
            (RuleSelector::All, HOST_SLOT),
        ] {
            assert!(plan.rules.contains(&IpRule {
                priority: SUPPRESS_PRIORITY + off,
                selector: sel.clone(),
                action: RuleAction::LookupMainSuppress(10),
            }));
            assert!(plan.rules.contains(&IpRule {
                priority: LOOKUP_PRIORITY + off,
                selector: sel,
                action: RuleAction::Lookup(dst),
            }));
        }
        // Exemptions sort before everything else of ours.
        let exempt: Vec<_> = plan
            .rules
            .iter()
            .filter(|r| r.action == RuleAction::LookupMain)
            .collect();
        assert_eq!(exempt.len(), 2);
        assert!(exempt.iter().all(|r| r.priority < SUPPRESS_PRIORITY));
        assert!(exempt.iter().all(|r| r.priority > 5100));
    }

    #[test]
    fn a_host_route_inside_a_larger_container_range_evaluates_first() {
        // Host rules are tried in priority order and the first suppress/lookup
        // pair whose table has a route wins, so the /32 (rank 0) must come
        // before the /24 that contains it, and both before the main table.
        let ranks = routing_ranks([("lan24", 24), ("host", 32)]);
        assert_eq!(ranks["host"], 0);
        assert_eq!(ranks["lan24"], 1);
        assert!(
            SUPPRESS_PRIORITY + RANK_STRIDE * ranks["host"]
                < SUPPRESS_PRIORITY + RANK_STRIDE * ranks["lan24"]
        );
    }

    #[test]
    fn ranks_put_longer_prefixes_first_and_default_last() {
        let ranks = routing_ranks([("wide", 10), ("all", 0), ("narrow", 24), ("also-wide", 10)]);
        assert_eq!(ranks["narrow"], 0);
        assert_eq!(ranks["also-wide"], 1);
        assert_eq!(ranks["wide"], 2);
        assert_eq!(ranks["all"], 3);
    }

    #[test]
    fn two_networks_get_adjacent_suppress_lookup_pairs_in_rank_order() {
        let mut a = input();
        a.rank = 0;
        let mut b = input();
        b.network = "other".into();
        b.subnets = vec![net("0.0.0.0/0")];
        b.router_ip = Some(ip("10.244.10.5"));
        b.rank = 1;
        let mut plan = node_routing_plan(&a);
        plan.extend(node_routing_plan(&b));
        let mut pairs: Vec<&IpRule> = plan
            .rules
            .iter()
            .filter(|r| r.selector == RuleSelector::All && r.priority >= SUPPRESS_PRIORITY)
            .collect();
        pairs.sort_by_key(|r| r.priority);
        let prios: Vec<u32> = pairs.iter().map(|r| r.priority).collect();
        assert_eq!(prios, vec![5302, 5303, 5306, 5307]);
        assert!(matches!(
            pairs[0].action,
            RuleAction::LookupMainSuppress(10)
        ));
        assert_eq!(
            pairs[1].action,
            RuleAction::Lookup(container_tables("tn").1)
        );
        assert!(matches!(pairs[2].action, RuleAction::LookupMainSuppress(0)));
        assert_eq!(
            pairs[3].action,
            RuleAction::Lookup(container_tables("other").1)
        );
        assert!(pairs.iter().all(|r| r.is_container_rule()));
        assert!(!IpRule {
            priority: SUPPRESS_PRIORITY + RANK_STRIDE * MAX_RANKS,
            selector: RuleSelector::All,
            action: RuleAction::LookupMain
        }
        .is_container_rule());
    }

    #[test]
    fn hosts_fail_open_while_the_router_is_down() {
        let mut i = input();
        i.router_running = false;
        let plan = node_routing_plan(&i);
        assert!(!plan.rules.iter().any(|r| r.selector == RuleSelector::All));
        // Stack sources keep their rules (they fail closed in their netns).
        assert!(plan
            .rules
            .iter()
            .any(|r| r.selector == RuleSelector::From(net("10.244.3.0/24"))));
        i.stack_sources.clear();
        let plan = node_routing_plan(&i);
        // Only the reply path remains.
        assert_eq!(plan.rules.len(), 1);
        assert_eq!(plan.rules[0].priority, FWMARK_PRIORITY);
    }

    #[test]
    fn an_unlisted_host_gets_no_host_rule() {
        let mut i = input();
        i.host_listed = false;
        let plan = node_routing_plan(&i);
        assert!(!plan.rules.iter().any(|r| r.selector == RuleSelector::All));
    }

    #[test]
    fn without_a_router_address_the_plan_is_empty_but_names_its_tables() {
        let mut i = input();
        i.router_ip = None;
        let plan = node_routing_plan(&i);
        assert!(plan.rules.is_empty() && plan.routes.is_empty());
        assert_eq!(plan.tables.len(), 2);
    }

    #[test]
    fn a_default_route_subnet_suppresses_only_default_routes() {
        let mut i = input();
        i.subnets = vec![net("0.0.0.0/0")];
        let plan = node_routing_plan(&i);
        assert!(plan
            .rules
            .iter()
            .any(|r| r.action == RuleAction::LookupMainSuppress(0)));
        let args = plan
            .routes
            .iter()
            .find(|r| r.src.is_some())
            .unwrap()
            .replace_args();
        assert_eq!(args[2], "default");
    }

    #[test]
    fn tailscale_rules_are_not_container_rules() {
        let text = "0:\tfrom all lookup local\n\
            5210:\tfrom all fwmark 0x80000/0xff0000 lookup main\n\
            5230:\tfrom all fwmark 0x80000/0xff0000 lookup default\n\
            5250:\tfrom all fwmark 0x80000/0xff0000 unreachable\n\
            5270:\tfrom all lookup 52\n\
            32766:\tfrom all lookup main\n";
        assert!(parse_ip_rules(text).iter().all(|r| !r.is_container_rule()));
    }

    #[test]
    fn rules_from_the_old_priority_base_are_still_swept() {
        // Only swept while the 0.27 legacy cleanup is compiled in.
        if !cl_config::legacy_active!("0.27") {
            return;
        }
        let old = IpRule {
            priority: 5210,
            selector: RuleSelector::All,
            action: RuleAction::LookupMainSuppress(24),
        };
        assert!(old.is_container_rule());
        let plan = node_routing_plan(&input());
        let host = HostRouting {
            rules: vec![old],
            routes: BTreeMap::new(),
        };
        assert!(diff_routing(&plan, &host)
            .iter()
            .any(|c| c.join(" ") == "rule del priority 5210 lookup main suppress_prefixlength 24"));
    }

    #[test]
    fn rules_and_routes_round_trip_through_the_ip_output() {
        let text = "0:\tfrom all lookup local\n\
            5050:\tfrom all fwmark 0xc00abcd/0xf00ffff lookup 5123\n\
            5100:\tfrom all iif clex-vpn lookup 5001\n\
            5200:\tfrom 10.244.9.5 lookup main\n\
            5201:\tfrom all iif clbr-ts lookup main\n\
            5300:\tfrom 10.244.3.0/24 lookup main suppress_prefixlength 10\n\
            5301:\tfrom all lookup 5124\n\
            32766:\tfrom all lookup main\n";
        let parsed = parse_ip_rules(text);
        assert!(parsed.contains(&IpRule {
            priority: 5050,
            selector: RuleSelector::Fwmark {
                mark: 0x0c00abcd,
                mask: 0x0f00ffff
            },
            action: RuleAction::Lookup(5123)
        }));
        assert!(parsed.contains(&IpRule {
            priority: 5200,
            selector: RuleSelector::From(net("10.244.9.5/32")),
            action: RuleAction::LookupMain
        }));
        assert!(parsed.contains(&IpRule {
            priority: 5300,
            selector: RuleSelector::From(net("10.244.3.0/24")),
            action: RuleAction::LookupMainSuppress(10)
        }));
        // The egress rule at 5100 and the stock ones are not ours.
        let owned: Vec<_> = parsed.iter().filter(|r| r.is_container_rule()).collect();
        assert_eq!(owned.len(), 5);

        let routes = parse_table_routes(
            5124,
            "100.64.0.0/10 via 10.244.9.5 dev clch-tn src 10.244.9.2 onlink\n\
             default via 10.244.9.5 dev clch-tn onlink\n\
             unreachable 1.2.3.4\n",
        );
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[1].dest, net("0.0.0.0/0"));
        assert_eq!(routes[0].src, Some(ip("10.244.9.2")));
    }

    #[test]
    fn a_converged_host_needs_no_commands_and_an_empty_one_needs_them_all() {
        let plan = node_routing_plan(&input());
        let mut host = HostRouting {
            rules: plan.rules.clone(),
            routes: BTreeMap::new(),
        };
        for t in &plan.tables {
            host.routes.insert(
                *t,
                plan.routes
                    .iter()
                    .filter(|r| r.table == *t)
                    .cloned()
                    .collect(),
            );
        }
        assert!(diff_routing(&plan, &host).is_empty());

        let cmds = diff_routing(&plan, &HostRouting::default());
        assert_eq!(cmds.len(), plan.routes.len() + plan.rules.len());
        // Routes first, so a rule never points at an empty table.
        assert_eq!(cmds[0][..2], ["route", "replace"]);
        assert!(cmds
            .iter()
            .any(|c| c.join(" ") == "rule add priority 5302 lookup main suppress_prefixlength 10"));
    }

    #[test]
    fn stale_owned_rules_and_routes_are_removed_foreign_ones_are_not() {
        let plan = node_routing_plan(&input());
        let (_, dst) = container_tables("tn");
        let stale_rule = IpRule {
            priority: LOOKUP_PRIORITY,
            selector: RuleSelector::From(net("10.244.7.0/24")),
            action: RuleAction::Lookup(dst),
        };
        let foreign = IpRule {
            priority: 5100,
            selector: RuleSelector::Iif("clex-vpn".into()),
            action: RuleAction::Lookup(5001),
        };
        let stale_route = TableRoute {
            table: dst,
            dest: net("1.0.0.0/8"),
            via: ip("10.244.9.9"),
            dev: "clch-tn".into(),
            src: None,
            onlink: true,
        };
        let mut host = HostRouting {
            rules: plan.rules.clone(),
            routes: BTreeMap::new(),
        };
        host.rules.push(stale_rule);
        host.rules.push(foreign);
        for t in &plan.tables {
            let mut routes: Vec<TableRoute> = plan
                .routes
                .iter()
                .filter(|r| r.table == *t)
                .cloned()
                .collect();
            if *t == dst {
                routes.push(stale_route.clone());
            }
            host.routes.insert(*t, routes);
        }
        let cmds: Vec<String> = diff_routing(&plan, &host)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(
            cmds,
            vec![
                "rule del priority 5301 from 10.244.7.0/24 lookup ".to_string() + &dst.to_string(),
                format!("route del 1.0.0.0/8 table {dst}"),
            ]
        );
    }

    #[test]
    fn route_commands_name_the_table() {
        let plan = node_routing_plan(&input());
        let (_, dst) = container_tables("tn");
        let cmd = plan
            .routes
            .iter()
            .find(|r| r.table == dst)
            .unwrap()
            .replace_args()
            .join(" ");
        assert_eq!(
            cmd,
            format!(
                "route replace 100.64.0.0/10 via 10.244.9.5 dev clch-tn src 10.244.9.2 onlink table {dst}"
            )
        );
    }

    #[test]
    fn client_routes_fail_closed_without_a_router() {
        let v = |c: Vec<Vec<String>>| c.iter().map(|a| a.join(" ")).collect::<Vec<_>>();
        assert_eq!(
            v(client_netns_routes(
                &[net("100.64.0.0/10")],
                Some(ip("10.244.9.5"))
            )),
            vec!["route replace 100.64.0.0/10 via 10.244.9.5"]
        );
        assert_eq!(
            v(client_netns_routes(
                &[net("0.0.0.0/0")],
                Some(ip("10.244.9.5"))
            )),
            vec!["route replace default via 10.244.9.5"]
        );
        assert_eq!(
            v(client_netns_routes(&[net("100.64.0.0/10")], None)),
            vec!["route replace prohibit 100.64.0.0/10"]
        );
        assert_eq!(
            v(client_netns_routes(&[net("0.0.0.0/0")], None)),
            vec!["route replace prohibit default"]
        );
        assert_eq!(
            v(client_netns_routes(
                &[net("192.168.16.0/23"), net("192.168.76.0/24")],
                Some(ip("10.244.9.5"))
            )),
            vec![
                "route replace 192.168.16.0/23 via 10.244.9.5",
                "route replace 192.168.76.0/24 via 10.244.9.5"
            ]
        );
    }

    #[test]
    fn router_routes_reach_each_node_directly_and_lan_hosts_via_the_local_node() {
        let cmds: Vec<String> = router_netns_routes(
            &[
                (ip("192.168.1.3"), ip("10.244.9.3")),
                (ip("192.168.1.2"), ip("10.244.9.2")),
                (ip("192.168.1.2"), ip("10.244.9.2")),
            ],
            &[net("192.168.1.0/24")],
            ip("10.244.9.2"),
        )
        .iter()
        .map(|a| a.join(" "))
        .collect();
        assert_eq!(
            cmds,
            vec![
                "route replace 192.168.1.2/32 via 10.244.9.2",
                "route replace 192.168.1.3/32 via 10.244.9.3",
                "route replace 192.168.1.0/24 via 10.244.9.2",
            ]
        );
    }
}
