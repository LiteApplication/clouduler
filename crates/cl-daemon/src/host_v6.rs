//! Host-side IPv6 preparation for nat, egress and wireguard bridges, and the
//! small pure helpers the egress wiring uses to decide what to install.
//!
//! Containers get a ULA /64 per bridge and are NATed out (NAT66), so the host
//! has to forward IPv6, and doing that has one trap: with
//! `net.ipv6.conf.all.forwarding=1` the kernel stops processing router
//! advertisements on every interface whose `accept_ra` is 1, so a SLAAC host
//! silently loses its default route. `accept_ra=2` keeps RAs working while
//! forwarding, so it is set on those interfaces first.

use std::path::Path;
use std::sync::Once;

use cl_firewall::iptables::{apply_plan, ChainSpec, Family, IptablesPlan, Jump};
use tracing::{debug, warn};

const CONF_DIR: &str = "/proc/sys/net/ipv6/conf";

/// Present once Clouduler is the one that turned `forwarding` on. It lives on
/// tmpfs, which resets together with the sysctl on reboot, so it never claims
/// a forwarding setting that is no longer ours.
const FORWARDING_MARKER: &str = "/run/clouduler/ipv6-forwarding-enabled";

/// The filter chain that keeps a host Clouduler turned into a v6 forwarder
/// from routing anything but container traffic. Not under `CLDR-FWD-`, so the
/// per-bridge orphan sweep leaves it alone.
pub const FORWARD_GUARD_CHAIN: &str = "CLDR-FWD6-GUARD";

/// Whether v6 may be enabled on bridges at all. Without `ip6tables` there is
/// no NAT66, kill-switch or container input filter, so v6 stays off (fail
/// closed: containers get no v6 address instead of an unfiltered one) and this
/// says so once.
pub fn enabled() -> bool {
    if cl_firewall::iptables::ip6tables_available() {
        return true;
    }
    static WARN: Once = Once::new();
    WARN.call_once(|| {
        warn!("ip6tables is not available on this node, so container networks stay IPv4 only");
    });
    false
}

/// One interface under `/proc/sys/net/ipv6/conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfEntry {
    pub name: String,
    pub accept_ra: u8,
    /// Not a host uplink: a bridge, veth or tunnel, whose RAs must stay ignored.
    pub virtual_link: bool,
}

/// The interfaces to set `accept_ra=2` on: those at 1 that are real uplinks.
/// `lo`, `all` and `default` never are, and neither is anything virtual: a
/// container's router advertisement must not be able to install a host route.
pub fn accept_ra_targets(entries: &[ConfEntry]) -> Vec<String> {
    entries
        .iter()
        .filter(|e| !matches!(e.name.as_str(), "lo" | "all" | "default"))
        .filter(|e| !e.virtual_link && e.accept_ra == 1)
        .map(|e| e.name.clone())
        .collect()
}

/// Whether `name` is a link whose RAs the host must not follow.
fn is_virtual(name: &str) -> bool {
    let sys = Path::new("/sys/class/net").join(name);
    sys.join("bridge").exists()
        || sys.join("tun_flags").exists()
        || name.starts_with("veth")
        || name.starts_with("docker")
        || name.starts_with("br-")
        || name.starts_with("clex-")
        || std::fs::read_to_string(sys.join("ifalias"))
            .is_ok_and(|a| a.trim() == cl_net::egress::WIREGUARD_LINK_ALIAS)
}

fn scan_conf() -> Vec<ConfEntry> {
    let Ok(dir) = std::fs::read_dir(CONF_DIR) else {
        return Vec::new();
    };
    dir.flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let accept_ra = std::fs::read_to_string(entry.path().join("accept_ra"))
                .ok()?
                .trim()
                .parse()
                .ok()?;
            let virtual_link = is_virtual(&name);
            Some(ConfEntry {
                name,
                accept_ra,
                virtual_link,
            })
        })
        .collect()
}

/// Writes a sysctl only when it differs, so the per-tick call is quiet.
fn set(path: &str, value: &str) -> std::io::Result<()> {
    if std::fs::read_to_string(path).is_ok_and(|v| v.trim() == value) {
        return Ok(());
    }
    std::fs::write(path, value)
}

/// Whether the forward guard has to be in place: Clouduler is (or was, this
/// boot) the one turning forwarding on. When forwarding was already on before
/// us the host is a router by someone else's choice and is left alone.
pub fn guard_needed(forwarding_on: bool, marker_present: bool) -> bool {
    marker_present || !forwarding_on
}

/// The guard: accepts what is forwarded to or from one of our container
/// `bridges` and drops every other forwarded packet. Without it, enabling
/// forwarding for NAT66 would make a multi-homed host route v6 between its
/// other interfaces. It is appended to `FORWARD` (not inserted first), so the
/// per-bridge kill-switch chains and docker's own rules, which sit ahead of
/// it, keep their say over container traffic.
pub fn forward_guard_plan(bridges: &[String]) -> IptablesPlan {
    let mut chain = ChainSpec::new("filter", FORWARD_GUARD_CHAIN);
    for bridge in bridges {
        chain.push(&["-i", bridge, "-j", "ACCEPT"]);
        chain.push(&["-o", bridge, "-j", "ACCEPT"]);
    }
    chain.push(&["-j", "DROP"]);
    IptablesPlan {
        family: Family::V6,
        chains: vec![chain],
        jumps: vec![Jump::new(
            "filter",
            &["FORWARD"],
            FORWARD_GUARD_CHAIN,
            false,
        )],
    }
}

/// Prepares the host to forward IPv6, in the order that keeps its own default
/// route: `accept_ra=2` on every uplink at 1, then `forwarding=1`. Idempotent
/// and cheap, so it runs every pass while any v6 bridge is wanted: an
/// interface that appears later is covered too.
///
/// `bridges` are our container bridges that carry v6. When this is the call
/// that turns forwarding from 0 to 1 (or an earlier one did, this boot), the
/// forward guard is installed *before* the sysctl flips, so there is no
/// instant of unguarded forwarding.
pub fn prepare_host(bridges: &[String]) -> std::io::Result<()> {
    for name in accept_ra_targets(&scan_conf()) {
        debug!(iface = %name, "setting accept_ra=2 so the interface keeps its router advertisements while forwarding");
        set(&format!("{CONF_DIR}/{name}/accept_ra"), "2")?;
    }
    let forwarding = format!("{CONF_DIR}/all/forwarding");
    let on = std::fs::read_to_string(&forwarding).is_ok_and(|v| v.trim() == "1");
    if guard_needed(on, Path::new(FORWARDING_MARKER).exists()) {
        apply_plan(&forward_guard_plan(bridges)).map_err(std::io::Error::other)?;
        if !on {
            if let Some(dir) = Path::new(FORWARDING_MARKER).parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(FORWARDING_MARKER, b"")?;
        }
    }
    set(&forwarding, "1")
}

/// Lets one of our bridges carry IPv6 (docker or a netlink-created bridge can
/// leave `disable_ipv6` set) and keeps it from learning routes: a container
/// can send router advertisements, and the host must not follow them.
pub fn enable_on_bridge(bridge: &str) -> std::io::Result<()> {
    set(&format!("{CONF_DIR}/{bridge}/accept_ra"), "0")?;
    set(&format!("{CONF_DIR}/{bridge}/disable_ipv6"), "0")
}

/// The next hop of an interface's v6 default route, from
/// `ip -6 route show default dev <iface>` (`default via fe80::1 dev eth0 proto
/// ra metric 1024 ...`). `None` when there is no default route, or one with no
/// gateway: a bare device route would blackhole instead of reaching the
/// kill-switch, the same reason the v4 side refuses it.
pub fn default_gateway_v6(output: &str) -> Option<String> {
    output
        .lines()
        .filter(|line| line.trim_start().starts_with("default"))
        .find_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let i = parts.iter().position(|p| *p == "via")?;
            parts.get(i + 1).map(|s| (*s).to_string())
        })
}

/// Whether the default route in `ip -6 route show default` output carries the
/// `onlink` flag.
fn default_route_has_onlink(route_show: &str) -> bool {
    route_show
        .lines()
        .filter(|l| l.split_whitespace().next() == Some("default"))
        .any(|l| l.split_whitespace().any(|p| p == "onlink"))
}

/// What the v6 routing of a bridge needs, decided from the network's kind and
/// what the host/tunnel offers. Pure so the choice is testable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePlan {
    /// Install `default [via gw] dev iface` in the bridge's table and its rule.
    /// `onlink` is set when the source route carried the `onlink` flag (its
    /// gateway is outside any connected prefix), which the copy must keep or
    /// the kernel rejects it in a table without a covering connected route.
    Routed { via: Option<String>, onlink: bool },
    /// No v6 route out: no rule, nothing installed; the kill-switch drops.
    Blocked,
}

/// A wireguard tunnel routes by cryptokey and has no next hop, so it is routed
/// exactly when it carries a v6 address. An egress interface needs a default
/// route naming a gateway.
pub fn route_plan(wireguard: bool, tunnel_has_v6: bool, route_show: &str) -> RoutePlan {
    if wireguard {
        return if tunnel_has_v6 {
            RoutePlan::Routed {
                via: None,
                onlink: false,
            }
        } else {
            RoutePlan::Blocked
        };
    }
    match default_gateway_v6(route_show) {
        Some(gw) => RoutePlan::Routed {
            via: Some(gw),
            onlink: default_route_has_onlink(route_show),
        },
        None => RoutePlan::Blocked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, accept_ra: u8, virtual_link: bool) -> ConfEntry {
        ConfEntry {
            name: name.to_string(),
            accept_ra,
            virtual_link,
        }
    }

    #[test]
    fn only_real_uplinks_at_accept_ra_1_are_raised() {
        let entries = [
            entry("lo", 1, false),
            entry("all", 1, false),
            entry("default", 1, false),
            entry("eth0", 1, false),
            entry("eth1", 2, false),
            entry("eth2", 0, false),
            entry("br-abc", 1, true),
            entry("clex-vpn", 1, true),
            entry("veth1", 1, true),
        ];
        assert_eq!(accept_ra_targets(&entries), vec!["eth0".to_string()]);
    }

    #[test]
    fn the_guard_is_only_ours_when_we_turned_forwarding_on() {
        assert!(guard_needed(false, false));
        assert!(guard_needed(true, true));
        assert!(!guard_needed(true, false));
    }

    #[test]
    fn the_guard_accepts_only_container_bridges_and_drops_the_rest() {
        let plan = forward_guard_plan(&["clex-vpn".to_string(), "br-abc".to_string()]);
        assert_eq!(plan.family, Family::V6);
        assert_eq!(
            plan.chain(FORWARD_GUARD_CHAIN).unwrap().rules,
            vec![
                "-i clex-vpn -j ACCEPT",
                "-o clex-vpn -j ACCEPT",
                "-i br-abc -j ACCEPT",
                "-o br-abc -j ACCEPT",
                "-j DROP",
            ]
        );
        // Appended, never inserted first, and out of the orphan sweep's prefix.
        assert!(!plan.jumps[0].first);
        assert_eq!(plan.jumps[0].parents, vec!["FORWARD"]);
        assert!(!FORWARD_GUARD_CHAIN.starts_with(cl_firewall::egress::FWD_CHAIN_PREFIX));
    }

    #[test]
    fn the_gateway_is_the_via_of_a_default_route() {
        let out = "default via fe80::1 dev eth0 proto ra metric 1024 expires 1700sec hoplimit 64 pref medium\n";
        assert_eq!(default_gateway_v6(out).as_deref(), Some("fe80::1"));
    }

    #[test]
    fn a_device_only_or_missing_default_has_no_gateway() {
        assert_eq!(default_gateway_v6(""), None);
        assert_eq!(default_gateway_v6("default dev wg0 metric 1024\n"), None);
        assert_eq!(
            default_gateway_v6("2001:db8::/64 via fe80::1 dev eth0\n"),
            None
        );
    }

    #[test]
    fn wireguard_routes_only_with_a_v6_tunnel_address() {
        assert_eq!(
            route_plan(true, true, ""),
            RoutePlan::Routed {
                via: None,
                onlink: false
            }
        );
        assert_eq!(
            route_plan(true, false, "default via fe80::1 dev x"),
            RoutePlan::Blocked
        );
    }

    #[test]
    fn egress_routes_only_with_a_gateway() {
        assert_eq!(
            route_plan(false, false, "default via fe80::1 dev eth0"),
            RoutePlan::Routed {
                via: Some("fe80::1".to_string()),
                onlink: false
            }
        );
        assert_eq!(route_plan(false, false, ""), RoutePlan::Blocked);
    }

    #[test]
    fn an_onlink_default_keeps_its_flag() {
        assert_eq!(
            route_plan(
                false,
                false,
                "default via 2001:660:3203:40a::1 dev eth0 metric 1024 onlink pref medium\n"
            ),
            RoutePlan::Routed {
                via: Some("2001:660:3203:40a::1".to_string()),
                onlink: true
            }
        );
    }
}
