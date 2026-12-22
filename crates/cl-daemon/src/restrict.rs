//! Which stacks declared an `allowed` list, and what that means for the proxy
//! and the host firewall.
//!
//! Everything here is derived from replicated state, so every node reaches the
//! same answer: a stack's overlay subnet comes from the IPAM allocations, and
//! the lists from its stored stack file. The proxy side (hostname entries) is
//! [`proxy_policies`], the firewall side (`host:port` entries, resolved to
//! addresses) is [`restrictions`]. Name resolution is the only impure part and
//! lives in [`HostResolver`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use cl_config::{qualify, AllowedHost, AllowedTarget, ClusterConfig, StackFile};
use cl_firewall::restrict::{PortGrant, Restriction};
use cl_net::Allocations;
use cl_proxy::{HostAllow, StackPolicy};
use cl_raft::state::ClusterState;
use cl_sched::run::overlay_name;
use ipnet::Ipv4Net;
use tracing::debug;

/// How long one name gets to resolve. A tick must not stall on a dead
/// resolver, and the previous answer is kept when it times out.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

/// A stack with at least one `allowed` list and an overlay subnet to identify
/// its containers by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictedStack {
    pub stack: String,
    /// The service whose own lists these are. `None` is the stack-level scope:
    /// every container of the stack that has no list of its own.
    pub service: Option<String>,
    /// The stack's overlay subnet.
    pub subnet: Ipv4Net,
    /// What the lists apply to: the whole overlay subnet for the stack scope,
    /// one /32 per instance for a service scope (none until its addresses
    /// are allocated).
    pub clients: Vec<Ipv4Net>,
    /// Every network that declared a list, by name.
    pub networks: BTreeMap<String, Vec<AllowedTarget>>,
    /// Fully qualified hostnames the stack's own services publish through the
    /// proxy, by network. The proxy lets the stack reach these regardless of
    /// its lists.
    pub own_routes: BTreeMap<String, Vec<String>>,
    /// The network the containers live on. The firewall restricts the stack
    /// only when that network declared a list.
    pub overlay_network: String,
    /// The host's address on the stack's bridge, where the node's expose
    /// forwarders answer.
    pub gateway: Option<Ipv4Addr>,
    /// Lower case names from the lists that are another service's exposed
    /// port (`cl_sched::run::exposed_allowed_hosts`): the container resolves
    /// them to `gateway`.
    pub exposed: BTreeSet<String>,
}

impl RestrictedStack {
    fn firewalled(&self) -> Option<&Vec<AllowedTarget>> {
        self.networks.get(&self.overlay_network)
    }
}

/// Every stack that declared an `allowed` list, in stack name order. A stack
/// whose overlay has no subnet yet is skipped: it has no containers either.
///
/// `None` means the answer cannot be trusted: no cluster config replicated yet
/// (a node that just started, before state arrives), a stack file that does not
/// parse, or lists declared but no readable allocations. Callers must keep what
/// they last applied in that case; treating it as "nothing is restricted"
/// would drop the firewall under running containers.
pub fn restricted_stacks(
    cfg: &ClusterConfig,
    state: &ClusterState,
) -> Option<Vec<RestrictedStack>> {
    state.cluster_config.as_ref()?;
    let mut declared = Vec::new();
    for (name, stack) in &state.stacks {
        let file = StackFile::parse_shared(&stack.spec).ok()?;
        let networks: BTreeMap<String, Vec<AllowedTarget>> = file
            .networks
            .iter()
            .filter_map(|(net, def)| Some((net.clone(), def.as_ref()?.allowed.clone()?)))
            .collect();
        let has_service_lists = file.services.values().any(|svc| {
            svc.x_clouduler
                .as_ref()
                .is_some_and(|e| !e.allowed.is_empty())
        });
        if !networks.is_empty() || has_service_lists {
            declared.push((name, file, networks));
        }
    }
    if declared.is_empty() {
        return Some(Vec::new());
    }
    let allocations = Allocations::decode(state.overlay.as_deref())?;
    let mut out = Vec::new();
    for (name, file, networks) in declared {
        let Some(overlay) = file.overlay_network(cfg) else {
            continue;
        };
        let Some(subnet) = allocations.subnet(&overlay_name(name, overlay)) else {
            continue;
        };
        let mut own_routes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for entry in file
            .services
            .values()
            .filter_map(|svc| svc.x_clouduler.as_ref())
            .flat_map(|ext| &ext.proxy)
        {
            let domain = cfg
                .networks
                .get(&entry.network)
                .and_then(|n| n.domain.as_deref());
            own_routes
                .entry(entry.network.clone())
                .or_default()
                .push(qualify(&entry.host, domain));
        }
        let overlay_key = overlay_name(name, overlay);
        let gateway = allocations.gateway(&overlay_key);
        let exposed = cl_sched::run::exposed_allowed_hosts(state, &file);
        // A service's own list replaces the stack's for that network only.
        let own_lists: BTreeMap<&String, &BTreeMap<String, Vec<AllowedTarget>>> = file
            .services
            .iter()
            .filter_map(|(svc, def)| Some((svc, &def.x_clouduler.as_ref()?.allowed)))
            .filter(|(_, lists)| !lists.is_empty())
            .collect();
        // Services first: a container is matched by its own scope before the
        // stack's (see `proxy_policies`, `wan_stacks` and `restrictions`).
        for (svc, lists) in &own_lists {
            let mut merged = networks.clone();
            merged.extend(lists.iter().map(|(n, l)| (n.clone(), l.clone())));
            out.push(RestrictedStack {
                stack: name.clone(),
                service: Some((*svc).clone()),
                subnet,
                clients: allocations
                    .service_ips(&overlay_key, name, svc)
                    .into_iter()
                    .map(|ip| Ipv4Net::new(ip, 32).expect("a /32 is a valid prefix"))
                    .collect(),
                networks: merged,
                own_routes: own_routes.clone(),
                overlay_network: overlay.to_string(),
                gateway,
                exposed: exposed.clone(),
            });
        }
        if !networks.is_empty() {
            out.push(RestrictedStack {
                stack: name.clone(),
                service: None,
                subnet,
                clients: vec![subnet],
                networks,
                own_routes,
                overlay_network: overlay.to_string(),
                gateway,
                exposed,
            });
        }
    }
    Some(out)
}

fn host_string(host: &AllowedHost) -> String {
    match host {
        AllowedHost::Name(n) => n.clone(),
        AllowedHost::Wildcard(s) => format!("*.{s}"),
        AllowedHost::Ip(ip) => ip.to_string(),
    }
}

pub fn proxy_policies(stacks: &[RestrictedStack]) -> Vec<(Ipv4Net, StackPolicy)> {
    let mut out: Vec<(Ipv4Net, StackPolicy)> = stacks
        .iter()
        .flat_map(|s| {
            let networks: HashMap<String, HostAllow> = s
                .networks
                .iter()
                .map(|(net, entries)| {
                    let hosts = entries
                        .iter()
                        .filter(|e| e.ports.is_none())
                        .map(|e| host_string(&e.host));
                    (net.clone(), HostAllow::new(hosts))
                })
                .collect();
            let own_routes = s
                .own_routes
                .iter()
                .map(|(net, hosts)| (net.clone(), HostAllow::new(hosts)))
                .collect();
            let policy = StackPolicy {
                stack: s.stack.clone(),
                networks,
                own_routes,
            };
            s.clients
                .iter()
                .map(|client| (*client, policy.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    // The proxy takes the first subnet holding the peer: a single container's
    // policy must come before the stack-wide one that contains it.
    out.sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix_len()));
    out
}

pub fn names_to_resolve(stacks: &[RestrictedStack]) -> BTreeSet<String> {
    stacks
        .iter()
        .filter_map(RestrictedStack::firewalled)
        .flatten()
        .filter(|e| e.ports.is_some())
        .filter_map(|e| match &e.host {
            AllowedHost::Name(n) => Some(n.clone()),
            _ => None,
        })
        .collect()
}

/// The firewall's view: one [`Restriction`] per stack whose overlay network
/// declared a list. A name with no known address contributes no grant, so an
/// unresolved destination stays closed.
pub fn restrictions(
    stacks: &[RestrictedStack],
    resolved: &BTreeMap<String, Vec<IpAddr>>,
) -> Vec<Restriction> {
    stacks
        .iter()
        .flat_map(|s| {
            let Some(entries) = s.firewalled() else {
                return Vec::new();
            };
            let mut grants = Vec::new();
            for entry in entries {
                let Some(ports) = entry.ports else { continue };
                // The overlay has no IPv6, so only v4 addresses become grants
                // here. A v6 address is reachable from a wan bridge alone,
                // where `wan` grants it.
                let addrs: Vec<Ipv4Addr> = match &entry.host {
                    AllowedHost::Ip(IpAddr::V4(ip)) => vec![*ip],
                    AllowedHost::Ip(IpAddr::V6(_)) | AllowedHost::Wildcard(_) => Vec::new(),
                    AllowedHost::Name(n) => resolved
                        .get(n)
                        .map(|addrs| {
                            addrs
                                .iter()
                                .filter_map(|a| match a {
                                    IpAddr::V4(ip) => Some(*ip),
                                    IpAddr::V6(_) => None,
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                };
                grants.extend(addrs.into_iter().map(|addr| PortGrant {
                    protocol: ports.protocol,
                    addr,
                    ports: ports.range,
                }));
            }
            // A name that is another service's exposed port leads to the
            // node's own forwarder (the container's /etc/hosts says so), on
            // whichever list the entry sits: the port is opened towards the
            // gateway. `input_rules` still only honours ports clouduler
            // itself publishes.
            if let Some(gateway) = s.gateway {
                for entry in s.networks.values().flatten() {
                    let (AllowedHost::Name(n), Some(ports)) = (&entry.host, entry.ports) else {
                        continue;
                    };
                    if s.exposed.contains(&n.to_ascii_lowercase()) {
                        grants.push(PortGrant {
                            protocol: ports.protocol,
                            addr: gateway,
                            ports: ports.range,
                        });
                    }
                }
            }
            s.clients
                .iter()
                .map(|client| Restriction {
                    subnet: *client,
                    stack_subnets: vec![s.subnet],
                    grants: grants.clone(),
                })
                .collect()
        })
        .collect()
}

/// Resolves the hostnames of `host:port` entries, remembering the last good
/// answer so a flaky resolver does not slam the door on a stack every time.
#[derive(Debug, Default)]
pub struct HostResolver {
    cache: BTreeMap<String, Vec<IpAddr>>,
}

impl HostResolver {
    /// Every address of each name, both families. The overlay restrictions
    /// keep only the v4 ones (see [`restrictions`]).
    pub fn resolved(&self) -> &BTreeMap<String, Vec<IpAddr>> {
        &self.cache
    }

    pub async fn refresh(&mut self, names: &BTreeSet<String>) {
        self.cache.retain(|n, _| names.contains(n));
        let lookups = names.iter().map(|name| async move {
            let query = format!("{name}:0");
            let answer =
                tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host(query)).await;
            (name.clone(), answer)
        });
        for (name, answer) in futures::future::join_all(lookups).await {
            match answer {
                Ok(Ok(addrs)) => {
                    let mut ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
                    ips.sort();
                    ips.dedup();
                    self.cache.insert(name, ips);
                }
                Ok(Err(e)) => {
                    debug!(%name, error = %e, "allowed host did not resolve, keeping the last answer")
                }
                Err(_) => debug!(%name, "allowed host lookup timed out, keeping the last answer"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cl_config::{PortRange, Protocol};
    use cl_net::Allocations;

    fn targets(entries: &[&str]) -> Vec<AllowedTarget> {
        entries
            .iter()
            .map(|e| AllowedTarget::parse(e).unwrap())
            .collect()
    }

    fn stack(overlay: &str, lists: &[(&str, &[&str])]) -> RestrictedStack {
        RestrictedStack {
            stack: "blog".into(),
            service: None,
            subnet: "10.244.1.0/24".parse().unwrap(),
            clients: vec!["10.244.1.0/24".parse().unwrap()],
            networks: lists
                .iter()
                .map(|(n, e)| (n.to_string(), targets(e)))
                .collect(),
            own_routes: BTreeMap::new(),
            overlay_network: overlay.into(),
            gateway: Some("10.244.1.1".parse().unwrap()),
            exposed: BTreeSet::new(),
        }
    }

    #[test]
    fn a_service_list_replaces_the_stack_list_for_its_containers_only() {
        const SPEC: &str = "services:\n  web:\n    image: x\n  api:\n    image: x\n    x-clouduler:\n      allowed:\n        tailscale: [b.example.org:22]\nnetworks:\n  tailscale:\n    allowed: [a.example.org]\n";
        let mut state = state_with(&[("blog", SPEC)], &["blog_tailscale"], true);
        let mut alloc = Allocations::decode(state.overlay.as_deref()).unwrap();
        alloc
            .allocate_ip(
                "blog_tailscale",
                &cl_raft::InstanceId::new("blog", "api", 0),
            )
            .unwrap();
        state.overlay = Some(serde_json::to_string(&alloc).unwrap());
        let found = restricted_stacks(&cluster(), &state).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].service.as_deref(), Some("api"));
        assert_eq!(found[0].clients.len(), 1);
        assert_eq!(found[0].clients[0].prefix_len(), 32);
        assert_eq!(found[1].service, None);
        assert_eq!(found[1].clients, vec![found[1].subnet]);

        let policies = proxy_policies(&found);
        assert_eq!(policies[0].0.prefix_len(), 32, "the container comes first");
        assert!(!policies[0].1.networks["tailscale"].permits("a.example.org"));
        assert!(policies[1].1.networks["tailscale"].permits("a.example.org"));
        let r = restrictions(
            &found,
            &BTreeMap::from([("b.example.org".to_string(), vec![ip("1.2.3.4")])]),
        );
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].subnet.prefix_len(), 32);
        assert_eq!(r[0].grants.len(), 1);
        assert!(r[1].grants.is_empty());
    }

    #[test]
    fn a_service_list_alone_restricts_nothing_else() {
        const SPEC: &str = "services:\n  web:\n    image: x\n  api:\n    image: x\n    x-clouduler:\n      allowed:\n        tailscale: []\nnetworks:\n  tailscale: {}\n";
        let state = state_with(&[("blog", SPEC)], &["blog_tailscale"], true);
        let found = restricted_stacks(&cluster(), &state).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].service.as_deref(), Some("api"));
        assert!(found[0].clients.is_empty(), "no address allocated yet");
    }

    /// Authentik's mail: `mail.example.org:587` on the wan list is another
    /// service's exposed port, so the firewalled overlay list (empty) still
    /// gets a grant towards the node's gateway, where the forwarder listens.
    #[test]
    fn an_exposed_port_on_a_wan_list_is_granted_towards_the_gateway() {
        let mut s = stack(
            "tailscale",
            &[
                ("tailscale", &[]),
                ("wan", &["mail.example.org:587", "other.example.org:22"]),
            ],
        );
        s.exposed = BTreeSet::from(["mail.example.org".to_string()]);
        let r = restrictions(&[s], &BTreeMap::new());
        assert_eq!(
            r[0].grants,
            vec![PortGrant {
                protocol: Protocol::Tcp,
                addr: v4("10.244.1.1"),
                ports: PortRange {
                    start: 587,
                    end: 587
                }
            }]
        );
    }

    const CLUSTER: &str = include_str!("../../../examples/cluster.yaml");

    fn cluster() -> ClusterConfig {
        ClusterConfig::parse(CLUSTER).unwrap()
    }

    fn state_with(stacks: &[(&str, &str)], allocate: &[&str], config: bool) -> ClusterState {
        let mut state = ClusterState::default();
        if config {
            state.cluster_config = Some(cl_raft::state::ClusterConfigEntry {
                yaml: CLUSTER.into(),
                generation: 1,
            });
        }
        for (name, spec) in stacks {
            state.stacks.insert(
                name.to_string(),
                serde_json::from_value(serde_json::json!({
                    "name": name, "spec": spec, "revision": 1
                }))
                .unwrap(),
            );
        }
        if !allocate.is_empty() {
            let mut alloc = Allocations::new("10.244.0.0/16".parse().unwrap(), 24);
            for n in allocate {
                alloc.allocate_network(n, &[]).unwrap();
            }
            state.overlay = Some(serde_json::to_string(&alloc).unwrap());
        }
        state
    }

    const RESTRICTED: &str =
        "services:\n  web:\n    image: x\nnetworks:\n  tailscale:\n    allowed: [a.example.org]\n";
    const PLAIN: &str = "services:\n  web:\n    image: x\nnetworks:\n  tailscale: {}\n";

    #[test]
    fn restricted_stacks_finds_the_stack_and_its_subnet() {
        let state = state_with(
            &[("blog", RESTRICTED), ("wiki", PLAIN)],
            &["blog_tailscale", "wiki_tailscale"],
            true,
        );
        let found = restricted_stacks(&cluster(), &state).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].stack, "blog");
        assert_eq!(found[0].overlay_network, "tailscale");
        assert_eq!(found[0].subnet.prefix_len(), 24);
    }

    #[test]
    fn a_stack_without_an_allocation_yet_is_skipped_not_fatal() {
        let state = state_with(
            &[("blog", RESTRICTED), ("x", PLAIN)],
            &["x_tailscale"],
            true,
        );
        assert_eq!(restricted_stacks(&cluster(), &state), Some(vec![]));
    }

    #[test]
    fn nothing_declared_is_a_known_empty_answer_even_without_allocations() {
        let state = state_with(&[("wiki", PLAIN)], &[], true);
        assert_eq!(restricted_stacks(&cluster(), &state), Some(vec![]));
    }

    #[test]
    fn unknown_state_is_never_read_as_nothing_restricted() {
        // No cluster config replicated yet (a node that just booted).
        let booting = state_with(&[("blog", RESTRICTED)], &["blog_tailscale"], false);
        assert_eq!(restricted_stacks(&cluster(), &booting), None);
        // Lists declared but the address book is unreadable.
        let no_book = state_with(&[("blog", RESTRICTED)], &[], true);
        assert_eq!(restricted_stacks(&cluster(), &no_book), None);
        // A stored stack that no longer parses.
        let broken = state_with(
            &[("blog", "services: [not a map"), ("ok", RESTRICTED)],
            &["ok_tailscale"],
            true,
        );
        assert_eq!(restricted_stacks(&cluster(), &broken), None);
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn v4(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn v6_results_never_become_overlay_grants() {
        let s = stack(
            "tailscale",
            &[("tailscale", &["svc.example.org:22", "[2001:db8::1]:443"])],
        );
        let resolved = BTreeMap::from([(
            "svc.example.org".to_string(),
            vec![ip("100.64.0.5"), ip("2001:db8::5")],
        )]);
        let r = restrictions(&[s], &resolved);
        assert_eq!(r[0].grants.len(), 1);
        assert_eq!(r[0].grants[0].addr, v4("100.64.0.5"));
    }

    #[test]
    fn the_proxy_gets_hostname_entries_per_network_and_never_port_entries() {
        let s = stack(
            "tailscale",
            &[
                (
                    "tailscale",
                    &[
                        "cloud.example.org",
                        "svc.example.org:22",
                        "*.apps.example.org",
                    ],
                ),
                ("wan", &["auth.example.org"]),
            ],
        );
        let policies = proxy_policies(&[s]);
        assert_eq!(policies.len(), 1);
        let (subnet, policy) = &policies[0];
        assert_eq!(subnet.to_string(), "10.244.1.0/24");
        assert_eq!(policy.stack, "blog");
        let ts = &policy.networks["tailscale"];
        assert!(ts.permits("cloud.example.org"));
        assert!(ts.permits("x.apps.example.org"));
        assert!(
            !ts.permits("svc.example.org"),
            "a port entry is not a proxy grant"
        );
        assert!(policy.networks["wan"].permits("auth.example.org"));
        assert!(!policy.networks["wan"].permits("cloud.example.org"));
    }

    #[test]
    fn an_empty_list_is_a_policy_that_permits_nothing() {
        let s = stack("tailscale", &[("tailscale", &[])]);
        let policies = proxy_policies(&[s]);
        assert!(!policies[0].1.networks["tailscale"].permits("anything.example.org"));
    }

    #[test]
    fn the_firewall_restricts_only_when_the_overlay_network_declared_a_list() {
        let only_wan = stack("tailscale", &[("wan", &["auth.example.org"])]);
        assert!(restrictions(&[only_wan], &BTreeMap::new()).is_empty());
        let on_overlay = stack("tailscale", &[("tailscale", &["auth.example.org"])]);
        let r = restrictions(&[on_overlay], &BTreeMap::new());
        assert_eq!(r.len(), 1);
        assert!(
            r[0].grants.is_empty(),
            "hostname-only entries grant nothing"
        );
    }

    #[test]
    fn port_entries_become_grants_on_every_resolved_address() {
        let s = stack(
            "tailscale",
            &[(
                "tailscale",
                &[
                    "svc.example.org:22",
                    "10.9.9.9:8000-8100/udp",
                    "gone.example.org:1",
                ],
            )],
        );
        let resolved = BTreeMap::from([(
            "svc.example.org".to_string(),
            vec![ip("100.64.0.5"), ip("100.64.0.6")],
        )]);
        let r = restrictions(&[s], &resolved);
        let mut grants = r[0].grants.clone();
        grants.sort();
        assert_eq!(
            grants,
            vec![
                PortGrant {
                    protocol: Protocol::Tcp,
                    addr: v4("100.64.0.5"),
                    ports: PortRange { start: 22, end: 22 }
                },
                PortGrant {
                    protocol: Protocol::Tcp,
                    addr: v4("100.64.0.6"),
                    ports: PortRange { start: 22, end: 22 }
                },
                PortGrant {
                    protocol: Protocol::Udp,
                    addr: v4("10.9.9.9"),
                    ports: PortRange {
                        start: 8000,
                        end: 8100
                    }
                },
            ]
        );
    }

    #[test]
    fn only_firewalled_port_entry_names_are_resolved() {
        let s = stack(
            "tailscale",
            &[
                (
                    "tailscale",
                    &[
                        "a.example.org:22",
                        "b.example.org",
                        "10.0.0.1:22",
                        "*.c.example.org",
                    ],
                ),
                ("wan", &["d.example.org"]),
            ],
        );
        assert_eq!(
            names_to_resolve(&[s]),
            BTreeSet::from(["a.example.org".to_string()])
        );
    }

    #[tokio::test]
    async fn the_resolver_resolves_literals_and_forgets_unwanted_names() {
        let mut r = HostResolver::default();
        r.refresh(&BTreeSet::from([
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ]))
        .await;
        assert_eq!(r.resolved()["127.0.0.1"], vec![ip("127.0.0.1")]);
        assert!(r.resolved()["localhost"].contains(&ip("127.0.0.1")));
        r.refresh(&BTreeSet::from(["127.0.0.1".to_string()])).await;
        assert!(!r.resolved().contains_key("localhost"));
    }

    #[tokio::test]
    async fn a_failed_lookup_keeps_the_previous_answer() {
        let mut r = HostResolver::default();
        r.cache.insert("nope.invalid".into(), vec![ip("1.2.3.4")]);
        r.refresh(&BTreeSet::from(["nope.invalid".to_string()]))
            .await;
        assert_eq!(r.resolved()["nope.invalid"], vec![ip("1.2.3.4")]);
    }
}
