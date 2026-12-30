use super::*;

#[test]
fn a_container_network_validates() {
    let cfg = with_container_access(
        "[lan, wan, tailscale]",
        &format!("{CTN_OK}      hosts: [n1]\n      proxy: true\n      open_ports:\n        - {{ port: 2222, target_port: 22 }}\n        - {{ port: 2222, protocol: udp }}\n"),
    )
    .expect("valid");
    let (name, c) = cfg.container_networks().next().unwrap();
    assert_eq!(name, "ctn");
    assert_eq!(c.open_ports[0].effective_target_port(), 22);
    assert_eq!(c.open_ports[1].effective_target_port(), 2222);
    assert_eq!(cfg.container_router_of("ts", "ts"), Some("ctn"));
    assert_eq!(cfg.container_router_of("ts", "other"), None);
    assert_eq!(cfg.access_of("ctn"), ["lan", "wan", "tailscale"]);
    let yaml = serde_yaml::to_string(&cfg).unwrap();
    assert!(yaml.contains("access:"), "{yaml}");
    let again = ClusterConfig::parse(&yaml).unwrap();
    assert_eq!(again, cfg);
}

#[test]
fn reaches_is_reflexive_public_implicit_and_directed() {
    let cfg = with_container_access("[lan]", CTN_OK).unwrap();
    assert!(cfg.reaches("ctn", "ctn"));
    assert!(cfg.reaches("ctn", "lan"));
    assert!(!cfg.reaches("lan", "ctn"));
    // Public targets are implicit, even for a network with no access.
    assert!(cfg.reaches("lan", "wan"));
    assert!(!cfg.reaches("lan", "tailscale"));
    assert!(cfg.access_of("lan").is_empty());
    assert!(cfg.access_of("nope").is_empty());
}

#[test]
fn access_is_checked() {
    let cfg = lan_access("[tailscale, wan]").expect("valid");
    assert!(cfg.reaches("lan", "tailscale"));
    assert!(!cfg.reaches("tailscale", "lan"));
    assert_eq!(cfg.access_of("lan"), ["tailscale", "wan"]);
    assert!(lan_access("[]").is_ok());
    // The cluster network may carry one too.
    assert!(parse(&[(
        TS_LINE,
        "  tailscale: { type: private, subnet: 10.10.0.0/24, domain: int.example.com, access: [lan] }",
    )])
    .is_ok());

    let err = parse(&[(
        WAN_ANCHOR,
        "  wan:       { type: public,   domain: example.com, access: [lan] }",
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("access is only allowed"), "{err}");
    let err = lan_access("[nope]").unwrap_err().to_string();
    assert!(err.contains("no network named nope"), "{err}");
    let err = lan_access("[lan]").unwrap_err().to_string();
    assert!(err.contains("reaches itself"), "{err}");
    let err = lan_access("[tailscale, tailscale]")
        .unwrap_err()
        .to_string();
    assert!(err.contains("more than once"), "{err}");
    let err = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  vpn: {{ type: egress }}"),
    ), (
        LAN_LINE,
        "  lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com, access: [vpn] }",
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("only private, public and container"), "{err}");
}

#[test]
fn a_container_block_is_required_and_exclusive() {
    let err = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  ctn: {{ type: container }}"),
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("needs a container block"), "{err}");
    let err = parse(&[(
        "  lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com }",
        "  lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com, container: { stack: a, service: b } }",
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("must not declare a container block"), "{err}");
}

#[test]
fn a_container_network_needs_a_subnet_may_have_a_domain_and_takes_no_node_address() {
    let err = parse(&[(
        WAN_ANCHOR,
        &format!(
            "{WAN_ANCHOR}\n  ctn: {{ type: container, container: {{ stack: a, service: b }} }}"
        ),
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("needs an IPv4 subnet"), "{err}");
    let cfg = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  ctn: {{ type: container, subnet: 100.64.0.0/10, domain: x.example.com, container: {{ stack: a, service: b }} }}"),
    )])
    .expect("a container network may have a domain");
    assert_eq!(cfg.networks["ctn"].domain.as_deref(), Some("x.example.com"));
    // A second network may not claim the same domain.
    let err = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  ctn: {{ type: container, subnet: 100.64.0.0/10, domain: example.com, container: {{ stack: a, service: b }} }}"),
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("already claimed"), "{err}");
    let err = parse(&[
        (
            WAN_ANCHOR,
            &format!("{WAN_ANCHOR}\n  ctn: {{ type: container, subnet: 100.64.0.0/10, container: {{ stack: a, service: b }} }}"),
        ),
        ("      tailscale: 10.10.0.2\n", "      tailscale: 10.10.0.2\n      ctn: 1.2.3.4\n"),
    ])
    .unwrap_err()
    .to_string();
    assert!(err.contains("takes no node address"), "{err}");
}

#[test]
fn container_hosts_and_access_are_checked() {
    assert!(ctn_err(&format!("{CTN_OK}      hosts: [nope]\n")).contains("no node named nope"));
    assert!(ctn_err(&format!("{CTN_OK}      hosts: [n1, n1]\n")).contains("more than once"));
    let access_err = |access: &str| {
        with_container_access(access, CTN_OK)
            .unwrap_err()
            .to_string()
    };
    assert!(access_err("[nope]").contains("no network named nope"));
    assert!(access_err("[ctn]").contains("reaches itself"));
    let err = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  vpn: {{ type: egress }}\n  ctn: {{ type: container, subnet: 100.64.0.0/10, access: [vpn], container: {{ stack: a, service: b }} }}"),
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("only private, public and container"), "{err}");
}

#[test]
fn container_open_ports_may_not_repeat() {
    let err = ctn_err(&format!(
        "{CTN_OK}      open_ports:\n        - {{ port: 22 }}\n        - {{ port: 22, target_port: 2222 }}\n"
    ));
    assert!(err.contains("22/tcp"), "{err}");
}

#[test]
fn container_router_names_must_not_be_empty() {
    assert!(ctn_err("      stack: \"\"\n      service: ts\n").contains("router stack"));
    assert!(ctn_err("      stack: ts\n      service: \"\"\n").contains("router service"));
}

#[test]
fn container_subnet_may_not_sit_inside_an_overlay_pool() {
    for bad in [
        "10.244.3.0/24",
        "10.244.0.0/16",
        "10.245.1.0/24",
        "10.246.0.0/20",
    ] {
        let err = with_container_at(bad, CTN_OK).unwrap_err().to_string();
        assert!(err.contains("lies inside"), "{bad}: {err}");
    }
    // Containing or merely adjacent ranges are fine.
    for ok in ["0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"] {
        with_container_at(ok, CTN_OK).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
}

#[test]
fn container_subnet_may_sit_inside_a_private_subnet() {
    // n1 is 192.168.1.1 on lan.
    let cfg = with_container_at(
        "192.168.1.100/32",
        "      stack: ts\n      service: ts\n      proxy: true\n",
    )
    .expect("a /32 inside a private /24 is fine");
    assert_eq!(
        cfg.networks["ctn"].subnet,
        Some("192.168.1.100/32".parse().unwrap())
    );
    with_container_at("192.168.1.128/25", CTN_OK).expect("a smaller range is fine");

    let err = |subnet: &str| with_container_at(subnet, CTN_OK).unwrap_err().to_string();
    assert!(err("192.168.1.0/24").contains("same as the subnet of network lan"));
    assert!(err("192.168.1.1/32").contains("contains the address of node n1"));
    assert!(err("192.168.1.0/28").contains("contains the address of node n1"));
    // So does a range holding a node address on the cluster network.
    assert!(err("10.10.0.1/32").contains("contains the address of node n1"));
    // A range free of node addresses is routed like inside any private network.
    with_container_at("10.10.0.128/25", CTN_OK).expect("free of node addresses");
    assert!(err("10.10.0.0/24").contains("same as the subnet of network tailscale"));
}

#[test]
fn the_longest_prefix_decides_which_network_a_client_is_on() {
    let ctn_block = "      stack: ts\n      service: ts\n      proxy: true\n";
    let cfg = with_container_at("192.168.1.100/32", ctn_block).unwrap();
    let who = |ip: &str| cfg.client_network(ip.parse().unwrap());
    assert_eq!(who("192.168.1.100"), Some("ctn"));
    assert_eq!(who("192.168.1.99"), Some("lan"));
    assert_eq!(who("::ffff:192.168.1.100"), Some("ctn"));
    assert_eq!(who("10.10.0.7"), Some("tailscale"));

    // A wider container range does not take over the private network's.
    let cfg = with_container_at("192.168.0.0/16", ctn_block).unwrap();
    assert_eq!(
        cfg.client_network("192.168.1.99".parse().unwrap()),
        Some("lan")
    );
    assert_eq!(
        cfg.client_network("192.168.7.1".parse().unwrap()),
        Some("ctn")
    );

    // Without `proxy` a container network claims no client.
    let cfg = with_container_at("192.168.1.100/32", CTN_OK).unwrap();
    assert_eq!(
        cfg.client_network("192.168.1.100".parse().unwrap()),
        Some("lan")
    );
}

#[test]
fn container_subnet_must_be_ipv4() {
    let err = with_container_at("fd00::/8", CTN_OK)
        .unwrap_err()
        .to_string();
    assert!(err.contains("IPv4 subnet"), "{err}");
}

#[test]
fn container_routing_tables_may_not_collide() {
    // Find two names whose (reply, dst) tables overlap.
    let mut seen: std::collections::BTreeMap<u32, String> = Default::default();
    let mut pair = None;
    'outer: for i in 0.. {
        let name = format!("c{i}");
        let (r, d) = crate::netalloc::container_table_ids(&name);
        for t in [r, d] {
            if let Some(other) = seen.get(&t) {
                if *other != name {
                    pair = Some((other.clone(), name.clone()));
                    break 'outer;
                }
            }
        }
        seen.insert(r, name.clone());
        seen.insert(d, name);
    }
    let (a, b) = pair.unwrap();
    let block = "subnet: 100.64.0.0/10, container: { stack: ts, service: ts }";
    let err = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  {a}: {{ type: container, {block} }}\n  {b}: {{ type: container, {block} }}"),
    )])
    .unwrap_err()
    .to_string();
    assert!(
        err.contains(&a) && err.contains(&b) && err.contains("routing table"),
        "{err}"
    );
}

#[test]
fn container_packet_marks_may_not_collide() {
    let mut seen: std::collections::BTreeMap<u32, String> = Default::default();
    let mut pair = None;
    for i in 0.. {
        let name = format!("m{i}");
        let mark = crate::netalloc::container_mark(&name);
        if let Some(other) = seen.insert(mark, name.clone()) {
            pair = Some((other, name));
            break;
        }
    }
    let (a, b) = pair.unwrap();
    let block = "subnet: 100.64.0.0/10, container: { stack: ts, service: ts }";
    let err = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  {a}: {{ type: container, {block} }}\n  {b}: {{ type: container, {block} }}"),
    )])
    .unwrap_err()
    .to_string();
    // The tables may collide first for some pairs; either refusal is right.
    assert!(
        err.contains(&a)
            && err.contains(&b)
            && (err.contains("packet mark") || err.contains("routing table")),
        "{err}"
    );
}

#[test]
fn a_default_route_container_network_classifies_no_client() {
    let cfg = with_container_at("0.0.0.0/0", CTN_OK).expect("0.0.0.0/0 is allowed");
    for ip in [
        "8.8.8.8",
        "100.64.1.1",
        "10.10.0.7",
        "192.168.1.9",
        "172.20.0.1",
    ] {
        let ip: std::net::IpAddr = ip.parse().unwrap();
        assert!(!cfg.ip_in_network("ctn", ip), "{ip}");
        assert_ne!(cfg.client_network(ip), Some("ctn"), "{ip}");
    }
    assert_eq!(cfg.client_network("8.8.8.8".parse().unwrap()), Some("wan"));
    assert_eq!(
        cfg.client_network("10.10.0.7".parse().unwrap()),
        Some("tailscale")
    );
}

#[test]
fn a_container_network_may_route_several_disjoint_ranges() {
    let cfg = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  ctn: {{ type: container, subnets: [192.168.16.0/23, 192.168.76.0/24, 192.168.76.0/24], container: {{ stack: a, service: b }} }}"),
    )])
    .expect("subnets alone is enough");
    let (_, c) = cfg.container_networks().next().unwrap();
    let nets: Vec<String> = c.subnets.iter().map(|s| s.to_string()).collect();
    assert_eq!(nets, ["192.168.16.0/23", "192.168.76.0/24"]);
    assert!(c.contains(&"192.168.17.9".parse().unwrap()));
    assert!(!c.contains(&"192.168.50.1".parse().unwrap()));
    assert_eq!(c.longest_prefix(), 24);
    let again = ClusterConfig::parse(&serde_yaml::to_string(&cfg).unwrap()).unwrap();
    assert_eq!(again, cfg);

    // `subnet` and `subnets` add up.
    let cfg = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  ctn: {{ type: container, subnet: 100.64.0.0/10, subnets: [192.168.76.0/24], container: {{ stack: a, service: b }} }}"),
    )])
    .unwrap();
    assert_eq!(cfg.container_networks().next().unwrap().1.subnets.len(), 2);
}

#[test]
fn every_routed_range_is_checked_and_subnets_are_container_only() {
    let err = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  ctn: {{ type: container, subnets: [100.64.0.0/10, 10.244.3.0/24], container: {{ stack: a, service: b }} }}"),
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("lies inside"), "{err}");
    let err = parse(&[(
        WAN_ANCHOR,
        &format!("{WAN_ANCHOR}\n  ctn: {{ type: container, subnets: [\"fd00::/8\"], container: {{ stack: a, service: b }} }}"),
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("not an IPv4 subnet"), "{err}");
    let err = parse(&[(
        "  lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com }",
        "  lan:       { type: private,  subnet: 192.168.1.0/24, subnets: [10.9.0.0/16], domain: lan.example.com }",
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("must not declare subnets"), "{err}");
}

#[test]
fn a_container_network_can_resolve_domains_through_its_own_dns_servers() {
    let block = format!(
        "{CTN_OK}      dns:\n        servers: [192.168.102.2, 192.168.76.2]\n        domains: [priv.minet.net, lab.example.org]\n"
    );
    let cfg = with_container(&block).expect("valid");
    let dns = cfg.networks["ctn"]
        .container
        .as_ref()
        .unwrap()
        .dns
        .clone()
        .unwrap();
    assert_eq!(dns.servers.len(), 2);
    assert_eq!(dns.domains, ["priv.minet.net", "lab.example.org"]);
    let yaml = serde_yaml::to_string(&cfg).unwrap();
    assert_eq!(ClusterConfig::parse(&yaml).unwrap(), cfg);
    // Absent when unset.
    let plain = with_container(CTN_OK).unwrap();
    assert!(!serde_yaml::to_string(&plain).unwrap().contains("dns:"));
}

#[test]
fn container_dns_needs_servers_and_plain_domains() {
    let err = |dns: &str| ctn_err(&format!("{CTN_OK}      dns:\n{dns}"));
    let e = err("        servers: []\n        domains: [a.example]\n");
    assert!(e.contains("at least one dns server"), "{e}");
    let e = err("        servers: [10.0.0.1]\n        domains: []\n");
    assert!(e.contains("at least one domain"), "{e}");
    let e = err("        servers: [10.0.0.1, 10.0.0.1]\n        domains: [a.example]\n");
    assert!(e.contains("more than once"), "{e}");
    let e = err("        servers: [10.0.0.1]\n        domains: [\"a.example.\"]\n");
    assert!(e.contains("is not a domain"), "{e}");
    let e = err("        servers: [10.0.0.1]\n        domains: [A.Example]\n");
    assert!(e.contains("is not a domain"), "{e}");
    let e = err("        servers: [10.0.0.1]\n        domains: [a.example, a.example]\n");
    assert!(e.contains("more than once"), "{e}");
}

#[test]
fn a_domain_is_resolved_through_one_container_network_only() {
    let e = parse(&[(
        WAN_ANCHOR,
        &format!(
            "{WAN_ANCHOR}\n  one: {{ type: container, subnet: 100.64.0.0/10, container: {{ stack: a, service: b, dns: {{ servers: [10.0.0.1], domains: [x.example] }} }} }}\n  two: {{ type: container, subnet: 172.30.0.0/16, container: {{ stack: c, service: d, dns: {{ servers: [10.0.0.2], domains: [x.example] }} }} }}"
        ),
    )])
    .unwrap_err()
    .to_string();
    assert!(e.contains("already resolved through network"), "{e}");
}
