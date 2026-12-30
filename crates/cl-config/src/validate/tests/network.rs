use super::*;

#[test]
fn cluster_network_must_name_a_private_unmanaged_network() {
    let err = |patch: (&str, &str)| parse(&[patch]).unwrap_err().to_string();
    assert!(err(("home, network: tailscale }", "home }")).contains("cluster.network: is required"));
    assert!(err(("home, network: tailscale }", "home, network: nope }"))
        .contains("no network named nope"));
    assert!(err(("home, network: tailscale }", "home, network: wan }"))
        .contains("must name a private network"));
    let managed = (
        "tailscale: { type: private,",
        "tailscale: { type: private, managed: true,",
    );
    assert!(err(managed).contains("cannot be managed"));
}

#[test]
fn any_private_network_can_be_the_cluster_network() {
    let cfg = parse(&[
        ("home, network: tailscale }", "home, network: lan }"),
        (
            "      tailscale: 10.10.0.2\n",
            "      tailscale: 10.10.0.2\n      lan: 192.168.1.2\n",
        ),
    ])
    .expect("valid");
    assert_eq!(cfg.cluster_network().unwrap().0, "lan");
    assert_eq!(
        cfg.internal_ip(&cfg.nodes["n1"]).unwrap().to_string(),
        "192.168.1.1"
    );
}

#[test]
fn subnetted_networks_need_a_subnet() {
    let err = parse(&[("subnet: 10.10.0.0/24, ", "")]).unwrap_err();
    assert!(err.to_string().contains("private network needs a subnet"));
}

#[test]
fn public_networks_reject_a_subnet() {
    let err = parse(&[(
        "wan:       { type: public,",
        "wan:       { type: public, subnet: 1.0.0.0/8,",
    )])
    .unwrap_err();
    assert!(err.to_string().contains("must not declare a subnet"));
}

#[test]
fn wireguard_network_takes_a_bare_interface_name() {
    let cfg = parse(&[(
        "  wan:       { type: public,   domain: example.com }",
        "  wan:       { type: public,   domain: example.com }\n  vpn:       { type: wireguard }",
    )])
    .expect("valid");
    assert_eq!(cfg.networks["vpn"].kind, NetworkKind::Wireguard);

    let err = parse(&[
        (
            "  wan:       { type: public,   domain: example.com }",
            "  wan:       { type: public,   domain: example.com }\n  vpn:       { type: wireguard }",
        ),
        ("      tailscale: 10.10.0.1", "      tailscale: 10.10.0.1\n      vpn: { ipv4: 1.2.3.4 }"),
    ])
    .unwrap_err();
    assert!(err.to_string().contains("takes a bare host interface name"));
}

#[test]
fn shortcut_is_a_per_link_map_on_networks_with_clients() {
    let cfg = parse(&[(
        "lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com }",
        "lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com, shortcut: { wan: false } }",
    )])
    .expect("valid");
    assert_eq!(cfg.networks["lan"].shortcut.get("wan"), Some(&false));
    let yaml = serde_yaml::to_string(&cfg).unwrap();
    assert_eq!(ClusterConfig::parse(&yaml).unwrap(), cfg);
    // Absent when empty.
    let plain = ClusterConfig::parse(BASE).unwrap();
    assert!(!serde_yaml::to_string(&plain).unwrap().contains("shortcut"));

    let err = parse(&[(
        "lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com }",
        "lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com, shortcut: { nope: false } }",
    )])
    .unwrap_err();
    assert!(err.to_string().contains("no network named nope"), "{err}");

    let err = parse(&[(
        "wan:       { type: public,   domain: example.com }",
        "wan:       { type: public,   domain: example.com, shortcut: { lan: false } }",
    )])
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("only allowed on private and container"),
        "{err}"
    );

    // A container network's router side is a client too, with or without
    // `proxy` (without it the setting has no effect).
    for proxy in [true, false] {
        let ctn = format!(
            "{WAN_ANCHOR}\n  ctn: {{ type: container, subnet: 100.64.0.0/10, shortcut: {{ wan: false }}, container: {{ stack: a, service: b, proxy: {proxy} }} }}"
        );
        let cfg = parse(&[(WAN_ANCHOR, &ctn)]).expect("valid");
        assert_eq!(cfg.networks["ctn"].shortcut.get("wan"), Some(&false));
    }
}

#[test]
fn login_bypass_is_a_setting_of_a_link() {
    use crate::cluster::LoginBypass;
    const LAN: &str =
        "lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com }";
    let with = |rest: &str| {
        let lan = format!(
            "lan:       {{ type: private,  subnet: 192.168.1.0/24, domain: lan.example.com, {rest} }}"
        );
        parse(&[(LAN, lan.as_str())])
    };

    let cfg = with("access: [wan], login_bypass: { wan: { containers: false } }").expect("valid");
    let set = cfg.login_bypass("lan", "wan");
    assert!(!set.containers && !set.others);
    // Unset links, either way round, keep containers in and others out.
    assert_eq!(cfg.login_bypass("wan", "lan"), LoginBypass::default());
    let marked: Vec<_> = cfg.marked_networks().collect();
    assert_eq!(marked, [("lan", 20000..=20999)]);
    let yaml = serde_yaml::to_string(&cfg).unwrap();
    assert_eq!(ClusterConfig::parse(&yaml).unwrap(), cfg);

    let cfg = with("access: [wan], login_bypass: { wan: { others: true } }").expect("valid");
    assert!(cfg.login_bypass("lan", "wan").containers);
    assert!(cfg.marked_networks().next().is_none());

    let err = with("login_bypass: { wan: { others: true } }").unwrap_err();
    assert!(
        err.to_string().contains("is not in networks.lan.access"),
        "{err}"
    );

    let ctn = format!(
        "{WAN_ANCHOR}\n  ctn: {{ type: container, subnet: 100.64.0.0/10, access: [wan], login_bypass: {{ wan: {{ containers: false }} }}, container: {{ stack: a, service: b }} }}"
    );
    let err = parse(&[(WAN_ANCHOR, &ctn)]).unwrap_err();
    assert!(
        err.to_string()
            .contains("no stack runs on a container network"),
        "{err}"
    );
}

/// Two distinct names whose derived value (octet or table id) collides,
/// found by search so the test does not hard-code a hash.
fn colliding_names<K: PartialEq + Ord>(key: impl Fn(&str) -> K) -> (String, String) {
    let mut seen: std::collections::BTreeMap<K, String> = Default::default();
    for i in 0.. {
        let name = format!("net{i}");
        let k = key(&name);
        if let Some(other) = seen.get(&k) {
            return (other.clone(), name);
        }
        seen.insert(k, name);
    }
    unreachable!()
}

#[test]
fn two_egress_networks_may_not_share_a_derived_subnet() {
    let (a, b) = colliding_names(crate::netalloc::subnet_octet);
    let err = with_networks("egress", &[&a, &b]).unwrap_err().to_string();
    assert!(err.contains(&a) && err.contains(&b), "{err}");
    assert!(err.contains("subnet"), "{err}");
}

#[test]
fn two_nat_networks_may_not_share_a_derived_subnet() {
    let (a, b) = colliding_names(crate::netalloc::subnet_octet);
    let err = with_networks("nat", &[&a, &b]).unwrap_err().to_string();
    assert!(err.contains(&a) && err.contains(&b), "{err}");
}

#[test]
fn an_egress_and_a_nat_network_never_collide_on_subnet() {
    let (a, b) = colliding_names(crate::netalloc::subnet_octet);
    let extra = format!("\n  {a}: {{ type: egress }}\n  {b}: {{ type: nat }}");
    parse(&[(
        "  wan:       { type: public,   domain: example.com }",
        &format!("  wan:       {{ type: public,   domain: example.com }}{extra}"),
    )])
    .expect("separate pools");
}

#[test]
fn two_egress_networks_may_not_share_a_routing_table() {
    // Table collisions are far likelier than subnet ones to also be
    // subnet-distinct, so search for names that only collide on the table.
    let mut seen: std::collections::BTreeMap<u32, String> = Default::default();
    let mut pair = None;
    for i in 0.. {
        let name = format!("t{i}");
        let id = crate::netalloc::egress_table_id(&name);
        if let Some(other) = seen.get(&id) {
            if crate::netalloc::subnet_octet(other) != crate::netalloc::subnet_octet(&name) {
                pair = Some((other.clone(), name));
                break;
            }
        } else {
            seen.insert(id, name);
        }
    }
    let (a, b) = pair.unwrap();
    let err = with_networks("wireguard", &[&a, &b])
        .unwrap_err()
        .to_string();
    assert!(err.contains(&a) && err.contains(&b), "{err}");
    assert!(err.contains("routing table"), "{err}");
}

#[test]
fn host_interface_names_are_validated() {
    for bad in ["a/b", "has space", "abcdefghijklmnop", "../x"] {
        let err = parse(&[
            (
                "  wan:       { type: public,   domain: example.com }",
                "  wan:       { type: public,   domain: example.com }\n  vpn: { type: egress }",
            ),
            (
                "      tailscale: 10.10.0.1",
                &format!("      tailscale: 10.10.0.1\n      vpn: \"{bad}\""),
            ),
        ])
        .unwrap_err();
        assert!(
            err.to_string().contains("interface") || err.to_string().contains(bad),
            "{bad}: {err}"
        );
    }
}

#[test]
fn nat_network_takes_no_node_address() {
    let cfg = parse(&[(
        "  wan:       { type: public,   domain: example.com }",
        "  wan:       { type: public,   domain: example.com }\n  home:      { type: nat }",
    )])
    .expect("valid");
    assert_eq!(cfg.networks["home"].kind, NetworkKind::Nat);

    let err = parse(&[
        (
            "  wan:       { type: public,   domain: example.com }",
            "  wan:       { type: public,   domain: example.com }\n  home:      { type: nat }",
        ),
        (
            "      tailscale: 10.10.0.1",
            "      tailscale: 10.10.0.1\n      home: eth0",
        ),
    ])
    .unwrap_err();
    assert!(err.to_string().contains("takes no node address"));
}

#[test]
fn wireguard_interface_open_ports_round_trip_and_stay_bare_when_empty() {
    let cfg = parse(&[
        (
            "  wan:       { type: public,   domain: example.com }",
            "  wan:       { type: public,   domain: example.com }\n  vpn:       { type: wireguard }",
        ),
        (
            "      tailscale: 10.10.0.1",
            "      tailscale: 10.10.0.1\n      vpn: { interface: wg0, open_ports: [{ port: 51413 }, { port: 53, protocol: udp }] }",
        ),
    ])
    .expect("valid");
    let addr = cfg.nodes["n1"].network["vpn"]
        .as_interface_address()
        .expect("interface address");
    assert_eq!(addr.interface, "wg0");
    assert_eq!(addr.open_ports.len(), 2);
    assert!(addr.open_ports.contains(&crate::cluster::OpenPort {
        port: 51413,
        protocol: crate::stack::Protocol::Tcp,
    }));

    // A bare interface (no ports declared) round trips as a plain string.
    let yaml = serde_yaml::to_string(&cfg).unwrap();
    assert!(yaml.contains("wan:") && yaml.contains("203.0.113.5"));
    let n2_addr = cfg.nodes["n2"].network.get("tailscale").unwrap();
    let reserialized = serde_yaml::to_string(n2_addr).unwrap();
    assert_eq!(reserialized.trim(), "10.10.0.2");
}

#[test]
fn open_all_round_trips_defaults_off_and_is_skipped_when_off() {
    let cfg = parse(&[
        (
            "  wan:       { type: public,   domain: example.com }",
            "  wan:       { type: public,   domain: example.com }\n  vpn:       { type: wireguard }",
        ),
        (
            "      tailscale: 10.10.0.1",
            "      tailscale: 10.10.0.1\n      vpn: { interface: wg0, open_all: true }",
        ),
    ])
    .expect("valid");
    let vpn = cfg.nodes["n1"].network["vpn"]
        .as_interface_address()
        .unwrap();
    assert!(vpn.open_all && vpn.open_ports.is_empty());
    assert!(cfg.nodes["n1"].network["vpn"].opens_all_ports());
    let yaml = serde_yaml::to_string(&cfg).unwrap();
    let again = ClusterConfig::parse(&yaml).expect("round trip");
    assert_eq!(
        again.nodes["n1"].network["vpn"],
        cfg.nodes["n1"].network["vpn"]
    );
    assert!(yaml.contains("open_all: true"));
    // Off by default and never written when off: a bare interface stays bare.
    let bare = serde_yaml::to_string(&crate::cluster::NodeAddress::Interface(
        crate::cluster::InterfaceAddress::new("wg0"),
    ))
    .unwrap();
    assert_eq!(bare.trim(), "wg0");
    assert!(!cfg.nodes["n2"].network["tailscale"].opens_all_ports());
    assert!(!yaml.contains("open_all: false"));

    let public: crate::cluster::PublicAddress = serde_yaml::from_str("ipv4: 203.0.113.9").unwrap();
    assert!(!public.open_all);
    assert!(!serde_yaml::to_string(&public).unwrap().contains("open_all"));
    let public: crate::cluster::PublicAddress =
        serde_yaml::from_str("ipv4: 203.0.113.9\nopen_all: true").unwrap();
    assert!(public.open_all);
}

#[test]
fn egress_fallback_round_trips_and_is_rejected_when_it_matches_the_primary() {
    let cfg = parse(&[
        (
            "  wan:       { type: public,   domain: example.com }",
            "  wan:       { type: public,   domain: example.com }\n  vpn:       { type: egress }",
        ),
        (
            "      tailscale: 10.10.0.1",
            "      tailscale: 10.10.0.1\n      vpn: { interface: end0, fallback: { interface: wlan0, health_check_ip: 1.1.1.1 } }",
        ),
    ])
    .expect("valid");
    let addr = cfg.nodes["n1"].network["vpn"]
        .as_interface_address()
        .expect("interface address");
    let fallback = addr.fallback.as_ref().expect("fallback set");
    assert_eq!(fallback.interface, "wlan0");
    assert_eq!(
        fallback.health_check_ip,
        "1.1.1.1".parse::<std::net::IpAddr>().unwrap()
    );

    let yaml = serde_yaml::to_string(&cfg.nodes["n1"].network["vpn"]).unwrap();
    assert!(yaml.contains("fallback"));
    assert!(yaml.contains("wlan0"));

    let err = parse(&[
        (
            "  wan:       { type: public,   domain: example.com }",
            "  wan:       { type: public,   domain: example.com }\n  vpn:       { type: egress }",
        ),
        (
            "      tailscale: 10.10.0.1",
            "      tailscale: 10.10.0.1\n      vpn: { interface: end0, fallback: { interface: end0, health_check_ip: 1.1.1.1 } }",
        ),
    ])
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("different interface than the primary"));
}

#[test]
fn wireguard_network_rejects_a_domain() {
    let err = parse(&[(
        "  wan:       { type: public,   domain: example.com }",
        "  wan:       { type: public,   domain: example.com }\n  vpn:       { type: wireguard, domain: vpn.example.com }",
    )])
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("wireguard network is not addressable"));
}

#[test]
fn network_domain_must_be_covered_by_a_zone() {
    let err = parse(&[("zones: [example.com]", "zones: [other.com]")]).unwrap_err();
    assert!(err
        .to_string()
        .contains("not covered by any configured dns zone"));
}

#[test]
fn publishing_to_dns_is_on_unless_a_private_network_opts_out() {
    let cfg = ClusterConfig::parse(BASE).unwrap();
    assert!(cfg.networks.values().all(|n| n.publish_dns));

    let off = BASE.replace(
        "lan:       { type: private,",
        "lan:       { type: private, publish_dns: false,",
    );
    assert!(!ClusterConfig::parse(&off).unwrap().networks["lan"].publish_dns);

    let bad = BASE.replace(
        "wan:       { type: public,",
        "wan:       { type: public, publish_dns: false,",
    );
    let err = ClusterConfig::parse(&bad).unwrap_err().to_string();
    assert!(err.contains("publish_dns"), "{err}");
}

#[test]
fn private_address_with_open_ports_round_trips_and_gates_the_network() {
    let cfg = parse(&[(
        "      lan: 192.168.1.1",
        "      lan: { ip: 192.168.1.1, open_ports: [{ port: 25 }, { port: 53, protocol: udp }] }",
    )])
    .expect("valid");
    let addr = &cfg.nodes["n1"].network["lan"];
    assert_eq!(addr.as_ip(), Some("192.168.1.1".parse().unwrap()));
    assert_eq!(addr.open_ports().map(|p| p.len()), Some(2));
    assert_eq!(
        cfg.nodes["n1"].ip_on("lan"),
        Some("192.168.1.1".parse().unwrap())
    );

    // Gated once some node lists a port; ungated without any.
    assert!(cfg.port_gated_networks().contains("lan"));
    let plain = ClusterConfig::parse(BASE).expect("base");
    assert!(!plain.port_gated_networks().contains("lan"));

    let yaml = serde_yaml::to_string(&cfg).unwrap();
    let again = ClusterConfig::parse(&yaml).expect("round trip");
    assert_eq!(again.nodes["n1"].network["lan"], *addr);
    // A bare IP stays bare.
    assert!(yaml.contains("192.168.1.1") && !yaml.contains("open_ports: []"));
}

#[test]
fn private_address_ip_is_checked_and_ports_are_not_for_managed() {
    let outside = parse(&[(
        "      lan: 192.168.1.1",
        "      lan: { ip: 10.9.9.9, open_ports: [{ port: 25 }] }",
    )])
    .unwrap_err()
    .to_string();
    assert!(outside.contains("outside the lan subnet"), "{outside}");

    // The cluster network takes ports like any private network, and is gated by them.
    let cluster = parse(&[(
        "      tailscale: 10.10.0.1",
        "      tailscale: { ip: 10.10.0.1, open_ports: [{ port: 25 }] }",
    )])
    .expect("ports on the cluster network");
    assert!(cluster.port_gated_networks().contains("tailscale"));

    let managed = parse(&[
        (
            "lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com }",
            "lan:       { type: private,  subnet: 192.168.1.0/24, domain: lan.example.com, managed: true }",
        ),
        (
            "      lan: 192.168.1.1",
            "      lan: { ip: 192.168.1.1, open_ports: [{ port: 25 }] }",
        ),
    ])
    .unwrap_err()
    .to_string();
    assert!(
        managed.contains("managed network takes a bare IP"),
        "{managed}"
    );
}
