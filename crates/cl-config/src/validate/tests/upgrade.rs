use super::*;
use crate::cluster::{deserialize_cluster_config, needs_upgrade, NodeAddress};

/// BASE as a release up to 0.32 wrote it.
fn old() -> String {
    BASE.replace("home, network: tailscale }", "home }")
        .replace("tailscale: { type: private", "tailscale: { type: internal")
}

#[test]
fn an_internal_network_becomes_the_cluster_network() {
    if !crate::legacy_active!("0.33") {
        return;
    }
    let cfg = ClusterConfig::parse(&old()).expect("upgraded");
    assert_eq!(cfg, ClusterConfig::parse(BASE).unwrap());

    let raw = old();
    let body = serde_yaml::Deserializer::from_str(&raw);
    assert_eq!(deserialize_cluster_config(body).unwrap(), cfg);
}

#[test]
fn a_named_cluster_network_is_kept() {
    if !crate::legacy_active!("0.33") {
        return;
    }
    let raw = BASE.replace("lan:       { type: private", "lan:       { type: internal");
    let cfg = ClusterConfig::parse(&raw).expect("upgraded");
    assert_eq!(cfg.cluster.network, "tailscale");
    assert_eq!(cfg.networks["lan"].kind, NetworkKind::Private);
}

#[test]
fn only_the_old_form_needs_an_upgrade() {
    if !crate::legacy_active!("0.33") {
        return;
    }
    assert!(needs_upgrade(&old()));
    assert!(!needs_upgrade(BASE));
}

#[test]
fn selecting_another_cluster_network_moves_cluster_traffic() {
    let now = ClusterConfig::parse(BASE).unwrap();
    let mut next = now.clone();
    assert!(!now.moves_cluster_network(&next));

    next.cluster.network = "lan".into();
    for (i, node) in next.nodes.values_mut().enumerate() {
        let ip = format!("192.168.1.{}", i + 1).parse().unwrap();
        node.network.insert("lan".into(), NodeAddress::Ip(ip));
    }
    assert!(now.moves_cluster_network(&next));

    // A rename keeps every address.
    let mut renamed = now.clone();
    let network = renamed.networks.remove("tailscale").unwrap();
    renamed.networks.insert("mesh".into(), network);
    renamed.cluster.network = "mesh".into();
    for node in renamed.nodes.values_mut() {
        if let Some(addr) = node.network.remove("tailscale") {
            node.network.insert("mesh".into(), addr);
        }
    }
    assert!(!now.moves_cluster_network(&renamed));
}

#[test]
fn two_internal_networks_ask_for_a_choice() {
    if !crate::legacy_active!("0.33") {
        return;
    }
    let raw = old().replace("lan:       { type: private", "lan:       { type: internal");
    let err = ClusterConfig::parse(&raw).unwrap_err().to_string();
    assert!(err.contains("cluster.network"), "{err}");
}

#[test]
fn a_wireguard_network_becomes_an_egress_one() {
    if !crate::legacy_active!("0.35") {
        return;
    }
    let egress = BASE.replace("networks:\n", "networks:\n  vpn:       { type: egress }\n");
    assert_ne!(egress, BASE);
    let old = egress.replace("type: egress", "type: wireguard");
    assert!(needs_upgrade(&old));
    assert_eq!(
        ClusterConfig::parse(&old).expect("upgraded"),
        ClusterConfig::parse(&egress).unwrap()
    );
}
