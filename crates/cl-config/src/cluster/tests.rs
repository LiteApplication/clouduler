use super::*;

#[test]
fn a_trailing_dot_is_stripped_and_used_verbatim() {
    assert_eq!(
        qualify("app.example.net.", Some("cluster.lan")),
        "app.example.net"
    );
}

#[test]
fn a_trailing_dot_wins_over_a_bare_label() {
    assert_eq!(qualify("blog.", Some("cluster.lan")), "blog");
    assert_eq!(qualify("Blog", Some("Cluster.LAN")), "blog.cluster.lan");
    assert_eq!(qualify("App.Example.NET.", None), "app.example.net");
}

#[test]
fn mcp_is_off_unless_a_config_turns_it_on() {
    assert!(!McpConfig::default().enabled);
    assert!(!serde_yaml::from_str::<McpConfig>("{}").unwrap().enabled);
    let on: McpConfig = serde_yaml::from_str("enabled: true").unwrap();
    assert!(on.enabled);
    let round: McpConfig = serde_yaml::from_str(&serde_yaml::to_string(&on).unwrap()).unwrap();
    assert_eq!(round, on);
}

#[test]
fn at_sign_names_the_apex_of_the_domain() {
    assert_eq!(qualify("@", Some("Cluster.lan")), "cluster.lan");
}

#[test]
fn without_a_trailing_dot_a_bare_label_still_gets_the_domain() {
    assert_eq!(qualify("blog", Some("cluster.lan")), "blog.cluster.lan");
}

#[test]
fn a_nodes_proxy_retry_timing_is_optional_and_bounded() {
    let parse = |extra: &str| {
        ClusterConfig::parse(&format!(
            r#"
cluster: {{ name: home, network: internal }}
networks:
  internal: {{ type: private, subnet: 10.10.0.0/24, domain: int.example.com }}
nodes:
  n1:
    id: 3b0f6c4a-3d3f-4a8e-9b8b-2c1e6a2a9f01
    role: manager
    network: {{ internal: 10.10.0.1 }}
{extra}
web: {{ address: cloud, network: internal }}
"#
        ))
    };
    let unset = parse("").unwrap();
    assert_eq!(unset.nodes["n1"].proxy_retry_duration, None);
    assert!(!serde_yaml::to_string(&unset)
        .unwrap()
        .contains("proxy_retry"));

    let set = parse("    proxy_retry_duration: 0s\n    proxy_retry_delay: 1s").unwrap();
    assert_eq!(
        set.nodes["n1"].proxy_retry_duration,
        Some(std::time::Duration::ZERO)
    );
    assert_eq!(
        set.nodes["n1"].proxy_retry_delay,
        Some(std::time::Duration::from_secs(1))
    );

    for bad in [
        "    proxy_retry_duration: 11m",
        "    proxy_retry_delay: 1ms",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}
