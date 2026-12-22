use super::*;
use crate::DnsProviderKind;

#[test]
fn the_dns_server_is_off_by_default_and_checks_its_networks() {
    let cfg = ClusterConfig::parse(BASE).unwrap();
    assert!(!cfg.proxy.dns_server.enabled);
    assert_eq!(cfg.proxy.dns_server.port, 53);

    let on = format!("{BASE}proxy:\n  dns_server: {{ enabled: true, networks: [lan, wan] }}\n");
    let cfg = ClusterConfig::parse(&on).unwrap();
    assert_eq!(cfg.proxy.dns_server.networks, ["lan", "wan"]);

    let unknown = format!("{BASE}proxy:\n  dns_server: {{ networks: [nope] }}\n");
    assert!(ClusterConfig::parse(&unknown).is_err());
    let port = format!("{BASE}proxy:\n  dns_server: {{ port: 0 }}\n");
    assert!(ClusterConfig::parse(&port).is_err());
}

#[test]
fn the_dns_server_upstream_is_a_list_of_resolver_addresses() {
    let cfg = ClusterConfig::parse(BASE).unwrap();
    assert!(cfg.proxy.dns_server.upstream.is_empty());

    let ok =
        format!("{BASE}proxy:\n  dns_server: {{ upstream: [9.9.9.9, '2606:4700:4700::1111'] }}\n");
    let cfg = ClusterConfig::parse(&ok).unwrap();
    assert_eq!(cfg.proxy.dns_server.upstream.len(), 2);

    for (list, needle) in [
        ("[0.0.0.0]", "not a resolver"),
        ("[127.0.0.1]", "not a resolver"),
        ("[224.0.0.1]", "not a resolver"),
        ("[1.1.1.1, 1.1.1.1]", "twice"),
    ] {
        let bad = format!("{BASE}proxy:\n  dns_server: {{ upstream: {list} }}\n");
        let err = ClusterConfig::parse(&bad).unwrap_err().to_string();
        assert!(err.contains("proxy.dns_server.upstream"), "{err}");
        assert!(err.contains(needle), "{err}");
    }
    let name = format!("{BASE}proxy:\n  dns_server: {{ upstream: [dns.google] }}\n");
    assert!(ClusterConfig::parse(&name).is_err());
}

const CF: &str = "cloudflare:\n  zones: [example.com]";

fn with_dns(zones: &str) -> Result<ClusterConfig> {
    parse(&[(CF, &format!("{CF}\ndns:\n  zones:\n{zones}"))])
}

#[test]
fn other_providers_serve_zones_next_to_cloudflare() {
    let cfg = with_dns(
        "    - { name: example.net, provider: desec }\n    - { name: corp.example, provider: rfc2136, server: 'ns1.corp.example:5353', key_name: clouduler, algorithm: hmac-sha512 }\n    - { name: hook.example, provider: webhook, url: 'https://dns.example/hook' }\n",
    )
    .unwrap();
    assert_eq!(
        cfg.dns_zone_names(),
        ["example.com", "example.net", "corp.example", "hook.example"]
    );
    assert_eq!(cfg.dns.unwrap().zones[1].provider, DnsProviderKind::Rfc2136);
}

#[test]
fn a_cluster_can_use_only_non_cloudflare_zones() {
    let only = "dns:\n  zones:\n    - { name: example.com, provider: desec }";
    let cfg = parse(&[(CF, only)]).unwrap();
    assert!(cfg.cloudflare.is_none());
    assert_eq!(cfg.dns_zone_names(), ["example.com"]);

    let acme = format!("{only}\nproxy:\n  enabled: true\n  acme:\n    enabled: true");
    parse(&[(CF, &acme)]).expect("certificates can be issued through any zone");
    let none = "proxy:\n  enabled: true\n  acme:\n    enabled: true";
    let err = parse(&[(CF, none)]).unwrap_err().to_string();
    assert!(err.contains("cloudflare or dns section"), "{err}");
}

#[test]
fn zones_of_every_provider_must_cover_the_network_domains() {
    let err = parse(&[(
        CF,
        "dns:\n  zones:\n    - { name: other.net, provider: desec }",
    )])
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("not covered by any configured dns zone"),
        "{err}"
    );
}

#[test]
fn each_provider_checks_its_own_settings() {
    for (zone, needle) in [
        ("{ name: corp.example, provider: rfc2136, key_name: k }", "dns.zones[0].server"),
        ("{ name: corp.example, provider: rfc2136, server: ns1 }", "dns.zones[0].key_name"),
        ("{ name: corp.example, provider: rfc2136, server: 'tcp://ns1', key_name: k }", "dns.zones[0].server"),
        ("{ name: corp.example, provider: rfc2136, server: ns1, key_name: k, algorithm: hmac-md5 }", "dns.zones[0].algorithm"),
        ("{ name: corp.example, provider: rfc2136, server: ns1, key_name: k, url: 'https://x' }", "dns.zones[0].url"),
        ("{ name: example.net, provider: webhook }", "dns.zones[0].url"),
        ("{ name: example.net, provider: webhook, url: ftp://x }", "dns.zones[0].url"),
        ("{ name: example.net, provider: webhook, url: 'https://x', server: ns1 }", "dns.zones[0].server"),
        ("{ name: example.net, provider: desec, key_name: k }", "dns.zones[0].key_name"),
        ("{ name: example.net, provider: desec, url: nope }", "dns.zones[0].url"),
        ("{ name: 'not a zone', provider: desec }", "dns.zones[0].name"),
        ("{ name: example.com, provider: desec }", "already served"),
    ] {
        let err = with_dns(&format!("    - {zone}\n")).unwrap_err().to_string();
        assert!(err.contains(needle), "{zone}: {err}");
    }
    let dup = with_dns("    - { name: example.net, provider: desec }\n    - { name: Example.NET, provider: desec }\n")
        .unwrap_err()
        .to_string();
    assert!(dup.contains("already served"), "{dup}");
    let empty = parse(&[(CF, &format!("{CF}\ndns:\n  zones: []"))])
        .unwrap_err()
        .to_string();
    assert!(empty.contains("dns.zones"), "{empty}");
}

#[test]
fn an_unknown_provider_or_key_is_a_parse_error() {
    assert!(with_dns("    - { name: example.net, provider: route53 }\n").is_err());
    assert!(with_dns("    - { name: example.net, provider: desec, token: abc }\n").is_err());
}
