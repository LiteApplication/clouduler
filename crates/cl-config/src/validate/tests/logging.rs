use super::*;
use crate::cluster::{LogDriver, LogSinkKind, LoggingConfig, SyslogProtocol};

fn with(extra: &str) -> Result<ClusterConfig> {
    ClusterConfig::parse(&format!("{BASE}{extra}"))
}

#[test]
fn logging_section_defaults_and_errors() {
    let cfg = with("").unwrap();
    assert_eq!(cfg.logging, LoggingConfig::default());
    let cfg = with("logging: { driver: local, max_size: 1g, max_file: 5 }\n").unwrap();
    assert_eq!(cfg.logging.driver, LogDriver::Local);
    assert!(with("logging: { max_size: lots }\n").is_err());
    assert!(with("logging: { max_size: 0 }\n").is_err());
    assert!(with("logging: { max_file: 0 }\n").is_err());
    assert!(with("logging: { bogus: 1 }\n").is_err());
    assert!(with("logging: { driver: fluentd }\n").is_err());
}

#[test]
fn ship_sinks_are_validated() {
    let ok = with("logging:\n  ship:\n    type: loki\n    url: https://loki.example.org\n    tenant: t1\n    labels: { env: prod }\n").unwrap();
    assert_eq!(ok.logging.ship.unwrap().kind, LogSinkKind::Loki);
    let ok = with("logging:\n  ship:\n    type: syslog\n    address: logs.example.org:6514\n    protocol: tls\n    facility: local3\n").unwrap();
    let ship = ok.logging.ship.unwrap();
    assert_eq!(ship.protocol, SyslogProtocol::Tls);
    assert_eq!(ship.facility.code(), 19);
    for bad in [
        "type: loki",
        "type: loki\n    url: ftp://x",
        "type: syslog\n    address: nope",
        "type: syslog\n    address: h:514\n    auth_secret: s",
        "type: loki\n    url: http://l\n    labels: { stack: x }",
        "type: loki\n    url: http://l\n    labels: { bad-name: x }",
        "type: loki\n    url: http://l\n    address: h:1",
        "type: loki\n    url: http://l\n    auth_secret: _clouduler_cloudflare_token",
    ] {
        assert!(
            with(&format!("logging:\n  ship:\n    {bad}\n")).is_err(),
            "{bad} should be refused"
        );
    }
}

#[test]
fn logging_round_trips_through_yaml() {
    let cfg = with("logging:\n  ship: { type: syslog, address: 'h:514' }\n").unwrap();
    let again = ClusterConfig::parse(&serde_yaml::to_string(&cfg).unwrap()).unwrap();
    assert_eq!(cfg, again);
}
