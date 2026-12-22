//! Reserved secret names for DNS zones served by a provider other than Cloudflare. One sealed secret per zone (an API
//! token, a TSIG key), stored through raft like the Cloudflare token (`crate::cloudflare`) so every node holding the
//! cluster key can open it and issuance/DNS publishing survive a leader failover.

const DNS_SECRET_PREFIX: &str = "_clouduler_dns_";

pub fn dns_zone_secret_name(zone: &str) -> String {
    format!(
        "{DNS_SECRET_PREFIX}{}",
        zone.trim_end_matches('.').to_ascii_lowercase()
    )
}

pub fn is_reserved_dns_secret(name: &str) -> bool {
    name.starts_with(DNS_SECRET_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zone_maps_to_one_reserved_name() {
        assert_eq!(
            dns_zone_secret_name("Example.NET."),
            "_clouduler_dns_example.net"
        );
        assert!(is_reserved_dns_secret(&dns_zone_secret_name("example.net")));
        assert!(!is_reserved_dns_secret("_clouduler_cloudflare_token"));
        assert!(!is_reserved_dns_secret("dns_example"));
    }
}
