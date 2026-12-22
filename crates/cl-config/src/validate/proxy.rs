use crate::cluster::{ClusterConfig, DnsConfig, DnsProviderKind, NetworkKind, ProxyAuthConfig};
use crate::error::{ConfigError, Result};
use crate::names::is_within;

impl ClusterConfig {
    pub(super) fn validate_proxy(&self) -> Result<()> {
        if !self.proxy.enabled {
            return Ok(());
        }
        check_dns_server(self)?;
        check_listen_ports(self)?;
        if self.proxy.acme.enabled && self.cloudflare.is_none() && self.dns.is_none() {
            return Err(ConfigError::invalid(
                "proxy.acme.enabled",
                "certificate issuance is DNS-01 only, so it needs a cloudflare or dns section",
            ));
        }
        if let Some(auth) = &self.proxy.auth {
            check_auth(self, auth)?;
        }
        Ok(())
    }

    pub(super) fn validate_cloudflare(&self) -> Result<()> {
        if let Some(cf) = &self.cloudflare {
            if cf.zones.is_empty() {
                return Err(ConfigError::invalid(
                    "cloudflare.zones",
                    "list at least one zone clouduler may write to",
                ));
            }
        }
        if let Some(dns) = &self.dns {
            check_dns_zones(self, dns)?;
        }
        let zones = self.dns_zone_names();
        if zones.is_empty() {
            return Ok(());
        }
        // Every network domain must sit under a zone or its records cannot be written.
        for (name, net) in &self.networks {
            if net.kind == NetworkKind::Container {
                continue;
            }
            if let Some(domain) = &net.domain {
                if !zones.iter().any(|z| is_within(domain, z)) {
                    return Err(ConfigError::invalid(
                        format!("networks.{name}.domain"),
                        format!("{domain} is not covered by any configured dns zone"),
                    ));
                }
            }
        }
        let web = self.web_fqdn();
        if !zones.iter().any(|z| is_within(&web, z)) {
            return Err(ConfigError::invalid(
                "web.address",
                format!("{web} is not covered by any configured dns zone"),
            ));
        }
        Ok(())
    }
}

/// The `dns` section: well formed zones, each with exactly the settings its provider takes.
fn check_dns_zones(cfg: &ClusterConfig, dns: &DnsConfig) -> Result<()> {
    if dns.zones.is_empty() {
        return Err(ConfigError::invalid(
            "dns.zones",
            "list at least one zone, or remove the dns section",
        ));
    }
    let cloudflare: Vec<String> = cfg
        .cloudflare
        .iter()
        .flat_map(|c| c.zones.iter().map(|z| z.to_ascii_lowercase()))
        .collect();
    for (i, zone) in dns.zones.iter().enumerate() {
        let at = format!("dns.zones[{i}]");
        let name = zone.name.to_ascii_lowercase();
        if !is_zone_name(&name) {
            return Err(ConfigError::invalid(
                format!("{at}.name"),
                format!("{} is not a domain name", zone.name),
            ));
        }
        if cloudflare.contains(&name)
            || dns.zones[..i]
                .iter()
                .any(|z| z.name.eq_ignore_ascii_case(&name))
        {
            return Err(ConfigError::invalid(
                format!("{at}.name"),
                format!("{name} is already served by another provider"),
            ));
        }
        let unexpected = |field: &str, set: bool| -> Result<()> {
            if set {
                Err(ConfigError::invalid(
                    format!("{at}.{field}"),
                    format!("{field} does not apply to {}", zone.provider.as_str()),
                ))
            } else {
                Ok(())
            }
        };
        let blank = |v: &Option<String>| v.as_deref().is_none_or(|s| s.trim().is_empty());
        match zone.provider {
            DnsProviderKind::Rfc2136 => {
                let Some(server) = zone.server.as_deref().filter(|s| !s.trim().is_empty()) else {
                    return Err(ConfigError::invalid(
                        format!("{at}.server"),
                        "rfc2136 needs the zone's primary server",
                    ));
                };
                if server.contains("://")
                    || server.contains(char::is_whitespace)
                    || server.contains('/')
                {
                    return Err(ConfigError::invalid(
                        format!("{at}.server"),
                        "use host or host:port, without a scheme",
                    ));
                }
                if blank(&zone.key_name) {
                    return Err(ConfigError::invalid(
                        format!("{at}.key_name"),
                        "rfc2136 needs the TSIG key name",
                    ));
                }
                if let Some(alg) = &zone.algorithm {
                    if !["hmac-sha256", "hmac-sha384", "hmac-sha512"]
                        .contains(&alg.to_ascii_lowercase().as_str())
                    {
                        return Err(ConfigError::invalid(
                            format!("{at}.algorithm"),
                            "use hmac-sha256, hmac-sha384 or hmac-sha512",
                        ));
                    }
                }
                unexpected("url", zone.url.is_some())?;
            }
            DnsProviderKind::Webhook => {
                match zone.url.as_deref() {
                    Some(url) if is_http_url(url) => {}
                    _ => {
                        return Err(ConfigError::invalid(
                            format!("{at}.url"),
                            "webhook needs an http(s) url",
                        ))
                    }
                }
                unexpected("server", zone.server.is_some())?;
                unexpected("key_name", zone.key_name.is_some())?;
                unexpected("algorithm", zone.algorithm.is_some())?;
            }
            DnsProviderKind::Desec => {
                if let Some(url) = &zone.url {
                    if !is_http_url(url) {
                        return Err(ConfigError::invalid(
                            format!("{at}.url"),
                            "use an http(s) url, or leave it out for desec.io",
                        ));
                    }
                }
                unexpected("server", zone.server.is_some())?;
                unexpected("key_name", zone.key_name.is_some())?;
                unexpected("algorithm", zone.algorithm.is_some())?;
            }
        }
    }
    Ok(())
}

fn is_http_url(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://"))
        && !url.contains(char::is_whitespace)
        && url.len() > "https://".len()
}

/// Dotted labels of letters, digits and hyphens.
fn is_zone_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn check_dns_server(cfg: &ClusterConfig) -> Result<()> {
    let dns = &cfg.proxy.dns_server;
    if dns.port == 0 {
        return Err(ConfigError::invalid(
            "proxy.dns_server.port",
            "must not be 0",
        ));
    }
    for (i, ip) in dns.upstream.iter().enumerate() {
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return Err(ConfigError::invalid(
                "proxy.dns_server.upstream",
                format!("{ip} is not a resolver address"),
            ));
        }
        if dns.upstream[..i].contains(ip) {
            return Err(ConfigError::invalid(
                "proxy.dns_server.upstream",
                format!("{ip} is listed twice"),
            ));
        }
    }
    for network in &dns.networks {
        let Some(net) = cfg.networks.get(network) else {
            return Err(ConfigError::invalid(
                "proxy.dns_server.networks",
                format!("no network named {network}"),
            ));
        };
        if !matches!(
            net.kind,
            NetworkKind::Internal
                | NetworkKind::Private
                | NetworkKind::Public
                | NetworkKind::Container
        ) {
            return Err(ConfigError::invalid(
                "proxy.dns_server.networks",
                format!("{network} has no node address to listen on"),
            ));
        }
        if net
            .container
            .as_ref()
            .is_some_and(|c| net.kind == NetworkKind::Container && !c.proxy)
        {
            return Err(ConfigError::invalid(
                "proxy.dns_server.networks",
                format!("{network} has no node address to listen on without proxy: true"),
            ));
        }
    }
    Ok(())
}

fn check_listen_ports(cfg: &ClusterConfig) -> Result<()> {
    let proxy = &cfg.proxy;
    if proxy.http_port == proxy.https_port {
        return Err(ConfigError::invalid(
            "proxy.https_port",
            "must differ from proxy.http_port",
        ));
    }
    // Not fatal on its own: the api holds web.port on the same addresses,
    // so the https listener would fail to bind and the plain one still
    // works. Refusing here says so at `check` time instead.
    if proxy.https_port == cfg.web.port {
        return Err(ConfigError::invalid(
            "proxy.https_port",
            format!("web.port already listens on {}", cfg.web.port),
        ));
    }
    if proxy.http_port == cfg.web.port {
        return Err(ConfigError::invalid(
            "proxy.http_port",
            format!("web.port already listens on {}", cfg.web.port),
        ));
    }
    // Only a clash on this node's loopback, but that is where the proxy
    // sends dashboard traffic, so it would forward to itself.
    for (field, port) in [
        ("proxy.http_port", proxy.http_port),
        ("proxy.https_port", proxy.https_port),
    ] {
        if port == cfg.web.backend_port {
            return Err(ConfigError::invalid(
                field,
                format!("web.backend_port already listens on {port}"),
            ));
        }
    }
    Ok(())
}

fn check_auth(cfg: &ClusterConfig, auth: &ProxyAuthConfig) -> Result<()> {
    check_auth_identity(auth)?;
    check_auth_networks(cfg, auth)?;
    check_auth_remember_ip(cfg, auth)?;
    if auth.cloudflare_proxy
        && !auth.networks.iter().any(|n| {
            cfg.networks
                .get(n)
                .is_some_and(|c| c.kind == NetworkKind::Public)
        })
    {
        return Err(ConfigError::invalid(
            "proxy.auth.cloudflare_proxy",
            "needs at least one public network in proxy.auth.networks",
        ));
    }
    check_auth_ttls_and_accent(auth)
}

fn check_auth_identity(auth: &ProxyAuthConfig) -> Result<()> {
    if !auth.issuer.starts_with("https://") {
        return Err(ConfigError::invalid(
            "proxy.auth.issuer",
            "must be an https url",
        ));
    }
    if auth.client_id.trim().is_empty() {
        return Err(ConfigError::invalid(
            "proxy.auth.client_id",
            "must not be empty",
        ));
    }
    if !auth.scopes.iter().any(|s| s == "openid") {
        return Err(ConfigError::invalid(
            "proxy.auth.scopes",
            "must include openid",
        ));
    }
    if auth.host.trim().is_empty() {
        return Err(ConfigError::invalid("proxy.auth.host", "must not be empty"));
    }
    Ok(())
}

fn check_auth_networks(cfg: &ClusterConfig, auth: &ProxyAuthConfig) -> Result<()> {
    if auth.networks.is_empty() {
        return Err(ConfigError::invalid(
            "proxy.auth.networks",
            "list at least one network that offers the login",
        ));
    }
    let mut portals = std::collections::BTreeSet::new();
    for network in &auth.networks {
        let Some(net) = cfg.networks.get(network) else {
            return Err(ConfigError::invalid(
                "proxy.auth.networks",
                format!("no network named {network}"),
            ));
        };
        if net.is_managed() && cfg.addressed_nodes_on(network).is_empty() {
            return Err(ConfigError::invalid(
                "proxy.auth.networks",
                format!(
                    "{network} is a managed network and no node has an IP address on it; the login page is served from node addresses, so give at least one node an address there or pick another network"
                ),
            ));
        }
        if net.domain.is_none() {
            return Err(ConfigError::invalid(
                "proxy.auth.networks",
                format!("network {network} has no domain, so it cannot serve a login page"),
            ));
        }
        let fqdn = auth.fqdn(cfg, network);
        if fqdn == cfg.web_fqdn() {
            return Err(ConfigError::invalid(
                "proxy.auth.host",
                "must differ from the dashboard hostname",
            ));
        }
        if !portals.insert(fqdn.clone()) {
            return Err(ConfigError::invalid(
                "proxy.auth.networks",
                format!(
                    "{network} and another listed network resolve the login to the same hostname {fqdn}; \
                     use networks with different domains"
                ),
            ));
        }
    }
    Ok(())
}

fn check_auth_remember_ip(cfg: &ClusterConfig, auth: &ProxyAuthConfig) -> Result<()> {
    for network in &auth.remember_ip {
        if !auth.covers(network) {
            return Err(ConfigError::invalid(
                "proxy.auth.remember_ip",
                format!("{network} is not listed in proxy.auth.networks"),
            ));
        }
        if !matches!(
            cfg.networks[network].kind,
            NetworkKind::Internal | NetworkKind::Private | NetworkKind::Public
        ) {
            return Err(ConfigError::invalid(
                "proxy.auth.remember_ip",
                format!("{network} has no clients of its own to recognise by address"),
            ));
        }
    }
    Ok(())
}

fn check_auth_ttls_and_accent(auth: &ProxyAuthConfig) -> Result<()> {
    if auth.remember_ip_ttl.is_zero() {
        return Err(ConfigError::invalid(
            "proxy.auth.remember_ip_ttl",
            "must be greater than zero",
        ));
    }
    if auth.session_ttl.is_zero() {
        return Err(ConfigError::invalid(
            "proxy.auth.session_ttl",
            "must be greater than zero",
        ));
    }
    let accent = auth
        .accent
        .as_deref()
        .map(|a| a.strip_prefix('#').unwrap_or(""));
    if accent
        .is_some_and(|a| !matches!(a.len(), 3 | 6) || !a.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(ConfigError::invalid(
            "proxy.auth.accent",
            "must be a hex colour like #e5603c",
        ));
    }
    Ok(())
}
