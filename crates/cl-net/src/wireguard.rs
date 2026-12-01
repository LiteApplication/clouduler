//! WireGuard-kind networks: clouduler brings up the tunnel itself from an
//! imported config, instead of expecting the admin to have set one up out of
//! band the way a plain `Egress` network does.
//!
//! Once the interface named by [`wireguard_iface_name`] is up, it is just a
//! host interface as far as `egress` is concerned: the bridge, kill-switch
//! and docker network machinery in [`crate::egress`] apply unchanged, routing
//! egress-network traffic out this interface exactly like it would out an
//! admin-managed one.
//!
//! `rtnetlink` (already used by `vxlan`) can create a bare `wireguard`-type
//! link, but has no support for the WireGuard generic-netlink family that
//! sets keys and peers. That only exists in `wg`(8), so, consistent with
//! `egress`'s choice to shell out to `iptables` rather than hand-roll it over
//! netlink, key and peer configuration here shells out to `ip` and `wg` too.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use ipnet::IpNet;

use cl_firewall::names::{short_name, IFNAMSIZ_USABLE};

use crate::egress::WIREGUARD_LINK_ALIAS;
use crate::error::{NetError, Result};

pub fn wireguard_iface_name(network: &str) -> String {
    short_name("wg-", network, IFNAMSIZ_USABLE)
}

/// A parsed wg-quick style config: the `[Interface]` section plus one or more
/// `[Peer]` sections. Fields wg-quick itself would apply outside the kernel
/// (`DNS`, `Table`, `PostUp`/`PostDown`, ...) are not modeled: clouduler only
/// needs what `wg setconf` and `ip addr` need.
#[derive(Debug, Clone, PartialEq)]
pub struct WireguardConfig {
    pub private_key: String,
    /// Every `Address` entry, in file order. Providers that hand out dual
    /// stack tunnels list a v4 and a v6 address, either comma-separated or on
    /// repeated lines; at least one is required.
    pub addresses: Vec<IpNet>,
    pub listen_port: Option<u16>,
    pub peers: Vec<WireguardPeer>,
}

impl WireguardConfig {
    /// The first IPv4 tunnel address, which is what v4-only callers use.
    pub fn address_v4(&self) -> Option<IpNet> {
        self.addresses
            .iter()
            .copied()
            .find(|a| matches!(a, IpNet::V4(_)))
    }

    /// The first IPv6 tunnel address; `None` means the tunnel carries no v6.
    pub fn address_v6(&self) -> Option<IpNet> {
        self.addresses
            .iter()
            .copied()
            .find(|a| matches!(a, IpNet::V6(_)))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WireguardPeer {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<IpNet>,
    pub preshared_key: Option<String>,
    pub persistent_keepalive: Option<u16>,
}

/// Parse a wg-quick `.conf`. Needs `PrivateKey` and `Address` on the interface and `PublicKey` per peer.
pub fn parse_wg_quick(text: &str) -> Result<WireguardConfig> {
    let mut private_key = None;
    let mut addresses: Vec<IpNet> = Vec::new();
    let mut listen_port = None;
    let mut peers = Vec::new();
    let mut current: Option<BTreeMap<String, String>> = None;
    let mut in_peer = false;

    let flush_peer = |current: &mut Option<BTreeMap<String, String>>,
                      peers: &mut Vec<WireguardPeer>|
     -> Result<()> {
        let Some(fields) = current.take() else {
            return Ok(());
        };
        let public_key = fields
            .get("publickey")
            .ok_or_else(|| parse_err("a [Peer] section is missing PublicKey"))?
            .clone();
        let allowed_ips = match fields.get("allowedips") {
            Some(raw) => raw
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.parse::<IpNet>()
                        .map_err(|_| parse_err(&format!("invalid AllowedIPs entry {s}")))
                })
                .collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };
        peers.push(WireguardPeer {
            public_key,
            endpoint: fields.get("endpoint").cloned(),
            allowed_ips,
            preshared_key: fields.get("presharedkey").cloned(),
            persistent_keepalive: fields
                .get("persistentkeepalive")
                .and_then(|s| s.parse().ok()),
        });
        Ok(())
    };

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[interface]") {
            flush_peer(&mut current, &mut peers)?;
            in_peer = false;
            current = None;
            continue;
        }
        if line.eq_ignore_ascii_case("[peer]") {
            flush_peer(&mut current, &mut peers)?;
            in_peer = true;
            current = Some(BTreeMap::new());
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(parse_err(&format!("malformed line: {raw_line}")));
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().to_string();

        if in_peer {
            current.get_or_insert_with(BTreeMap::new).insert(key, value);
            continue;
        }
        match key.as_str() {
            "privatekey" => private_key = Some(value),
            // May repeat, and each line may be a comma-separated list.
            "address" => {
                for entry in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    addresses.push(
                        entry
                            .parse::<IpNet>()
                            .map_err(|_| parse_err(&format!("invalid Address {entry}")))?,
                    );
                }
            }
            "listenport" => listen_port = value.parse().ok(),
            // DNS, MTU, Table, PostUp/PostDown and friends: wg-quick-only,
            // clouduler manages routing itself, so these are ignored rather
            // than rejected, such as a config pasted straight from a VPN provider
            // usually carries them.
            _ => {}
        }
    }
    flush_peer(&mut current, &mut peers)?;

    let private_key = private_key.ok_or_else(|| parse_err("missing PrivateKey in [Interface]"))?;
    if addresses.is_empty() {
        return Err(parse_err("missing Address in [Interface]"));
    }
    if peers.is_empty() {
        return Err(parse_err("no [Peer] section found"));
    }

    Ok(WireguardConfig {
        private_key,
        addresses,
        listen_port,
        peers,
    })
}

fn parse_err(msg: &str) -> NetError {
    NetError::Io {
        context: "parsing wireguard config".to_string(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string()),
    }
}

/// The `Address` entries to put on the interface. A v6 address is only
/// installed when the host can filter v6 (`with_v6`): the v6 ingress default
/// deny needs ip6tables, and an addressed interface without it would give
/// tunnel peers an unfiltered v6 path to the host's listeners.
fn addresses_to_install(cfg: &WireguardConfig, with_v6: bool) -> Vec<String> {
    cfg.addresses
        .iter()
        .map(|a| a.to_string())
        .filter(|a| with_v6 || !a.contains(':'))
        .collect()
}

/// Bring up `name` per `cfg`. Idempotent; safe every reconcile tick.
/// `with_v6` says whether v6 addresses may be installed; the caller must have
/// applied the v6 ingress plan before passing `true`.
pub fn ensure_wireguard_interface(name: &str, cfg: &WireguardConfig, with_v6: bool) -> Result<()> {
    let add = Command::new("ip")
        .args(["link", "add", name, "type", "wireguard"])
        .output()
        .map_err(|e| io_err(format!("ip link add {name}"), e))?;
    // Exit code from "already exists" is the normal steady-state case after
    // the first reconcile, not a real failure.
    if !add.status.success() && !String::from_utf8_lossy(&add.stderr).contains("File exists") {
        return Err(cmd_err("ip link add", &add.stderr));
    }

    tag_as_managed(name)?;

    // The key goes to `wg` over a pipe. A file would need a name in a
    // world-writable directory (a symlink target for any local user) and would
    // leave the private key on disk if the daemon died mid-call.
    wg_setconf(name, &wg_setconf_body(cfg))?;

    for addr in addresses_to_install(cfg, with_v6) {
        let family = if addr.contains(':') { "-6" } else { "-4" };
        run_ok(
            "ip",
            &[family, "address", "replace", addr.as_str(), "dev", name],
        )?;
    }
    run_ok("ip", &["link", "set", name, "up"])?;
    Ok(())
}

pub fn teardown_wireguard_interface(name: &str) -> Result<()> {
    let out = Command::new("ip")
        .args(["link", "del", name])
        .output()
        .map_err(|e| io_err(format!("ip link del {name}"), e))?;
    if !out.status.success() && !String::from_utf8_lossy(&out.stderr).contains("Cannot find device")
    {
        return Err(cmd_err("ip link del", &out.stderr));
    }
    Ok(())
}

/// The subset of a wg-quick config that `wg setconf` accepts: `Address`,
/// `DNS`, `MTU`, `Table` and the `PostUp`/`PostDown` family are wg-quick-only
/// and `wg setconf` rejects a file containing them.
fn wg_setconf_body(cfg: &WireguardConfig) -> String {
    let mut out = String::from("[Interface]\n");
    out.push_str(&format!("PrivateKey={}\n", cfg.private_key));
    if let Some(port) = cfg.listen_port {
        out.push_str(&format!("ListenPort={port}\n"));
    }
    for peer in &cfg.peers {
        out.push_str("[Peer]\n");
        out.push_str(&format!("PublicKey={}\n", peer.public_key));
        if let Some(psk) = &peer.preshared_key {
            out.push_str(&format!("PresharedKey={psk}\n"));
        }
        if let Some(endpoint) = &peer.endpoint {
            out.push_str(&format!("Endpoint={endpoint}\n"));
        }
        if !peer.allowed_ips.is_empty() {
            let ips: Vec<String> = peer.allowed_ips.iter().map(|n| n.to_string()).collect();
            out.push_str(&format!("AllowedIPs={}\n", ips.join(",")));
        }
        if let Some(keepalive) = peer.persistent_keepalive {
            out.push_str(&format!("PersistentKeepalive={keepalive}\n"));
        }
    }
    out
}

fn wg_setconf(name: &str, body: &str) -> Result<()> {
    let mut child = Command::new("wg")
        .args(["setconf", name, "/dev/stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io_err(format!("wg setconf {name}"), e))?;
    let write = child
        .stdin
        .take()
        .map(|mut stdin| stdin.write_all(body.as_bytes()));
    let out = child
        .wait_with_output()
        .map_err(|e| io_err(format!("wg setconf {name}"), e))?;
    if let Some(Err(e)) = write {
        return Err(io_err("writing the wireguard config to wg".to_string(), e));
    }
    if out.status.success() {
        Ok(())
    } else {
        Err(cmd_err("wg setconf", &out.stderr))
    }
}

/// Stamp the link so a later sweep can tell a tunnel clouduler made from an
/// operator's own `wg-*` interface. Idempotent, and also tags tunnels created
/// before this existed the first time they are reconciled.
fn tag_as_managed(name: &str) -> Result<()> {
    let current =
        std::fs::read_to_string(format!("/sys/class/net/{name}/ifalias")).unwrap_or_default();
    if current.trim() == WIREGUARD_LINK_ALIAS {
        return Ok(());
    }
    run_ok(
        "ip",
        &["link", "set", "dev", name, "alias", WIREGUARD_LINK_ALIAS],
    )
}

fn run_ok(bin: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| io_err(format!("{bin} {}", args.join(" ")), e))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(cmd_err(bin, &out.stderr))
    }
}

fn cmd_err(context: &str, stderr: &[u8]) -> NetError {
    NetError::Io {
        context: format!("{context}: {}", String::from_utf8_lossy(stderr)),
        source: std::io::Error::other("command exited non-zero"),
    }
}

fn io_err(context: String, source: std::io::Error) -> NetError {
    NetError::Io { context, source }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[Interface]
PrivateKey = cHJpdmF0ZWtleWJhc2U2NGV4YW1wbGU=
Address = 10.6.0.2/32
DNS = 10.6.0.1
ListenPort = 51820

[Peer]
PublicKey = cHVibGlja2V5YmFzZTY0ZXhhbXBsZQ==
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"#;

    #[test]
    fn v6_addresses_are_only_installed_when_v6_is_enabled() {
        let text = SAMPLE.replace(
            "Address = 10.6.0.2/32",
            "Address = 10.6.0.2/32, fd00::2/128",
        );
        let cfg = parse_wg_quick(&text).expect("valid");
        assert_eq!(
            addresses_to_install(&cfg, true),
            ["10.6.0.2/32", "fd00::2/128"]
        );
        assert_eq!(addresses_to_install(&cfg, false), ["10.6.0.2/32"]);
    }

    #[test]
    fn parses_a_wg_quick_config() {
        let cfg = parse_wg_quick(SAMPLE).expect("valid");
        assert_eq!(cfg.private_key, "cHJpdmF0ZWtleWJhc2U2NGV4YW1wbGU=");
        assert_eq!(cfg.addresses.len(), 1);
        assert_eq!(cfg.address_v4().unwrap().to_string(), "10.6.0.2/32");
        assert!(cfg.address_v6().is_none());
        assert_eq!(cfg.listen_port, Some(51820));
        assert_eq!(cfg.peers.len(), 1);
        let peer = &cfg.peers[0];
        assert_eq!(peer.public_key, "cHVibGlja2V5YmFzZTY0ZXhhbXBsZQ==");
        assert_eq!(peer.endpoint.as_deref(), Some("vpn.example.com:51820"));
        assert_eq!(peer.allowed_ips.len(), 2);
        assert_eq!(peer.persistent_keepalive, Some(25));
    }

    #[test]
    fn parses_comma_separated_and_repeated_addresses() {
        let text = SAMPLE.replace(
            "Address = 10.6.0.2/32\n",
            "Address = 10.6.0.2/32, fd00::2/128\nAddress = 10.7.0.2/32\n",
        );
        let cfg = parse_wg_quick(&text).expect("valid");
        assert_eq!(cfg.addresses.len(), 3);
        assert_eq!(cfg.address_v4().unwrap().to_string(), "10.6.0.2/32");
        assert_eq!(cfg.address_v6().unwrap().to_string(), "fd00::2/128");
    }

    #[test]
    fn v6_only_address_has_no_v4() {
        let text = SAMPLE.replace("10.6.0.2/32", "fd00::2/128");
        let cfg = parse_wg_quick(&text).expect("valid");
        assert!(cfg.address_v4().is_none());
        assert!(cfg.address_v6().is_some());
    }

    #[test]
    fn bad_address_entry_is_rejected() {
        let text = SAMPLE.replace("10.6.0.2/32", "10.6.0.2/32, nonsense");
        assert!(parse_wg_quick(&text).is_err());
    }

    #[test]
    fn missing_private_key_is_rejected() {
        let bad = SAMPLE.replace("PrivateKey = cHJpdmF0ZWtleWJhc2U2NGV4YW1wbGU=\n", "");
        let err = parse_wg_quick(&bad).unwrap_err();
        assert!(err.to_string().contains("PrivateKey"));
    }

    #[test]
    fn missing_peer_is_rejected() {
        let bad = SAMPLE.split("[Peer]").next().unwrap();
        let err = parse_wg_quick(bad).unwrap_err();
        assert!(err.to_string().contains("[Peer]"));
    }

    #[test]
    fn peer_missing_public_key_is_rejected() {
        let bad = SAMPLE.replace("PublicKey = cHVibGlja2V5YmFzZTY0ZXhhbXBsZQ==\n", "");
        let err = parse_wg_quick(&bad).unwrap_err();
        assert!(err.to_string().contains("PublicKey"));
    }

    #[test]
    fn setconf_body_omits_wg_quick_only_keys() {
        let cfg = parse_wg_quick(SAMPLE).unwrap();
        let body = wg_setconf_body(&cfg);
        assert!(!body.contains("DNS"));
        assert!(!body.contains("Address"));
        assert!(body.contains("PrivateKey="));
        assert!(body.contains("AllowedIPs=0.0.0.0/0,::/0"));
    }

    #[test]
    fn iface_name_is_deterministic_and_capped() {
        let name = wireguard_iface_name("a-very-long-wireguard-network-name");
        assert!(name.len() <= IFNAMSIZ_USABLE);
        assert!(name.starts_with("wg-"));
        assert_eq!(wireguard_iface_name("vpn"), "wg-vpn");
    }
}
