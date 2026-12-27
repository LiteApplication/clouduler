//! The listening sockets of published ports, shared with systemd.
//!
//! Every socket bound here is also left in systemd's file descriptor store, so
//! it stays bound across a daemon restart: clients queue instead of being
//! refused, and the next daemon takes the same socket back. Unlike a socket
//! unit this follows ports that appear and disappear while the daemon runs.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, OwnedFd};

use cl_config::Protocol;
use parking_lot::Mutex;
use socket2::{Domain, Socket, Type};

use crate::systemd;

const PREFIX: &str = "pub-";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub port: u16,
    pub protocol: Protocol,
    /// The IPv6-only `[::]` socket, not the `0.0.0.0` one.
    pub v6: bool,
}

impl Key {
    fn name(&self) -> String {
        let protocol = match self.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        let family = if self.v6 { 6 } else { 4 };
        format!("{PREFIX}{protocol}-{family}-{}", self.port)
    }

    fn parse(name: &str) -> Option<Key> {
        let mut parts = name.strip_prefix(PREFIX)?.split('-');
        let protocol = match parts.next()? {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => return None,
        };
        let v6 = match parts.next()? {
            "4" => false,
            "6" => true,
            _ => return None,
        };
        let port = parts.next()?.parse().ok()?;
        Some(Key { port, protocol, v6 })
    }
}

static HELD: Mutex<BTreeMap<Key, OwnedFd>> = Mutex::new(BTreeMap::new());

/// Whether a descriptor systemd passed us is one of these.
pub fn is_published(name: &str) -> bool {
    name.starts_with(PREFIX)
}

/// Take over a socket the previous daemon left behind.
pub fn adopt(name: &str, fd: OwnedFd) {
    match Key::parse(name) {
        Some(key) => {
            HELD.lock().entry(key).or_insert(fd);
        }
        // Nothing here will ever serve it, so systemd must not keep it.
        None => systemd::remove_fd(name),
    }
}

/// A descriptor for the socket of `key`, ready for tokio: the one already held,
/// or a newly bound one.
pub fn open(key: Key) -> std::io::Result<OwnedFd> {
    let mut held = HELD.lock();
    if let Some(fd) = held.get(&key) {
        return fd.try_clone();
    }
    let fd = OwnedFd::from(bind(key)?);
    systemd::store_fd(&key.name(), fd.as_fd());
    let copy = fd.try_clone()?;
    held.insert(key, fd);
    Ok(copy)
}

/// Stop holding `key`, here and in systemd, so the port is free again.
pub fn release(key: Key) {
    if HELD.lock().remove(&key).is_some() {
        systemd::remove_fd(&key.name());
    }
}

/// Release every held socket `keep` rejects.
pub fn release_unless(keep: impl Fn(&Key) -> bool) {
    let unwanted: Vec<Key> = HELD.lock().keys().filter(|k| !keep(k)).copied().collect();
    unwanted.into_iter().for_each(release);
}

fn bind(key: Key) -> std::io::Result<Socket> {
    let domain = if key.v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = match key.protocol {
        Protocol::Tcp => Socket::new(domain, Type::STREAM, Some(socket2::Protocol::TCP))?,
        Protocol::Udp => Socket::new(domain, Type::DGRAM, Some(socket2::Protocol::UDP))?,
    };
    if key.v6 {
        // So it coexists with the `0.0.0.0` one whatever `net.ipv6.bindv6only`
        // says (same as the proxy's).
        socket.set_only_v6(true)?;
    }
    if key.v6 || key.protocol == Protocol::Tcp {
        socket.set_reuse_address(true)?;
    }
    let ip: std::net::IpAddr = if key.v6 {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    };
    socket.bind(&std::net::SocketAddr::new(ip, key.port).into())?;
    if key.protocol == Protocol::Tcp {
        socket.listen(1024)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_identifies_its_socket() {
        for (protocol, v6) in [(Protocol::Tcp, false), (Protocol::Udp, true)] {
            let key = Key {
                port: 25,
                protocol,
                v6,
            };
            assert_eq!(Key::parse(&key.name()), Some(key));
        }
        assert_eq!(Key::parse("clouduler.socket"), None);
    }

    #[test]
    fn a_held_socket_is_reused_until_released() {
        // A port the kernel just called free.
        let port = std::net::TcpListener::bind("0.0.0.0:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        let key = Key {
            port,
            protocol: Protocol::Tcp,
            v6: false,
        };
        let first = std::net::TcpListener::from(open(key).expect("bind"));
        let again = open(key).expect("same socket, not a second bind");
        drop((first, again));
        assert!(std::net::TcpListener::bind(("0.0.0.0", port)).is_err());
        release(key);
        std::net::TcpListener::bind(("0.0.0.0", port)).expect("released");
    }
}
