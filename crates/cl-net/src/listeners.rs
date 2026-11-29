//! Which TCP ports a process other than the daemon already listens on.
//!
//! A published port (`x-clouduler.expose`) is bound by the daemon itself, and
//! CLDR-IN lets containers reach it. When some other host process (sshd on 22,
//! say) already holds the port, the daemon's bind fails and opening the port to
//! containers would hand them that process instead. So the firewall only opens
//! ports nobody else listens on.
//!
//! The daemon's own listeners (this stack's published port once bound, the
//! proxy, the web API) are told apart from foreign ones by socket inode: a
//! socket is ours when one of this process's file descriptors points at it.

use std::collections::BTreeSet;
use std::fs;
use std::io;

/// `st` value of a socket in the LISTEN state in /proc/net/tcp{,6}.
const TCP_LISTEN: &str = "0A";

/// `(port, socket inode)` of every LISTEN socket in the text of /proc/net/tcp or /proc/net/tcp6. Lines that do not parse are skipped.
pub fn parse_proc_net_tcp(text: &str) -> Vec<(u16, u64)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let _slot = fields.next()?;
            let local = fields.next()?;
            let _remote = fields.next()?;
            let state = fields.next()?;
            if state != TCP_LISTEN {
                return None;
            }
            // tx_queue:rx_queue, tr:tm->when, retrnsmt, uid, timeout, inode
            let inode = fields.nth(5)?.parse().ok()?;
            let port = u16::from_str_radix(local.rsplit(':').next()?, 16).ok()?;
            Some((port, inode))
        })
        .collect()
}

/// Inodes out of readlink targets like `socket:[12345]`.
pub fn socket_inodes<'a>(targets: impl IntoIterator<Item = &'a str>) -> BTreeSet<u64> {
    targets
        .into_iter()
        .filter_map(|t| t.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok())
        .collect()
}

/// Ports with a LISTEN socket that is not in `own`.
pub fn foreign_ports(listening: &[(u16, u64)], own: &BTreeSet<u64>) -> BTreeSet<u16> {
    listening
        .iter()
        .filter(|(_, inode)| !own.contains(inode))
        .map(|(port, _)| *port)
        .collect()
}

/// Splits `wanted` ports into those that may be opened to containers and those
/// some foreign process already listens on, as `(open, blocked)`.
pub fn split_blocked(
    wanted: impl IntoIterator<Item = u16>,
    foreign: &BTreeSet<u16>,
) -> (Vec<u16>, Vec<u16>) {
    wanted.into_iter().partition(|port| !foreign.contains(port))
}

/// TCP ports a process other than this one listens on. Blocking: reads /proc.
pub fn foreign_tcp_ports() -> io::Result<BTreeSet<u16>> {
    let mut listening = Vec::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        match fs::read_to_string(table) {
            Ok(text) => listening.extend(parse_proc_net_tcp(&text)),
            // No IPv6 on this host.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let targets: Vec<String> = fs::read_dir("/proc/self/fd")?
        .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
        .filter_map(|path| path.to_str().map(str::to_owned))
        .collect();
    let own = socket_inodes(targets.iter().map(String::as_str));
    Ok(foreign_ports(&listening, &own))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 ffff 100 0 0 10 0
   1: 0100007F:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 ffff 100 0 0 10 0
   2: 0100007F:08AE 0100007F:9999 01 00000000:00000000 00:00000000 00000000     0        0 33333 1 ffff 100 0 0 10 0
   garbage
";

    #[test]
    fn only_listen_sockets_are_parsed() {
        assert_eq!(parse_proc_net_tcp(TCP), vec![(22, 11111), (2222, 22222)]);
    }

    #[test]
    fn ipv6_addresses_parse_by_their_last_colon() {
        let text = "header
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44 1 ffff 100 0 0 10 0
";
        assert_eq!(parse_proc_net_tcp(text), vec![(80, 44)]);
    }

    #[test]
    fn inodes_come_from_socket_links_only() {
        let own = socket_inodes(["socket:[22222]", "/dev/null", "pipe:[5]", "socket:[x]"]);
        assert_eq!(own, BTreeSet::from([22222]));
    }

    #[test]
    fn our_own_listener_is_not_foreign() {
        let listening = parse_proc_net_tcp(TCP);
        let own = BTreeSet::from([22222]);
        assert_eq!(foreign_ports(&listening, &own), BTreeSet::from([22]));
    }

    #[test]
    fn blocked_ports_are_held_back_and_the_rest_opened() {
        let foreign = BTreeSet::from([22]);
        let (open, blocked) = split_blocked([22, 2222], &foreign);
        assert_eq!(open, vec![2222]);
        assert_eq!(blocked, vec![22]);
    }
}
