//! Lets a node in emergency mode come up before its internal (tailscale) address exists.
//!
//! The internal network is usually tailscale, whose control server (headscale) runs as a
//! stack in this very cluster. After a cold boot with that stack down, tailscale cannot log
//! in, so the internal address never appears, so the rpc listener, the overlay networks and
//! the self-probes that headscale itself needs all fail: the cluster waits on a VPN that
//! waits on the cluster. `clouduler emergency` exists to start headscale alone, so while it
//! is active this task holds the address on the loopback interface as a placeholder, and
//! lets go as soon as a real interface carries it (or emergency mode ends).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use cl_config::ClusterConfig;
use cl_net::vxlan::Overlay;
use cl_raft::ClusterNode;
use tracing::{info, warn};

const CHECK_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Add,
    Remove,
    Nothing,
}

/// What to do with the loopback placeholder. A real holder always wins, and outside
/// emergency mode a missing address is a real fault to leave visible.
fn decide(emergency: bool, on_loopback: bool, elsewhere: bool) -> Action {
    match (elsewhere, emergency, on_loopback) {
        (true, _, true) => Action::Remove,
        (false, true, false) => Action::Add,
        (false, false, true) => Action::Remove,
        _ => Action::Nothing,
    }
}

pub async fn run(node: String, cluster: Arc<ClusterNode>, boot_cfg: ClusterConfig) {
    let netlink = match rtnetlink::new_connection() {
        Ok((connection, handle, _)) => {
            tokio::spawn(connection);
            Overlay::new(handle)
        }
        Err(e) => {
            warn!(error = %e, "no netlink access, the internal address placeholder is disabled");
            return;
        }
    };

    let mut ticker = tokio::time::interval(CHECK_INTERVAL);
    loop {
        ticker.tick().await;
        let state = cluster.snapshot().await;
        let cfg = crate::daemon::live_config(&state, &boot_cfg);
        let Some(IpAddr::V4(ip)) = cfg.node(&node).and_then(|n| cfg.internal_ip(n)) else {
            continue;
        };
        if let Err(e) = reconcile(&netlink, ip, state.in_emergency()).await {
            warn!(error = %e, address = %ip, "could not reconcile the internal address placeholder");
        }
    }
}

async fn reconcile(netlink: &Overlay, ip: Ipv4Addr, emergency: bool) -> cl_net::Result<()> {
    let (on_loopback, elsewhere) = netlink.address_presence(ip).await?;
    match decide(emergency, on_loopback, elsewhere) {
        Action::Add => {
            netlink.add_loopback_address(ip).await?;
            warn!(address = %ip, "the internal address is not up and this node is in emergency mode: holding it on the loopback interface until it appears");
        }
        Action::Remove => {
            netlink.remove_loopback_address(ip).await?;
            info!(address = %ip, "released the loopback placeholder for the internal address");
        }
        Action::Nothing => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emergency_without_the_address_holds_it() {
        assert_eq!(decide(true, false, false), Action::Add);
        assert_eq!(decide(true, true, false), Action::Nothing);
    }

    #[test]
    fn a_real_interface_always_replaces_the_placeholder() {
        assert_eq!(decide(true, true, true), Action::Remove);
        assert_eq!(decide(false, true, true), Action::Remove);
        assert_eq!(decide(true, false, true), Action::Nothing);
    }

    #[test]
    fn outside_emergency_nothing_is_papered_over() {
        assert_eq!(decide(false, false, false), Action::Nothing);
        assert_eq!(decide(false, true, false), Action::Remove);
    }
}
