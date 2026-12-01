//! The host firewall: every iptables rule clouduler installs.
//!
//! Each feature describes its rules as data first ([`iptables::IptablesPlan`]:
//! chains plus the jumps that hook them in), built by a pure function that is
//! unit tested without root. [`iptables::apply_plan`] is the only thing that
//! touches the kernel, atomically per chain. Interfaces, routes and links are
//! `cl-net`'s business; this crate only knows chains, rules and the names they
//! are derived from.
//!
//! * [`iptables`]: plan types, the `iptables-restore` transaction, jump
//!   placement, chain listing and removal.
//! * [`egress`]: egress kill-switch, overlay source NAT and the `CLDR-IN`
//!   container input filter.
//! * [`restrict`]: per-stack `allowed` lists.
//! * [`netaccess`]: `Network.access` between subnetted networks.
//! * [`managed`]: managed private networks.
//! * [`container_net`]: container-kind networks.
//! * [`wireguard`]: ingress on a WireGuard tunnel.

pub mod container_net;
pub mod egress;
pub mod error;
pub mod iptables;
pub mod managed;
pub mod names;
pub mod netaccess;
pub mod restrict;
pub mod wireguard;

pub use error::{FirewallError, Result};
