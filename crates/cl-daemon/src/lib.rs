//! Daemon subsystems: the bootstrap loop and every background job it spawns.

// The scheduler future's `Send` proof recurses through `join_all`'s nested
// future types and overruns the default limit of 128.
#![recursion_limit = "256"]

pub mod backup_restore;
pub mod backup_runner;
pub mod backup_secrets;
pub mod client_dns;
pub mod container_net;
pub mod daemon;
pub mod docker_api;
pub mod drive_health;
pub mod drives;
pub mod egress;
pub mod expose;
pub mod gpu;
pub mod host_v6;
pub mod internal_address;
pub mod internal_dns;
pub mod job_runner;
pub mod log_alerts;
pub mod log_ship;
pub mod managed;
pub mod migration;
pub mod netaccess;
pub mod overlay;
pub mod placement;
pub mod proxy;
pub mod published_sockets;
pub mod quorum_stamp;
pub mod relay;
pub mod reset;
pub mod restrict;
pub mod supervisor;
pub mod systemd;
pub mod terraform_runner;
pub mod volume_freeze;
pub mod wan;
