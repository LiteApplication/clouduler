//! The systemd unit init installs for the daemon.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

pub const UNIT_NAME: &str = "clouduler.service";
pub const SOCKET_NAME: &str = "clouduler.socket";
/// Exit status of a daemon that found it was removed from the cluster. The unit
/// must not restart it: it has wiped its key and raft state, so a restart would
/// only fail the same way every five seconds, forever. Same value as
/// `cl_daemon::daemon::REMOVED_EXIT_CODE` (`EX_CONFIG`).
pub const REMOVED_EXIT_CODE: u8 = 78;
pub const UNIT_DIR: &str = "/etc/systemd/system";

/// How many sockets the service may leave with systemd across a restart: one
/// per published port and address family.
const FD_STORE_MAX: u32 = 1024;

/// What the unit needs to know about this node.
pub struct Unit {
    pub binary: PathBuf,
    pub config: PathBuf,
    pub node: String,
    /// The reverse proxy's http and https ports, when it is enabled.
    pub proxy_ports: Option<(u16, u16)>,
    /// Also hold the proxy ports on `[::]`, for a node with a public IPv6.
    pub proxy_v6: bool,
}

impl Unit {
    /// `Wants` rather than `Requires` on docker: a manager with broken docker
    /// still votes and serves the ui, and is where people go to find out why.
    ///
    /// Still runs as root (`User=` unset): docker and the overlay networking
    /// (VXLAN, bridges, veth via rtnetlink) need real root. `Group=` only sets
    /// root's primary group, matching the `clouduler` group the daemon chowns to.
    pub fn render(&self) -> String {
        format!(
            "[Unit]\n\
             Description=Clouduler node daemon\n\
             Documentation=https://github.com/LiteApplication/clouduler\n\
             Wants=network-online.target docker.service\n\
             After=network-online.target docker.service\n\
             \n\
             [Service]\n\
             Type=notify\n\
             NotifyAccess=main\n\
             Group=clouduler\n\
             ExecStart={binary} --config {config} daemon --node {node}\n\
             ExecReload=/bin/kill -HUP $MAINPID\n\
             Restart=always\n\
             RestartSec=5\n\
             RestartPreventExitStatus={removed}\n\
             TimeoutStartSec=300\n\
             TimeoutStopSec=90\n\
             WatchdogSec=120\n\
             KillMode=mixed\n\
             SyslogIdentifier=clouduler\n\
             LimitNOFILE=65536\n\
             FileDescriptorStoreMax={fd_store}\n\
             \n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            binary = self.binary.display(),
            config = self.config.display(),
            node = self.node,
            removed = REMOVED_EXIT_CODE,
            fd_store = FD_STORE_MAX,
        )
    }
}

impl Unit {
    /// The socket unit that owns the proxy ports. systemd keeps them bound
    /// and queues connections while the daemon restarts, so a restart delays
    /// requests instead of refusing them. The daemon adopts the descriptors
    /// (`LISTEN_FDS`), and binds the ports itself when run without this.
    pub fn render_socket(&self) -> Option<String> {
        let (http, https) = self.proxy_ports?;
        let v6 = if self.proxy_v6 {
            format!("ListenStream=[::]:{http}\nListenStream=[::]:{https}\nBindIPv6Only=ipv6-only\n")
        } else {
            String::new()
        };
        Some(format!(
            "[Unit]\n\
             Description=Clouduler reverse proxy sockets\n\
             Documentation=https://github.com/LiteApplication/clouduler\n\
             \n\
             [Socket]\n\
             ListenStream=0.0.0.0:{http}\n\
             ListenStream=0.0.0.0:{https}\n\
             {v6}\
             Backlog=1024\n\
             \n\
             [Install]\n\
             WantedBy=sockets.target\n"
        ))
    }
}

pub fn socket_path() -> PathBuf {
    Path::new(UNIT_DIR).join(SOCKET_NAME)
}

pub fn unit_path() -> PathBuf {
    Path::new(UNIT_DIR).join(UNIT_NAME)
}

pub fn is_available() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// Copy this executable to where the unit will call it from.
///
/// init usually runs from a downloaded binary in a home directory or /tmp,
/// which breaks the unit once cleaned up. Shared with the self-update worker
/// via `cl_update::install`, which swaps via temp file and rename because a
/// running executable cannot be overwritten in place (ETXTBSY).
pub fn install_binary(source: &Path, destination: &Path) -> Result<()> {
    cl_update::install::install_binary(source, destination).with_context(|| {
        format!(
            "installing {} to {}",
            source.display(),
            destination.display()
        )
    })
}

/// Let an already installed unit keep sockets across restarts: a unit written
/// by an older `init` has no `FileDescriptorStoreMax=`, so add it as a drop-in.
/// Takes effect on the running service. Does nothing without a unit of ours.
pub fn ensure_fd_store() -> Result<()> {
    if write_fd_store_dropin(&unit_path())? {
        systemctl(&["daemon-reload"])?;
    }
    Ok(())
}

/// Returns whether anything was written.
fn write_fd_store_dropin(unit: &Path) -> Result<bool> {
    let text = match std::fs::read_to_string(unit) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("reading {}", unit.display())),
    };
    if text.contains("FileDescriptorStoreMax=") {
        return Ok(false);
    }
    let mut dir = unit.as_os_str().to_owned();
    dir.push(".d");
    let path = PathBuf::from(dir).join("50-fdstore.conf");
    let dropin = format!("[Service]\nFileDescriptorStoreMax={FD_STORE_MAX}\n");
    if std::fs::read_to_string(&path).is_ok_and(|old| old == dropin) {
        return Ok(false);
    }
    let dir = path
        .parent()
        .context("drop-in path has no parent directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    std::fs::write(&path, dropin).with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
}

pub fn install(unit: &Unit) -> Result<PathBuf> {
    // The unit has `Group=clouduler` and systemd refuses to start a service
    // whose group does not exist.
    crate::permissions::ensure_group()?;
    let path = unit_path();
    let dir = path.parent().context("unit path has no parent directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    std::fs::write(&path, unit.render()).with_context(|| format!("writing {}", path.display()))?;
    match unit.render_socket() {
        Some(socket) => {
            let socket_path = socket_path();
            std::fs::write(&socket_path, socket)
                .with_context(|| format!("writing {}", socket_path.display()))?;
        }
        // Proxy turned off: a leftover socket would keep holding the ports.
        None => {
            if let Err(e) = std::fs::remove_file(socket_path()) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(error = %e, "could not remove the proxy socket unit");
                }
            }
        }
    }
    systemctl(&["daemon-reload"])?;
    Ok(path)
}

pub fn enable_and_start(unit: &Unit) -> Result<()> {
    if unit.proxy_ports.is_some() {
        // The socket first, so the ports are held before the daemon is up.
        systemctl(&["enable", "--now", SOCKET_NAME])?;
    }
    systemctl(&["enable", "--now", UNIT_NAME])
}

fn systemctl(args: &[&str]) -> Result<()> {
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("running systemctl {}", args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "systemctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn unit() -> Unit {
        Unit {
            binary: PathBuf::from("/usr/local/bin/clouduler"),
            config: PathBuf::from("/etc/clouduler/cluster.yaml"),
            node: "n1".into(),
            proxy_ports: Some((80, 443)),
            proxy_v6: false,
        }
    }

    #[test]
    fn the_proxy_ports_are_held_by_a_socket_unit() {
        let text = unit().render_socket().expect("proxy enabled");
        assert!(text.contains("ListenStream=0.0.0.0:80\n"));
        assert!(text.contains("ListenStream=0.0.0.0:443\n"));
        assert!(text.contains("WantedBy=sockets.target"));
    }

    #[test]
    fn a_node_with_public_ipv6_also_holds_the_ports_on_v6_only() {
        let mut u = unit();
        u.proxy_v6 = true;
        let text = u.render_socket().expect("proxy enabled");
        assert!(text.contains("ListenStream=[::]:80\n"));
        assert!(text.contains("ListenStream=[::]:443\n"));
        assert!(text.contains("BindIPv6Only=ipv6-only\n"));
        assert!(!unit().render_socket().unwrap().contains("[::]"));
    }

    #[test]
    fn no_proxy_means_no_socket_unit() {
        let mut no_proxy = unit();
        no_proxy.proxy_ports = None;
        assert!(no_proxy.render_socket().is_none());
    }

    #[test]
    fn the_unit_starts_the_daemon_with_this_nodes_name_and_config() {
        let text = unit().render();
        assert!(text.contains(
            "ExecStart=/usr/local/bin/clouduler --config /etc/clouduler/cluster.yaml daemon --node n1"
        ));
    }

    #[test]
    fn the_unit_restarts_the_daemon_and_installs_for_boot() {
        let text = unit().render();
        assert!(text.contains("Restart=always"));
        assert!(text.contains("WantedBy=multi-user.target"));
    }

    /// The daemon reports readiness itself, answers SIGHUP as a reload, pings
    /// a watchdog, and only its main process gets the stop signal so that
    /// restic/fuse children can finish before being killed.
    #[test]
    fn the_unit_speaks_the_service_manager_protocol() {
        let text = unit().render();
        assert!(text.contains("Type=notify\n"));
        assert!(text.contains("NotifyAccess=main"));
        assert!(text.contains("ExecReload=/bin/kill -HUP $MAINPID"));
        assert!(text.contains("WatchdogSec="));
        assert!(text.contains("KillMode=mixed"));
    }

    #[test]
    fn an_older_unit_gets_the_fd_store_as_a_drop_in_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("clouduler.service");
        assert!(!write_fd_store_dropin(&path).expect("no unit"));
        std::fs::write(&path, "[Service]\n").expect("write");
        assert!(write_fd_store_dropin(&path).expect("written"));
        assert!(!write_fd_store_dropin(&path).expect("already there"));
        std::fs::write(&path, unit().render()).expect("write");
        std::fs::remove_dir_all(dir.path().join("clouduler.service.d")).expect("remove");
        assert!(!write_fd_store_dropin(&path).expect("unit has it"));
    }

    /// A removed node wipes its key; restarting it would loop forever.
    #[test]
    fn a_removed_node_is_not_restarted() {
        assert!(unit().render().contains("RestartPreventExitStatus=78"));
    }

    #[test]
    fn installing_the_binary_copies_it_and_makes_it_executable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let source = dir.path().join("downloaded");
        std::fs::write(&source, b"#!/bin/true\n").expect("write source");
        let destination = dir.path().join("bin").join("clouduler");

        install_binary(&source, &destination).expect("install");
        assert_eq!(std::fs::read(&destination).expect("read"), b"#!/bin/true\n");
        let mode = std::fs::metadata(&destination)
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
    }

    /// Re-running init against the installed binary must not truncate it by
    /// copying a file onto itself.
    #[test]
    fn installing_a_binary_over_itself_is_a_no_op() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("clouduler");
        std::fs::write(&path, b"contents").expect("write");

        install_binary(&path, &path).expect("install");
        assert_eq!(std::fs::read(&path).expect("read"), b"contents");
    }

    /// A node whose docker is down has to keep voting, so the unit must not
    /// make docker a hard dependency.
    #[test]
    fn docker_is_wanted_but_not_required() {
        let text = unit().render();
        assert!(text.contains("Wants=network-online.target docker.service"));
        assert!(!text.contains("Requires="));
    }

    /// Root still runs the daemon (docker/network operations need real root),
    /// but its group matches what startup chowns cluster files to.
    #[test]
    fn the_daemon_runs_with_the_clouduler_group_but_stays_root() {
        let text = unit().render();
        assert!(text.contains("Group=clouduler"));
        assert!(!text.contains("User="));
    }
}
