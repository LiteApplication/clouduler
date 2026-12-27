//! Talking to the service manager: readiness, status, reload and watchdog.
//!
//! Everything here is a no-op when the daemon is not run by systemd (no
//! `NOTIFY_SOCKET`), so a daemon started by hand, in a test, or from a unit
//! still written as `Type=simple` behaves exactly as before.

use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::time::Duration;

use tracing::debug;

/// Send one `sd_notify` datagram. Best effort: a service manager that went
/// away is not a reason to stop serving.
pub fn notify(message: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    if let Err(e) = send(&path, message, &[]) {
        debug!(error = %e, "cannot notify the service manager");
    }
}

fn send(path: &std::ffi::OsStr, message: &str, fds: &[RawFd]) -> std::io::Result<()> {
    use nix::sys::socket::{
        sendmsg, socket, AddressFamily, ControlMessage, MsgFlags, SockFlag, SockType, UnixAddr,
    };
    use std::os::unix::ffi::OsStrExt;

    let addr = match path.as_bytes().strip_prefix(b"@") {
        // A leading `@` is the abstract namespace, written that way because
        // the real name starts with a NUL byte.
        Some(name) => UnixAddr::new_abstract(name)?,
        None => UnixAddr::new(path)?,
    };
    let socket = socket(
        AddressFamily::Unix,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    let rights = [ControlMessage::ScmRights(fds)];
    sendmsg(
        socket.as_raw_fd(),
        &[std::io::IoSlice::new(message.as_bytes())],
        if fds.is_empty() { &[] } else { &rights },
        MsgFlags::empty(),
        Some(&addr),
    )?;
    Ok(())
}

/// A descriptor systemd passed to us, with the name it is filed under: the
/// socket unit's name, or the one given to [`store_fd`].
pub struct Activated {
    pub name: String,
    pub fd: OwnedFd,
}

/// Descriptors systemd holds for us, from `clouduler.socket` or from the fd
/// store, in order.
///
/// The `sd_listen_fds` protocol: `LISTEN_PID` names the process the sockets
/// were meant for, `LISTEN_FDS` how many there are, starting at fd 3, and
/// `LISTEN_FDNAMES` what each is called. Because systemd outlives the service,
/// these stay bound, and keep queueing connections, while the daemon restarts.
/// Empty when not run that way. Taken once: the variables are cleared so
/// children do not see them, and the descriptors are marked close-on-exec.
pub fn take_listen_fds() -> Vec<Activated> {
    use std::os::fd::{FromRawFd, RawFd};

    const FIRST_FD: RawFd = 3;
    let mine = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|pid| pid.parse::<u32>().ok())
        == Some(std::process::id());
    let count = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|n| n.parse::<RawFd>().ok())
        .unwrap_or(0);
    let names = std::env::var("LISTEN_FDNAMES").unwrap_or_default();
    for var in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
        std::env::remove_var(var);
    }
    if !mine || count <= 0 {
        return Vec::new();
    }

    let mut names = names.split(':');
    (FIRST_FD..FIRST_FD + count)
        .map(|fd| {
            // SAFETY: systemd handed us this descriptor and, per the protocol,
            // nothing else in the process owns it.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            crate::supervisor::log_err(
                "cannot set close-on-exec on an activated socket",
                nix::fcntl::fcntl(
                    &fd,
                    nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
                ),
            );
            Activated {
                name: names.next().unwrap_or_default().to_string(),
                fd,
            }
        })
        .collect()
}

/// Leave a copy of `fd` with systemd, to be handed back on the next restart.
/// Ignored by systemd when the unit has no `FileDescriptorStoreMax=`.
pub fn store_fd(name: &str, fd: BorrowedFd<'_>) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let message = format!("FDSTORE=1\nFDNAME={name}");
    if let Err(e) = send(&path, &message, &[fd.as_raw_fd()]) {
        debug!(error = %e, name, "cannot store a socket with the service manager");
    }
}

/// Have systemd close what it holds under `name`, freeing the port.
pub fn remove_fd(name: &str) {
    notify(&format!("FDSTOREREMOVE=1\nFDNAME={name}"));
}

pub fn ready(status: &str) {
    notify(&format!("READY=1\nSTATUS={status}"));
}

pub fn status(status: &str) {
    notify(&format!("STATUS={status}"));
}

pub fn stopping() {
    notify("STOPPING=1\nSTATUS=shutting down");
}

/// Bracket a configuration reload so `systemctl reload` waits for it and
/// reports the unit as reloading rather than active meanwhile.
pub fn reloading() {
    let usec = monotonic_usec();
    notify(&format!(
        "RELOADING=1\nMONOTONIC_USEC={usec}\nSTATUS=reloading"
    ));
}

fn monotonic_usec() -> u128 {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
        .map(|t| t.tv_sec() as u128 * 1_000_000 + t.tv_nsec() as u128 / 1_000)
        .unwrap_or_default()
}

pub fn extend_timeout(by: Duration) {
    notify(&format!("EXTEND_TIMEOUT_USEC={}", by.as_micros()));
}

/// How often to ping, if the unit set `WatchdogSec=`: half the deadline, as
/// `sd_watchdog_enabled(3)` recommends.
pub fn watchdog_interval() -> Option<Duration> {
    interval_from(
        std::env::var("WATCHDOG_USEC").ok().as_deref(),
        std::env::var("WATCHDOG_PID").ok().as_deref(),
        std::process::id(),
    )
}

fn interval_from(usec: Option<&str>, pid: Option<&str>, own_pid: u32) -> Option<Duration> {
    // Set for a specific process; inherited into a child that is not it.
    if let Some(pid) = pid {
        if pid.parse::<u32>().ok()? != own_pid {
            return None;
        }
    }
    let usec: u64 = usec?.parse().ok()?;
    (usec > 0).then(|| Duration::from_micros(usec / 2))
}

/// Pings the watchdog from the runtime itself. Because it runs as an ordinary
/// task, a runtime starved by blocking work (which has wedged this daemon
/// before) stops pinging and systemd restarts it, which is the point.
pub fn spawn_watchdog() -> Option<tokio::task::JoinHandle<()>> {
    let every = watchdog_interval()?;
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(every);
        loop {
            ticker.tick().await;
            notify("WATCHDOG=1");
        }
    }))
}

/// Why the whole machine, not just this service, is going down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostShutdown {
    Reboot,
    PowerOff,
    Halt,
    Kexec,
    /// systemd says it is stopping, without saying how.
    Unknown,
}

impl std::fmt::Display for HostShutdown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Reboot => "reboot",
            Self::PowerOff => "power off",
            Self::Halt => "halt",
            Self::Kexec => "kexec reboot",
            Self::Unknown => "shutdown",
        })
    }
}

/// Whether this stop is part of the host going down (a reboot or shutdown)
/// rather than `systemctl stop|restart clouduler`, which leaves the machine
/// and its disks up. Asks the service manager: a reboot or shutdown is a
/// queued job on `reboot.target` and friends. `None` when not under systemd
/// or when it cannot be told, which is treated as an ordinary stop.
pub async fn host_shutdown() -> Option<HostShutdown> {
    let run = |args: &'static [&'static str]| async move {
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::process::Command::new("systemctl")
                .args(args)
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .ok()?
        .ok()?;
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    if let Some(jobs) = run(&["list-jobs", "--no-legend", "--no-pager"]).await {
        if let Some(kind) = shutdown_in_jobs(&jobs) {
            return Some(kind);
        }
    }
    let state = run(&["is-system-running"]).await?;
    (state.trim() == "stopping").then_some(HostShutdown::Unknown)
}

/// The shutdown a `systemctl list-jobs` listing shows, if any. Lines look
/// like `123 reboot.target start waiting`.
fn shutdown_in_jobs(listing: &str) -> Option<HostShutdown> {
    listing.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let unit = fields.nth(1)?;
        let kind = fields.next()?;
        if kind != "start" {
            return None;
        }
        match unit {
            "reboot.target" | "soft-reboot.target" | "systemd-reboot.service" => {
                Some(HostShutdown::Reboot)
            }
            "poweroff.target" | "systemd-poweroff.service" => Some(HostShutdown::PowerOff),
            "halt.target" | "systemd-halt.service" => Some(HostShutdown::Halt),
            "kexec.target" | "systemd-kexec.service" => Some(HostShutdown::Kexec),
            _ => None,
        }
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Stop,
    Reload,
}

/// SIGTERM (`systemctl stop`, `restart`) and SIGINT stop the daemon cleanly;
/// SIGHUP (`systemctl reload`) reloads it.
pub struct Signals {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
}

impl Signals {
    /// Install the handlers. Done at the very start of the daemon, so a stop
    /// arriving while it is still starting is queued instead of killing it
    /// with the drive mounts half set up.
    pub fn install() -> std::io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Self {
            term: signal(SignalKind::terminate())?,
            int: signal(SignalKind::interrupt())?,
            hup: signal(SignalKind::hangup())?,
        })
    }

    pub async fn next(&mut self) -> Request {
        tokio::select! {
            _ = self.term.recv() => Request::Stop,
            _ = self.int.recv() => Request::Stop,
            _ = self.hup.recv() => Request::Reload,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_watchdog_pings_at_half_the_deadline() {
        assert_eq!(
            interval_from(Some("60000000"), None, 1),
            Some(Duration::from_secs(30))
        );
    }

    #[test]
    fn no_watchdog_when_unset_or_zero() {
        assert_eq!(interval_from(None, None, 1), None);
        assert_eq!(interval_from(Some("0"), None, 1), None);
        assert_eq!(interval_from(Some("garbage"), None, 1), None);
    }

    #[test]
    fn a_watchdog_meant_for_another_process_is_ignored() {
        assert_eq!(interval_from(Some("60000000"), Some("42"), 7), None);
        assert!(interval_from(Some("60000000"), Some("7"), 7).is_some());
    }

    #[test]
    fn a_queued_reboot_or_shutdown_job_is_recognised() {
        let jobs = "  1 graphical.target start waiting\n 42 reboot.target start waiting\n 43 clouduler.service stop running\n";
        assert_eq!(shutdown_in_jobs(jobs), Some(HostShutdown::Reboot));
        assert_eq!(
            shutdown_in_jobs("7 poweroff.target start waiting"),
            Some(HostShutdown::PowerOff)
        );
        assert_eq!(
            shutdown_in_jobs("9 halt.target start waiting"),
            Some(HostShutdown::Halt)
        );
    }

    #[test]
    fn restarting_only_this_service_is_not_a_host_shutdown() {
        let jobs = "43 clouduler.service stop running\n44 clouduler.service start waiting\n";
        assert_eq!(shutdown_in_jobs(jobs), None);
        assert_eq!(shutdown_in_jobs(""), None);
    }

    #[test]
    fn notifications_reach_the_socket() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("notify");
        let listener = std::os::unix::net::UnixDatagram::bind(&path).expect("bind");
        send(path.as_os_str(), "READY=1", &[]).expect("send");
        let mut buf = [0u8; 64];
        let n = listener.recv(&mut buf).expect("recv");
        assert_eq!(&buf[..n], b"READY=1");
    }

    #[test]
    fn a_descriptor_travels_with_its_message() {
        use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("notify");
        let listener = std::os::unix::net::UnixDatagram::bind(&path).expect("bind");
        let file = std::fs::File::open("/dev/null").expect("open");
        send(path.as_os_str(), "FDSTORE=1", &[file.as_raw_fd()]).expect("send");

        let mut buf = [0u8; 64];
        let mut iov = [std::io::IoSliceMut::new(&mut buf)];
        let mut space = nix::cmsg_space!(std::os::fd::RawFd);
        let message = recvmsg::<()>(
            listener.as_raw_fd(),
            &mut iov,
            Some(&mut space),
            MsgFlags::empty(),
        )
        .expect("recv");
        let received: Vec<OwnedFd> = message
            .cmsgs()
            .expect("cmsgs")
            .flat_map(|c| match c {
                ControlMessageOwned::ScmRights(fds) => fds,
                _ => Vec::new(),
            })
            // SAFETY: the kernel just installed these descriptors for us.
            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
            .collect();
        assert_eq!(received.len(), 1);
    }
}
