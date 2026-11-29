//! Drive health watcher: notices a local drive that has died and tells raft.
//!
//! Every `PROBE_EVERY` each drive this node backs with a real directory is probed on a
//! blocking thread with a timeout (a stalled disk must never wedge the async runtime). A probe fails
//! when the root is gone or unreadable, its device or mount changed (the disk dropped out and the
//! path is now on the parent filesystem), the backing block device vanished, the filesystem went
//! read-only or reports no size, a temp file cannot be written, synced, read back identically or
//! removed, I/O stalls past the timeout, every volume raft says this node holds has vanished, or
//! reading a sample of an existing volume's data returns a media error. A full disk (ENOSPC) is not
//! a dead drive; `node.disk_low` covers that.
//!
//! Every problem is either hard (the drive is dead: device gone, read-only, media error, corruption,
//! volumes vanished) or soft (the drive answers badly: a probe stall or a transient I/O error such as
//! a timeout). Latency-based detection belongs on the soft side too: it returns `Problem::soft`.
//!
//! Results are debounced: `FAIL_AFTER` consecutive hard failures submit `SetDriveHealth` with state
//! `Failed` (the leader's alert engine turns it into a `node.drive_failed` alert), `FAIL_AFTER`
//! consecutive problems that are not all hard submit `Paused` (a `drive.paused` alert: running
//! containers carry on, nothing new starts or lands there), and `RECOVER_AFTER` consecutive healthy
//! probes clear either. A paused drive that then fails hard escalates to `Failed`; a failed one never
//! softens to paused without recovering first. Raft is only written on a change, but a verdict raft
//! disagrees with is submitted again next tick. An operator override is never touched here. The device baseline is
//! taken at the first healthy probe and lasts until the daemon restarts, so a disk mounted on purpose
//! after boot needs a restart to be adopted.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cl_drive::DriveRegistry;
use cl_raft::node::ClusterNode;
use cl_raft::state::{ClusterState, DriveHealthState, Request};
use tracing::{info, warn};

pub const PROBE_EVERY: Duration = Duration::from_secs(10);
/// A probe that has not finished by then counts as a stall.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
pub const FAIL_AFTER: u32 = 3;
pub const RECOVER_AFTER: u32 = 6;
const SAMPLE_VOLUMES: usize = 3;
const SAMPLE_FILES: usize = 4;
const SAMPLE_ENTRIES: usize = 16;
const PROBE_FILE: &str = ".clouduler-health-probe";

/// Which filesystem a drive root sits on, from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountIdentity {
    pub mount_point: String,
    pub fstype: String,
    pub source: String,
    pub read_only: bool,
}

/// Parses mountinfo text and returns the mount holding `path` (the longest mount point
/// that is a prefix of it).
pub fn mount_for(mountinfo: &str, path: &Path) -> Option<MountIdentity> {
    let mut best: Option<MountIdentity> = None;
    for line in mountinfo.lines() {
        let (head, tail) = line.split_once(" - ")?;
        let fields: Vec<&str> = head.split(' ').collect();
        let mount_point = unescape(fields.get(4)?);
        let options = fields.get(5)?;
        let mut rest = tail.split(' ');
        let fstype = rest.next()?.to_string();
        let source = unescape(rest.next()?);
        if !path.starts_with(&mount_point) {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|b| mount_point.len() >= b.mount_point.len())
        {
            best = Some(MountIdentity {
                mount_point,
                fstype,
                source,
                read_only: options.split(',').any(|o| o == "ro"),
            });
        }
    }
    best
}

/// mountinfo escapes space, tab, newline and backslash as octal.
pub(crate) fn unescape(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// What a probe compares against, learned from earlier healthy probes and from raft.
#[derive(Debug, Clone, Default)]
pub struct Expectations {
    pub dev: Option<u64>,
    pub mount: Option<MountIdentity>,
    /// Directories of the volumes raft says this node holds on the drive.
    pub volume_dirs: Vec<PathBuf>,
    /// A volume directory has been seen before, so all of them missing means they vanished.
    pub had_volumes: bool,
    /// Rotates which volumes are sampled for read errors.
    pub round: usize,
}

/// What a healthy probe saw, to fold into the next `Expectations`.
#[derive(Debug, Clone, Default)]
pub struct Observed {
    pub dev: u64,
    pub mount: Option<MountIdentity>,
    pub saw_volume: bool,
}

fn errno(e: &std::io::Error) -> Option<i32> {
    e.raw_os_error()
}

/// Running out of space or descriptors says nothing about the disk's health.
pub fn is_resource_pressure(e: &std::io::Error) -> bool {
    use nix::errno::Errno;
    matches!(
        errno(e).map(Errno::from_raw),
        Some(
            Errno::ENOSPC
                | Errno::EDQUOT
                | Errno::EMFILE
                | Errno::ENFILE
                | Errno::ENOMEM
                | Errno::EINTR
                | Errno::EAGAIN
        )
    )
}

/// Errors that mean the medium or filesystem is failing, as opposed to permissions or races.
pub fn is_media_error(e: &std::io::Error) -> bool {
    use nix::errno::Errno;
    matches!(
        errno(e).map(Errno::from_raw),
        Some(
            Errno::EIO
                | Errno::EUCLEAN
                | Errno::ESTALE
                | Errno::ENODEV
                | Errno::ENXIO
                | Errno::EBADMSG
                | Errno::EROFS
                | Errno::ENOTCONN
        )
    )
}

/// A timeout or a busy device says the drive is struggling, not that it is dead.
pub fn is_transient(e: &std::io::Error) -> bool {
    use nix::errno::Errno;
    matches!(
        errno(e).map(Errno::from_raw),
        Some(Errno::ETIMEDOUT | Errno::EBUSY)
    )
}

/// Marks a probe failure as soft inside the plain-string errors the probe steps return;
/// `Problem::from_probe` strips it.
const SOFT_TAG: &str = "\u{1}soft:";

fn io_fail(what: &str, path: &Path, e: &std::io::Error) -> String {
    let tag = if is_transient(e) { SOFT_TAG } else { "" };
    format!("{tag}{what} {} failed: {e}", path.display())
}

/// How bad a failed probe is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Slow or flaky: the drive pauses.
    Soft,
    /// Dead: the drive fails.
    Hard,
}

/// A failed probe: what is wrong and how bad it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub severity: Severity,
    pub reason: String,
}

impl Problem {
    pub fn hard(reason: impl Into<String>) -> Self {
        Self {
            severity: Severity::Hard,
            reason: reason.into(),
        }
    }

    /// The hook for anything that makes a drive slow without proving it dead (stalls, transient
    /// errors, and later latency measurements): such a drive is paused, not failed.
    pub fn soft(reason: impl Into<String>) -> Self {
        Self {
            severity: Severity::Soft,
            reason: reason.into(),
        }
    }

    /// Classifies a probe step's error string: hard unless it carries the soft tag.
    pub fn from_probe(reason: String) -> Self {
        match reason.strip_prefix(SOFT_TAG) {
            Some(rest) => Self::soft(rest),
            None => Self::hard(reason),
        }
    }

    pub fn contains(&self, needle: &str) -> bool {
        self.reason.contains(needle)
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// Blocking: one full probe of `root`. `Err` carries the exact reason.
pub fn probe(root: &Path, expect: &Expectations) -> Result<Observed, String> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::metadata(root).map_err(|e| io_fail("drive folder", root, &e))?;
    if !meta.is_dir() {
        return Err(format!(
            "drive folder {} is not a directory",
            root.display()
        ));
    }
    let dev = meta.dev();
    if let Some(expected) = expect.dev {
        if expected != dev {
            return Err(format!(
                "drive folder {} changed device (was {expected}, now {dev}): its disk is no longer mounted there",
                root.display()
            ));
        }
    }

    let mount = std::fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .and_then(|text| mount_for(&text, &root.canonicalize().unwrap_or(root.to_path_buf())));
    if let Some(now) = &mount {
        if now.read_only {
            return Err(format!(
                "{} is mounted read-only ({} on {})",
                root.display(),
                now.source,
                now.mount_point
            ));
        }
        if now.source.starts_with("/dev/") && !Path::new(&now.source).exists() {
            return Err(format!(
                "backing device {} of {} has vanished",
                now.source,
                root.display()
            ));
        }
        if let Some(was) = &expect.mount {
            if (was.mount_point.as_str(), was.source.as_str())
                != (now.mount_point.as_str(), now.source.as_str())
            {
                return Err(format!(
                    "mount of {} changed (was {} on {}, now {} on {})",
                    root.display(),
                    was.source,
                    was.mount_point,
                    now.source,
                    now.mount_point
                ));
            }
        }
    }

    match nix::sys::statvfs::statvfs(root) {
        Err(e) => return Err(format!("statvfs {} failed: {e}", root.display())),
        Ok(fs) => {
            if fs.blocks() == 0 {
                return Err(format!("{} reports a filesystem of size 0", root.display()));
            }
            if fs.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY) {
                return Err(format!("filesystem of {} is read-only", root.display()));
            }
        }
    }

    write_probe(root)?;

    let existing: Vec<&PathBuf> = expect
        .volume_dirs
        .iter()
        .filter(|d| d.symlink_metadata().is_ok())
        .collect();
    if existing.is_empty() && !expect.volume_dirs.is_empty() && expect.had_volumes {
        return Err(format!(
            "all {} volumes this node holds on {} have vanished",
            expect.volume_dirs.len(),
            root.display()
        ));
    }
    for i in 0..existing.len().min(SAMPLE_VOLUMES) {
        let dir = existing[(expect.round + i) % existing.len()];
        sample_volume(dir)?;
    }

    Ok(Observed {
        dev,
        mount,
        saw_volume: !existing.is_empty(),
    })
}

/// Write, fsync, read back and remove a temp file: catches read-only remounts (EROFS), I/O errors
/// and silent corruption. Running out of space is not a failure.
fn write_probe(root: &Path) -> Result<(), String> {
    let path = root.join(PROBE_FILE);
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15)
        | 1;
    let payload: Vec<u8> = (0..4096)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 24) as u8
        })
        .collect();

    let result = (|| -> Result<(), String> {
        let mut file = match std::fs::File::create(&path) {
            Ok(f) => f,
            Err(e) if is_resource_pressure(&e) => return Ok(()),
            Err(e) => return Err(io_fail("creating probe file", &path, &e)),
        };
        match file.write_all(&payload).and_then(|_| file.sync_all()) {
            Ok(()) => {}
            Err(e) if is_resource_pressure(&e) => return Ok(()),
            Err(e) => return Err(io_fail("writing probe file", &path, &e)),
        }
        drop(file);
        let mut back = Vec::with_capacity(payload.len());
        std::fs::File::open(&path)
            .and_then(|mut f| f.read_to_end(&mut back))
            .map_err(|e| io_fail("reading probe file", &path, &e))?;
        if back != payload {
            return Err(format!(
                "probe file {} read back different data than was written (silent corruption)",
                path.display()
            ));
        }
        Ok(())
    })();
    let removed = std::fs::remove_file(&path);
    result?;
    match removed {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || is_resource_pressure(&e) => Ok(()),
        Err(e) => Err(io_fail("removing probe file", &path, &e)),
    }
}

/// Lists a volume directory and reads the head of a few of its files. Only media errors fail:
/// permissions and files vanishing under a running database are normal.
fn sample_volume(dir: &Path) -> Result<(), String> {
    let mut entries = 0;
    let mut files = 0;
    let mut pending = vec![(dir.to_path_buf(), 0)];
    while let Some((current, depth)) = pending.pop() {
        let read = match std::fs::read_dir(&current) {
            Ok(r) => r,
            Err(e) if is_media_error(&e) => return Err(io_fail("listing", &current, &e)),
            Err(_) => continue,
        };
        for entry in read {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if is_media_error(&e) => return Err(io_fail("listing", &current, &e)),
                Err(_) => continue,
            };
            entries += 1;
            if entries > SAMPLE_ENTRIES {
                return Ok(());
            }
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() && depth < 1 {
                pending.push((path, depth + 1));
            } else if kind.is_file() && files < SAMPLE_FILES {
                files += 1;
                let mut head = [0u8; 4096];
                match std::fs::File::open(&path).and_then(|mut f| f.read(&mut head)) {
                    Err(e) if is_media_error(&e) => return Err(io_fail("reading", &path, &e)),
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

/// `probe` on a blocking thread, bounded by `timeout`. `busy` stays set while a timed-out
/// probe is still stuck in the kernel, so stalled probes never pile up threads.
pub async fn probe_bounded(
    root: PathBuf,
    expect: Expectations,
    busy: Arc<AtomicBool>,
    timeout: Duration,
) -> Result<Observed, Problem> {
    if busy.swap(true, Ordering::SeqCst) {
        return Err(Problem::soft(
            "a previous probe is still blocked in I/O (the drive is stalled)",
        ));
    }
    let flag = busy.clone();
    let task = tokio::task::spawn_blocking(move || {
        let result = probe(&root, &expect);
        flag.store(false, Ordering::SeqCst);
        result
    });
    match tokio::time::timeout(timeout, task).await {
        Ok(Ok(result)) => result.map_err(Problem::from_probe),
        Ok(Err(e)) => {
            busy.store(false, Ordering::SeqCst);
            Err(Problem::hard(format!("probe aborted: {e}")))
        }
        Err(_) => Err(Problem::soft(format!(
            "drive I/O stalled: probe did not finish within {}s",
            timeout.as_secs()
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The drive is dead.
    Fail(String),
    /// The drive is slow or flaky.
    Pause(String),
    Recover,
}

/// Turns a stream of probe results into raft writes.
#[derive(Debug, Default)]
pub struct Debounce {
    /// Consecutive probes with any problem.
    bad: u32,
    /// Consecutive probes with a hard problem.
    hard: u32,
    oks: u32,
    last_reason: String,
}

impl Debounce {
    /// `recorded` is the watcher's own verdict raft holds now (not the operator-overridden state);
    /// a verdict is returned only when it differs from that, so a lost write is retried and a
    /// settled drive stays quiet.
    pub fn observe(
        &mut self,
        healthy: Result<(), Problem>,
        recorded: DriveHealthState,
    ) -> Option<Verdict> {
        match healthy {
            Ok(()) => {
                self.oks += 1;
                self.bad = 0;
                self.hard = 0;
            }
            Err(problem) => {
                self.bad += 1;
                self.oks = 0;
                self.hard = if problem.severity == Severity::Hard {
                    self.hard + 1
                } else {
                    0
                };
                self.last_reason = problem.reason;
            }
        }
        if self.hard >= FAIL_AFTER && recorded != DriveHealthState::Failed {
            Some(Verdict::Fail(self.last_reason.clone()))
        } else if self.bad >= FAIL_AFTER && recorded == DriveHealthState::Healthy {
            Some(Verdict::Pause(self.last_reason.clone()))
        } else if self.oks >= RECOVER_AFTER && recorded != DriveHealthState::Healthy {
            Some(Verdict::Recover)
        } else {
            None
        }
    }
}

struct DriveWatch {
    drive: String,
    root: PathBuf,
    expect: Expectations,
    debounce: Debounce,
    busy: Arc<AtomicBool>,
}

/// Probe every drive in `drives` forever; spawn as a background task.
pub async fn watch(
    cluster: Arc<ClusterNode>,
    registry: Arc<DriveRegistry>,
    node: String,
    drives: Vec<String>,
) {
    let mut watches: Vec<DriveWatch> = drives
        .into_iter()
        .filter_map(|drive| {
            let root = registry.root(&drive).ok()?.to_path_buf();
            Some(DriveWatch {
                drive,
                root,
                expect: Expectations::default(),
                debounce: Debounce::default(),
                busy: Arc::new(AtomicBool::new(false)),
            })
        })
        .collect();
    let mut ticker = tokio::time::interval(PROBE_EVERY);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut round = 0usize;
    loop {
        ticker.tick().await;
        round = round.wrapping_add(1);
        let state = cluster.snapshot().await;
        let verdicts = futures::future::join_all(
            watches
                .iter_mut()
                .map(|w| w.tick(&state, &registry, &node, round)),
        )
        .await;
        drop(state);
        for (drive, verdict) in verdicts.into_iter().flatten() {
            apply(&cluster, &node, &drive, verdict).await;
        }
    }
}

impl DriveWatch {
    async fn tick(
        &mut self,
        state: &ClusterState,
        registry: &DriveRegistry,
        node: &str,
        round: usize,
    ) -> Option<(String, Verdict)> {
        let served = registry.is_served(&self.drive);
        self.expect.volume_dirs = state
            .volumes
            .iter()
            .filter(|(id, v)| {
                id.drive == self.drive
                    && (served || v.primary == node || v.replicas.contains_key(node))
            })
            .filter_map(|(id, _)| registry.volume_path(id).ok())
            .collect();
        self.expect.round = round;
        let result = probe_bounded(
            self.root.clone(),
            self.expect.clone(),
            self.busy.clone(),
            PROBE_TIMEOUT,
        )
        .await;
        let healthy = match result {
            Ok(seen) => {
                self.expect.dev.get_or_insert(seen.dev);
                if self.expect.mount.is_none() {
                    self.expect.mount = seen.mount;
                }
                self.expect.had_volumes |= seen.saw_volume;
                Ok(())
            }
            Err(problem) => Err(problem),
        };
        let recorded = state.watcher_state(node, &self.drive);
        self.debounce
            .observe(healthy, recorded)
            .map(|v| (self.drive.clone(), v))
    }
}

async fn apply(cluster: &ClusterNode, node: &str, drive: &str, verdict: Verdict) {
    let (state, reason) = match &verdict {
        Verdict::Fail(reason) => (DriveHealthState::Failed, reason.clone()),
        Verdict::Pause(reason) => (DriveHealthState::Paused, reason.clone()),
        Verdict::Recover => (DriveHealthState::Healthy, String::new()),
    };
    let request = Request::SetDriveHealth {
        node: node.to_string(),
        drive: drive.to_string(),
        state,
        reason: reason.clone(),
        since: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    match cluster.submit(request).await {
        Ok(r) if r.is_ok() => {}
        Ok(r) => {
            warn!(%drive, error = ?r.error, "drive health verdict rejected");
            return;
        }
        Err(e) => {
            warn!(%drive, error = %e, "could not record the drive health verdict");
            return;
        }
    }
    match state {
        DriveHealthState::Failed => {
            warn!(%drive, %reason, "drive failed, its instances will move to another node");
        }
        DriveHealthState::Paused => {
            warn!(%drive, %reason, "drive paused, its instances keep running but nothing new starts or lands on it");
        }
        DriveHealthState::Healthy => {
            info!(%drive, "drive healthy again, it rejoins as a plain replica");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io_err(code: i32) -> std::io::Error {
        std::io::Error::from_raw_os_error(code)
    }

    #[test]
    fn a_healthy_drive_passes_and_leaves_no_probe_file() {
        let dir = tempfile::tempdir().unwrap();
        let vol = dir.path().join("data");
        std::fs::create_dir(&vol).unwrap();
        std::fs::write(vol.join("f"), b"hello").unwrap();
        let expect = Expectations {
            volume_dirs: vec![vol],
            ..Default::default()
        };
        let seen = probe(dir.path(), &expect).expect("healthy");
        assert!(seen.saw_volume);
        assert!(!dir.path().join(PROBE_FILE).exists());
        // And it still passes against its own baseline.
        let again = Expectations {
            dev: Some(seen.dev),
            mount: seen.mount,
            had_volumes: true,
            ..expect
        };
        assert!(probe(dir.path(), &again).is_ok());
    }

    #[test]
    fn a_missing_root_fails_with_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("gone");
        let err = probe(&gone, &Expectations::default()).unwrap_err();
        assert!(
            err.contains("drive folder") && err.contains("gone"),
            "{err}"
        );
    }

    #[test]
    fn a_root_that_is_a_file_fails() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        assert!(probe(&file, &Expectations::default())
            .unwrap_err()
            .contains("not a directory"));
    }

    #[test]
    fn vanished_volumes_fail_only_once_they_were_seen() {
        let dir = tempfile::tempdir().unwrap();
        let expect = Expectations {
            volume_dirs: vec![dir.path().join("a"), dir.path().join("b")],
            ..Default::default()
        };
        // Never existed (a volume not created yet): fine.
        assert!(probe(dir.path(), &expect).is_ok());
        let seen_before = Expectations {
            had_volumes: true,
            ..expect
        };
        let err = probe(dir.path(), &seen_before).unwrap_err();
        assert!(
            err.contains("all 2 volumes") && err.contains("vanished"),
            "{err}"
        );
    }

    #[test]
    fn one_surviving_volume_is_not_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("a")).unwrap();
        let expect = Expectations {
            volume_dirs: vec![dir.path().join("a"), dir.path().join("b")],
            had_volumes: true,
            ..Default::default()
        };
        assert!(probe(dir.path(), &expect).is_ok());
    }

    #[test]
    fn a_changed_device_fails() {
        let dir = tempfile::tempdir().unwrap();
        let expect = Expectations {
            dev: Some(u64::MAX),
            ..Default::default()
        };
        let err = probe(dir.path(), &expect).unwrap_err();
        assert!(err.contains("changed device"), "{err}");
    }

    #[test]
    fn a_changed_mount_fails() {
        let dir = tempfile::tempdir().unwrap();
        let expect = Expectations {
            mount: Some(MountIdentity {
                mount_point: "/mnt/definitely-not-here".into(),
                fstype: "ext4".into(),
                source: "/dev/sdz9".into(),
                read_only: false,
            }),
            ..Default::default()
        };
        // Only meaningful where mountinfo exists (Linux); elsewhere the check is skipped.
        if std::path::Path::new("/proc/self/mountinfo").exists() {
            assert!(probe(dir.path(), &expect).unwrap_err().contains("mount of"));
        }
    }

    #[test]
    fn mountinfo_picks_the_longest_prefix_and_reads_flags() {
        let text = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
40 22 8:17 / /srv/my\\040drive ro,relatime shared:2 - xfs /dev/sdb1 rw
41 22 8:33 / /srv rw,relatime shared:3 - ext4 /dev/sdc1 rw
";
        let m = mount_for(text, Path::new("/srv/my drive/data")).unwrap();
        assert_eq!(m.mount_point, "/srv/my drive");
        assert_eq!(m.source, "/dev/sdb1");
        assert!(m.read_only);
        let m = mount_for(text, Path::new("/srv/other")).unwrap();
        assert_eq!(m.source, "/dev/sdc1");
        assert!(!m.read_only);
        assert_eq!(
            mount_for(text, Path::new("/home")).unwrap().source,
            "/dev/sda1"
        );
    }

    #[test]
    fn media_errors_are_told_from_pressure_and_permissions() {
        assert!(is_media_error(&io_err(5)));
        assert!(is_media_error(&io_err(30)));
        assert!(!is_media_error(&io_err(13)));
        assert!(!is_media_error(&io_err(2)));
        assert!(is_resource_pressure(&io_err(28)));
        assert!(!is_resource_pressure(&io_err(5)));
    }

    #[tokio::test]
    async fn a_probe_still_stuck_from_before_counts_as_a_stall() {
        let dir = tempfile::tempdir().unwrap();
        let busy = Arc::new(AtomicBool::new(true));
        let err = probe_bounded(
            dir.path().to_path_buf(),
            Expectations::default(),
            busy,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
    }

    #[tokio::test]
    async fn a_healthy_bounded_probe_releases_the_busy_flag() {
        let dir = tempfile::tempdir().unwrap();
        let busy = Arc::new(AtomicBool::new(false));
        probe_bounded(
            dir.path().to_path_buf(),
            Expectations::default(),
            busy.clone(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!busy.load(Ordering::SeqCst));
    }

    #[test]
    fn failure_needs_consecutive_probes_and_recovery_needs_more() {
        let mut d = Debounce::default();
        let bad = || Err::<(), _>(Problem::hard("EIO"));
        let healthy = DriveHealthState::Healthy;
        let failed = DriveHealthState::Failed;
        assert_eq!(d.observe(bad(), healthy), None);
        assert_eq!(d.observe(bad(), healthy), None);
        // A healthy probe in between resets the streak.
        assert_eq!(d.observe(Ok(()), healthy), None);
        assert_eq!(d.observe(bad(), healthy), None);
        assert_eq!(d.observe(bad(), healthy), None);
        assert_eq!(d.observe(bad(), healthy), Some(Verdict::Fail("EIO".into())));
        // Raft now agrees: quiet while it stays bad.
        assert_eq!(d.observe(bad(), failed), None);
        for _ in 0..RECOVER_AFTER - 1 {
            assert_eq!(d.observe(Ok(()), failed), None);
        }
        assert_eq!(d.observe(Ok(()), failed), Some(Verdict::Recover));
    }

    #[test]
    fn soft_problems_pause_and_a_later_hard_one_escalates() {
        let mut d = Debounce::default();
        let slow = || Err::<(), _>(Problem::soft("stalled"));
        let dead = || Err::<(), _>(Problem::hard("EIO"));
        let healthy = DriveHealthState::Healthy;
        let paused = DriveHealthState::Paused;
        assert_eq!(d.observe(slow(), healthy), None);
        assert_eq!(d.observe(slow(), healthy), None);
        assert_eq!(
            d.observe(slow(), healthy),
            Some(Verdict::Pause("stalled".into()))
        );
        // Quiet while raft agrees; hard failures then take it to Failed.
        assert_eq!(d.observe(slow(), paused), None);
        assert_eq!(d.observe(dead(), paused), None);
        assert_eq!(d.observe(dead(), paused), None);
        assert_eq!(d.observe(dead(), paused), Some(Verdict::Fail("EIO".into())));
        // A failed drive that only stalls does not soften to paused.
        let failed = DriveHealthState::Failed;
        for _ in 0..FAIL_AFTER + 1 {
            assert_eq!(d.observe(slow(), failed), None);
        }
        // Recovery clears a paused drive too.
        for _ in 0..RECOVER_AFTER - 1 {
            assert_eq!(d.observe(Ok(()), paused), None);
        }
        assert_eq!(d.observe(Ok(()), paused), Some(Verdict::Recover));
    }

    #[test]
    fn timeouts_are_soft_and_media_errors_hard() {
        assert!(is_transient(&io_err(110)));
        assert!(!is_transient(&io_err(5)));
        let slow = Problem::from_probe(io_fail("writing", Path::new("/x"), &io_err(110)));
        assert_eq!(slow.severity, Severity::Soft);
        assert!(slow.contains("writing /x failed"), "{slow}");
        assert!(!slow.contains(SOFT_TAG));
        let dead = Problem::from_probe(io_fail("writing", Path::new("/x"), &io_err(5)));
        assert_eq!(dead.severity, Severity::Hard);
    }

    #[test]
    fn a_verdict_raft_did_not_take_is_submitted_again() {
        let mut d = Debounce::default();
        for _ in 0..FAIL_AFTER - 1 {
            d.observe(Err(Problem::hard("x")), DriveHealthState::Healthy);
        }
        assert!(d
            .observe(Err(Problem::hard("x")), DriveHealthState::Healthy)
            .is_some());
        assert!(d
            .observe(Err(Problem::hard("x")), DriveHealthState::Healthy)
            .is_some());
    }
}
