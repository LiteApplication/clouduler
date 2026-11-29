//! Start-time check of where each drive's directory sits on the host's filesystems.
//!
//! Drives are plain directories, and several things quietly assume that one drive is one
//! filesystem under one directory: sync writes a temporary file and renames it into place (which
//! fails or degrades to a copy across filesystems), a disk mounted inside a drive is missing or
//! half-replicated after a reboot, and two drives whose roots overlap sync each other's files.
//! None of this fails loudly, so the daemon looks once at start and raises the
//! `node.cross_fs_volume` alert per drive.
//!
//! [`check`] is pure over its inputs (the mountinfo text and a [`Probe`]) so it is unit
//! tested without touching the host. It never scans deeply: mounts come from mountinfo, and a
//! different `st_dev` is only looked for at depth 1 and 2 under a drive root (the stack and volume
//! directories).

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cl_config::ClusterConfig;
use tracing::warn;

/// Alert event raised per node and drive.
pub const EVENT: &str = "node.cross_fs_volume";
/// Directories listed per level when looking for a different device, so a drive with a huge flat
/// directory is not walked.
const MAX_ENTRIES: usize = 512;
/// A pending warning only opens when it is seen again after the debounce, so the open is repeated.
const REFRESH: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingKind {
    /// Something is mounted below the drive root.
    NestedMount,
    /// The drive root is on another filesystem than the data dir.
    CrossFilesystem,
    /// Two drives of this node have the same root or one is inside the other.
    OverlappingDrives,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub drive: String,
    /// The mount, root or directory the finding is about.
    pub path: PathBuf,
    pub kind: FindingKind,
    pub message: String,
}

/// What the check needs to ask the host.
pub trait Probe {
    /// The device of `path`, or of its nearest existing ancestor.
    fn dev(&self, path: &Path) -> Option<u64>;
    /// Direct subdirectories of `path` (symlinks are not followed), capped.
    fn subdirs(&self, path: &Path) -> Vec<PathBuf>;
}

pub struct HostProbe;

impl Probe for HostProbe {
    fn dev(&self, path: &Path) -> Option<u64> {
        let mut current = Some(path);
        while let Some(p) = current {
            if let Ok(meta) = std::fs::metadata(p) {
                return Some(meta.dev());
            }
            current = p.parent();
        }
        None
    }

    fn subdirs(&self, path: &Path) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(path) else {
            return Vec::new();
        };
        entries
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .take(MAX_ENTRIES)
            .map(|e| e.path())
            .collect()
    }
}

/// Mount points in mountinfo text.
fn mount_points(mountinfo: &str) -> Vec<PathBuf> {
    mountinfo
        .lines()
        .filter_map(|line| {
            let head = line.split_once(" - ").map_or(line, |(h, _)| h);
            let field = head.split(' ').nth(4)?;
            Some(PathBuf::from(crate::drive_health::unescape(field)))
        })
        .collect()
}

pub fn check(
    drives: &BTreeMap<String, PathBuf>,
    data_dir: &Path,
    mountinfo: &str,
    probe: &dyn Probe,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    // Mounts clouduler makes itself for served drives are not the operator's layout.
    let own_mounts = data_dir.join("volume-mounts");
    let mounts: Vec<PathBuf> = mount_points(mountinfo)
        .into_iter()
        .filter(|m| !m.starts_with(&own_mounts))
        .collect();
    let data_dev = probe.dev(data_dir);

    for (name, root) in drives {
        let mut reported: BTreeSet<PathBuf> = BTreeSet::new();
        for mount in mounts.iter().filter(|m| *m != root && m.starts_with(root)) {
            if reported.insert(mount.clone()) {
                findings.push(nested(name, mount, root));
            }
        }

        if let Some(root_dev) = probe.dev(root) {
            'scan: for child in probe.subdirs(root) {
                if probe.dev(&child) != Some(root_dev) {
                    if reported.insert(child.clone()) {
                        findings.push(nested(name, &child, root));
                    }
                    continue 'scan;
                }
                for grandchild in probe.subdirs(&child) {
                    if probe.dev(&grandchild) != Some(root_dev)
                        && reported.insert(grandchild.clone())
                    {
                        findings.push(nested(name, &grandchild, root));
                    }
                }
            }
            if data_dev.is_some_and(|d| d != root_dev) {
                findings.push(Finding {
                    drive: name.clone(),
                    path: root.clone(),
                    kind: FindingKind::CrossFilesystem,
                    message: format!(
                        "drive root {} is on a different filesystem than the data dir {}; files written \
                         to a temporary file and renamed into place cannot cross between them",
                        root.display(),
                        data_dir.display()
                    ),
                });
            }
        }

        for (other, other_root) in drives.iter().filter(|(o, _)| *o != name) {
            if root.starts_with(other_root) || other_root.starts_with(root) {
                findings.push(Finding {
                    drive: name.clone(),
                    path: root.clone(),
                    kind: FindingKind::OverlappingDrives,
                    message: format!(
                        "drive root {} overlaps drive {other} at {}; each would sync the other's files",
                        root.display(),
                        other_root.display()
                    ),
                });
            }
        }
    }
    findings.sort_by(|a, b| (&a.drive, a.kind, &a.path).cmp(&(&b.drive, b.kind, &b.path)));
    findings
}

fn nested(drive: &str, mount: &Path, root: &Path) -> Finding {
    Finding {
        drive: drive.to_string(),
        path: mount.to_path_buf(),
        kind: FindingKind::NestedMount,
        message: format!(
            "{} is a separate filesystem mounted inside the drive root {}; its files sync like \
             ordinary files, and they vanish from the drive when it is not mounted",
            mount.display(),
            root.display()
        ),
    }
}

/// The directories this node backs with a real local copy (the ones the checks make sense for).
fn local_roots(cfg: &ClusterConfig, node_name: &str) -> BTreeMap<String, PathBuf> {
    let Some(node) = cfg.node(node_name) else {
        return BTreeMap::new();
    };
    node.drives
        .iter()
        .filter(|(name, _)| match cfg.drives.get(*name) {
            Some(d) if d.is_served() => d.served_by.iter().any(|s| s == node_name),
            _ => true,
        })
        .map(|(name, path)| (name.clone(), path.to_path_buf()))
        .collect()
}

pub fn group(findings: Vec<Finding>) -> BTreeMap<String, Vec<Finding>> {
    let mut by_drive: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
    for f in findings {
        by_drive.entry(f.drive.clone()).or_default().push(f);
    }
    by_drive
}

/// Runs the check once in the background. A later start that finds nothing resolves the alert.
pub fn spawn(
    cfg: &ClusterConfig,
    node_name: &str,
    data_dir: PathBuf,
    api: Option<cl_api::AppState>,
) {
    let roots = local_roots(cfg, node_name);
    if roots.is_empty() {
        return;
    }
    let node_name = node_name.to_string();
    tokio::spawn(async move {
        let scan = roots.clone();
        let findings = tokio::task::spawn_blocking(move || {
            let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
            check(&scan, &data_dir, &mountinfo, &HostProbe)
        })
        .await
        .unwrap_or_default();
        for f in &findings {
            warn!(drive = %f.drive, path = %f.path.display(), kind = ?f.kind, "{}", f.message);
        }
        let Some(state) = api else {
            return;
        };
        report(
            &state,
            &node_name,
            roots.keys().cloned().collect(),
            group(findings),
        )
        .await;
    });
}

async fn report(
    state: &cl_api::AppState,
    node_name: &str,
    local: BTreeSet<String>,
    by_drive: BTreeMap<String, Vec<Finding>>,
) {
    use cl_api::alerts::producers::retry_push;
    use cl_api::alerts::{new_signal, push_signal};
    use cl_raft::alerts::SignalAction;

    let dedupe = |drive: &str| format!("{EVENT}:{node_name}:{drive}");
    let open_signals = || {
        by_drive
            .iter()
            .map(|(drive, found)| {
                let mut s = new_signal(EVENT, dedupe(drive), SignalAction::Open);
                s.title = format!("Drive {drive} on {node_name} spans more than one filesystem");
                s.detail = found
                    .iter()
                    .map(|f| f.message.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                s.subject = format!("{node_name}/{drive}");
                s.node = Some(node_name.to_string());
                s
            })
            .collect::<Vec<_>>()
    };

    // An alert left by an earlier start for a drive that is no longer here has to close too.
    let prefix = format!("{EVENT}:{node_name}:");
    let stale: Vec<String> = state
        .cluster
        .read(|st| {
            st.alerts
                .values()
                .filter(|a| a.state.is_open())
                .filter_map(|a| a.dedupe.strip_prefix(&prefix).map(str::to_string))
                .collect()
        })
        .await;
    for drive in local.into_iter().chain(stale).collect::<BTreeSet<_>>() {
        if !by_drive.contains_key(&drive) {
            retry_push(
                state,
                new_signal(EVENT, dedupe(&drive), SignalAction::Resolve),
            )
            .await;
        }
    }
    for s in open_signals() {
        retry_push(state, s).await;
    }
    if by_drive.is_empty() {
        return;
    }
    loop {
        tokio::time::sleep(REFRESH).await;
        for s in open_signals() {
            push_signal(&state.cluster, s).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Devices by path prefix: the longest listed prefix of a path is its device.
    struct Fake {
        devs: Vec<(&'static str, u64)>,
        dirs: BTreeMap<PathBuf, Vec<PathBuf>>,
    }

    impl Fake {
        fn new(devs: &[(&'static str, u64)], dirs: &[(&str, &[&str])]) -> Self {
            Fake {
                devs: devs.to_vec(),
                dirs: dirs
                    .iter()
                    .map(|(p, kids)| (PathBuf::from(p), kids.iter().map(PathBuf::from).collect()))
                    .collect(),
            }
        }
    }

    impl Probe for Fake {
        fn dev(&self, path: &Path) -> Option<u64> {
            self.devs
                .iter()
                .filter(|(p, _)| path.starts_with(p))
                .max_by_key(|(p, _)| p.len())
                .map(|(_, d)| *d)
        }
        fn subdirs(&self, path: &Path) -> Vec<PathBuf> {
            self.dirs.get(path).cloned().unwrap_or_default()
        }
    }

    fn drives(list: &[(&str, &str)]) -> BTreeMap<String, PathBuf> {
        list.iter()
            .map(|(n, p)| (n.to_string(), PathBuf::from(p)))
            .collect()
    }

    const MOUNTINFO: &str = "\
24 1 8:1 / / rw - ext4 /dev/sda1 rw
30 24 8:2 / /srv/fast rw - ext4 /dev/sdb1 rw
31 30 8:3 / /srv/fast/stack/media rw - ext4 /dev/sdc1 rw
32 24 0:40 / /var/lib/clouduler/volume-mounts/shared/vol rw - nfs4 srv:/x rw
";

    #[test]
    fn a_clean_layout_has_no_findings() {
        let probe = Fake::new(&[("/", 1), ("/srv/fast", 1)], &[]);
        let found = check(
            &drives(&[("fast", "/srv/fast")]),
            Path::new("/var/lib/clouduler"),
            "",
            &probe,
        );
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn a_mount_inside_a_drive_is_found_but_not_the_roots_own_mount() {
        let probe = Fake::new(&[("/", 1), ("/srv/fast", 1)], &[]);
        let found = check(
            &drives(&[("fast", "/srv/fast")]),
            Path::new("/var/lib/clouduler"),
            MOUNTINFO,
            &probe,
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].kind, FindingKind::NestedMount);
        assert_eq!(found[0].path, PathBuf::from("/srv/fast/stack/media"));
    }

    #[test]
    fn a_different_device_at_depth_one_or_two_is_a_nested_mount() {
        let probe = Fake::new(
            &[
                ("/", 1),
                ("/srv/fast", 1),
                ("/srv/fast/a", 2),
                ("/srv/fast/b/c", 3),
            ],
            &[
                ("/srv/fast", &["/srv/fast/a", "/srv/fast/b"]),
                ("/srv/fast/b", &["/srv/fast/b/c"]),
                ("/srv/fast/a", &["/srv/fast/a/deep"]),
            ],
        );
        let found = check(
            &drives(&[("fast", "/srv/fast")]),
            Path::new("/data"),
            "",
            &probe,
        );
        let paths: Vec<_> = found.iter().map(|f| f.path.clone()).collect();
        assert_eq!(
            paths,
            vec![PathBuf::from("/srv/fast/a"), PathBuf::from("/srv/fast/b/c")]
        );
    }

    #[test]
    fn the_same_mount_is_not_reported_twice() {
        let probe = Fake::new(
            &[("/", 1), ("/srv/fast", 1), ("/srv/fast/stack/media", 4)],
            &[
                ("/srv/fast", &["/srv/fast/stack"]),
                ("/srv/fast/stack", &["/srv/fast/stack/media"]),
            ],
        );
        let found = check(
            &drives(&[("fast", "/srv/fast")]),
            Path::new("/data"),
            MOUNTINFO,
            &probe,
        );
        assert_eq!(
            found
                .iter()
                .filter(|f| f.kind == FindingKind::NestedMount)
                .count(),
            1
        );
    }

    #[test]
    fn a_drive_on_another_filesystem_than_the_data_dir_is_flagged() {
        let probe = Fake::new(&[("/", 1), ("/srv/fast", 2)], &[]);
        let found = check(
            &drives(&[("fast", "/srv/fast")]),
            Path::new("/var/lib/clouduler"),
            "",
            &probe,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, FindingKind::CrossFilesystem);
        assert_eq!(found[0].drive, "fast");
    }

    #[test]
    fn overlapping_roots_are_flagged_on_both_drives() {
        let probe = Fake::new(&[("/", 1)], &[]);
        let found = check(
            &drives(&[("a", "/srv"), ("b", "/srv/b"), ("c", "/other")]),
            Path::new("/data"),
            "",
            &probe,
        );
        let who: Vec<_> = found.iter().map(|f| (f.drive.as_str(), f.kind)).collect();
        assert_eq!(
            who,
            vec![
                ("a", FindingKind::OverlappingDrives),
                ("b", FindingKind::OverlappingDrives)
            ]
        );
    }

    #[test]
    fn identical_roots_overlap() {
        let probe = Fake::new(&[("/", 1)], &[]);
        let found = check(
            &drives(&[("a", "/srv/x"), ("b", "/srv/x")]),
            Path::new("/data"),
            "",
            &probe,
        );
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn findings_group_by_drive() {
        let probe = Fake::new(&[("/", 1), ("/srv/a", 2), ("/srv/b", 3)], &[]);
        let grouped = group(check(
            &drives(&[("a", "/srv/a"), ("b", "/srv/b")]),
            Path::new("/data"),
            "",
            &probe,
        ));
        assert_eq!(grouped.keys().collect::<Vec<_>>(), vec!["a", "b"]);
    }

    #[test]
    fn mountinfo_escapes_are_decoded() {
        let points = mount_points("30 24 8:2 / /srv/my\\040drive rw - ext4 /dev/sdb1 rw\n");
        assert_eq!(points, vec![PathBuf::from("/srv/my drive")]);
    }
}
