//! Pure logic for the three restore granularities (whole drive, one volume,
//! every volume a service uses): the `restic restore --include` filter each
//! needs. Orchestration lives in `clouduler`'s `backup_restore.rs`, which has the
//! docker and raft access this crate lacks.

use serde::{Deserialize, Serialize};

use crate::restic::{ResticRepo, SnapshotInfo};

/// One entry of a [`Listing`]: `path` is relative to the drive root (it starts with the volume name), so
/// it can be pasted into `backup cat` or a drive restore's `--path` as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedEntry {
    pub kind: String,
    pub path: String,
    pub size: Option<u64>,
}

/// What is directly inside a folder of a drive's snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub snapshot: String,
    pub entries: Vec<ListedEntry>,
    pub truncated: bool,
}

/// Lists the files and folders directly inside `rel_path` (relative to the drive root) of a drive's snapshot.
pub fn browse(
    repo: &ResticRepo,
    drive: &str,
    requested: Option<&str>,
    rel_path: &str,
) -> Result<Listing, String> {
    let (snapshot, absolute) = locate_in_snapshot(repo, drive, requested, rel_path)?;
    let dir = normalize_rel_path(rel_path)?;
    let (entries, truncated) = repo
        .list_dir(&snapshot, &absolute, 1000)
        .map_err(|e| format!("listing {rel_path}: {e}"))?;
    let entries = entries
        .into_iter()
        .map(|e| ListedEntry {
            path: if dir.is_empty() {
                e.name
            } else {
                format!("{dir}/{}", e.name)
            },
            kind: e.kind,
            size: e.size,
        })
        .collect();
    Ok(Listing {
        snapshot,
        entries,
        truncated,
    })
}

/// The content of one file of a drive's snapshot, refusing anything over `max_bytes`.
pub fn read(
    repo: &ResticRepo,
    drive: &str,
    requested: Option<&str>,
    rel_path: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let (snapshot, absolute) = locate_in_snapshot(repo, drive, requested, rel_path)?;
    repo.read_file(&snapshot, &absolute, max_bytes)
        .map_err(|e| format!("reading {rel_path}: {e}"))
}

/// Resolves the snapshot of `drive` a caller asked for (see [`pick_snapshot`]) and the absolute path inside it
/// of `rel_path`, a path relative to the drive root (the empty string is the root itself). Returns the
/// resolved snapshot id and that path, ready for `ResticRepo::list_dir` / `read_file`.
pub fn locate_in_snapshot(
    repo: &ResticRepo,
    drive: &str,
    requested: Option<&str>,
    rel_path: &str,
) -> Result<(String, String), String> {
    if let Some(id) = requested {
        validate_snapshot_id(id)?;
    }
    let rel = normalize_rel_path(rel_path)?;
    let snapshots = repo
        .snapshots()
        .map_err(|e| format!("listing snapshots: {e}"))?;
    let info = pick_snapshot(&snapshots, requested, drive)?;
    let [source] = info.paths.as_slice() else {
        return Err(format!(
            "snapshot {} was taken of {} path(s); a drive snapshot has exactly one",
            info.id,
            info.paths.len()
        ));
    };
    let source = source.trim_end_matches('/');
    let absolute = if rel.is_empty() {
        if source.is_empty() {
            "/".to_string()
        } else {
            source.to_string()
        }
    } else {
        format!("{source}/{rel}")
    };
    Ok((info.id.clone(), absolute))
}

/// The `--include` filter for restoring one volume out of a whole-drive snapshot,
/// relative to the snapshot's source directory (see `restic::ResticRepo::restore`).
/// `None` means no filter: a whole-drive restore, or the drive-root volume `.`.
///
/// Include patterns are globs, so metacharacters in the name are escaped.
pub fn include_path_for_volume(volume: &str) -> Option<String> {
    if volume == "." {
        return None;
    }
    let mut pattern = String::with_capacity(volume.len() + 1);
    pattern.push('/');
    push_escaped(&mut pattern, volume);
    Some(pattern)
}

fn push_escaped(pattern: &mut String, text: &str) {
    for c in text.chars() {
        if matches!(c, '\\' | '*' | '?' | '[') {
            pattern.push('\\');
        }
        pattern.push(c);
    }
}

/// The `--include` filter for one file or folder, as a path relative to the volume `volume` (or, with
/// `None`, relative to the drive root). `rel` must already be normalized (see [`normalize_rel_path`]).
pub fn include_path_within(volume: Option<&str>, rel: &str) -> String {
    let mut pattern = String::new();
    if let Some(volume) = volume.filter(|v| *v != ".") {
        pattern.push('/');
        push_escaped(&mut pattern, volume);
    }
    pattern.push('/');
    push_escaped(&mut pattern, rel);
    pattern
}

/// Cleans a user-supplied path inside a drive or volume: drops a leading `/` and `.` or empty components,
/// and refuses `..` (it could never name something inside the snapshot's tree) and NUL. The result has no
/// leading or trailing slash; the root is the empty string.
pub fn normalize_rel_path(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err(format!("{raw:?} is not a valid path"));
    }
    let mut parts = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                return Err(format!(
                    "{raw:?} contains `..`; give a path inside the drive"
                ))
            }
            other => parts.push(other),
        }
    }
    Ok(parts.join("/"))
}

/// The snapshot of `drive` a caller asked for: `latest` (or none) is the newest snapshot tagged with the drive,
/// anything else a hex id or prefix that must be unambiguous and belong to the drive. A repository can hold
/// several drives, so the newest snapshot overall is not necessarily this drive's.
pub fn pick_snapshot<'a>(
    snapshots: &'a [SnapshotInfo],
    requested: Option<&str>,
    drive: &str,
) -> Result<&'a SnapshotInfo, String> {
    let of_drive: Vec<&SnapshotInfo> = snapshots
        .iter()
        .filter(|s| s.tags.iter().any(|t| t == drive))
        .collect();
    match requested {
        None | Some("latest") => latest_of(&of_drive)
            .ok_or_else(|| format!("this repository has no snapshots of drive {drive} yet")),
        Some(id) => {
            let matches: Vec<&&SnapshotInfo> =
                of_drive.iter().filter(|s| s.id.starts_with(id)).collect();
            match matches.as_slice() {
                [one] => Ok(**one),
                [] => Err(format!(
                    "snapshot {id} is not a snapshot of drive {drive} in this repository"
                )),
                _ => Err(format!(
                    "snapshot id {id} is ambiguous; give more characters"
                )),
            }
        }
    }
}

fn latest_of<'a>(snapshots: &[&'a SnapshotInfo]) -> Option<&'a SnapshotInfo> {
    snapshots.iter().copied().max_by(|a, b| a.time.cmp(&b.time))
}

/// A snapshot argument that is safe to hand to restic: `latest` or a hex id
/// (any unambiguous prefix). Rejects a leading dash (an option) and `:` (the
/// `snapshot:subfolder` syntax, which would restore from an arbitrary path).
pub fn validate_snapshot_id(id: &str) -> Result<(), String> {
    if id == "latest" {
        return Ok(());
    }
    if (4..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(());
    }
    Err(format!(
        "{id:?} is not a snapshot id (expected \"latest\" or a hex id)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_include_path_is_rooted() {
        assert_eq!(
            include_path_for_volume("gitlab-data").as_deref(),
            Some("/gitlab-data")
        );
        assert_eq!(include_path_for_volume("a/b").as_deref(), Some("/a/b"));
    }

    #[test]
    fn the_drive_root_volume_needs_no_filter() {
        assert_eq!(include_path_for_volume("."), None);
    }

    #[test]
    fn glob_characters_in_a_volume_name_are_escaped() {
        assert_eq!(
            include_path_for_volume("we*ird[1]?").as_deref(),
            Some("/we\\*ird\\[1]\\?")
        );
    }

    #[test]
    fn snapshot_ids_are_hex_or_latest() {
        assert!(validate_snapshot_id("latest").is_ok());
        assert!(validate_snapshot_id("e66d410d").is_ok());
        assert!(validate_snapshot_id(&"a".repeat(64)).is_ok());
        for bad in [
            "",
            "abc",
            "--help",
            "-r",
            "e66d410d:/etc",
            "xyz12345",
            "latest:/etc",
        ] {
            assert!(
                validate_snapshot_id(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    fn snap(id: &str, time: &str) -> SnapshotInfo {
        snap_of(id, time, "fast")
    }

    fn snap_of(id: &str, time: &str, drive: &str) -> SnapshotInfo {
        SnapshotInfo {
            id: id.into(),
            time: time.into(),
            tags: vec![drive.into()],
            paths: vec!["/var/lib/clouduler/drives/fast".into()],
        }
    }

    #[test]
    fn latest_of_picks_the_most_recent_by_time() {
        let snapshots = [
            snap("a", "2024-01-01T00:00:00Z"),
            snap("b", "2024-06-01T00:00:00Z"),
            snap("c", "2024-03-01T00:00:00Z"),
        ];
        let refs: Vec<&SnapshotInfo> = snapshots.iter().collect();
        assert_eq!(latest_of(&refs).unwrap().id, "b");
        assert!(latest_of(&[]).is_none());
    }

    #[test]
    fn latest_only_considers_the_drives_own_snapshots() {
        // One repository, two drives: the newest snapshot overall belongs to
        // the other drive and must not be restored onto this one.
        let snapshots = vec![
            snap_of("aaaa1111", "2024-01-01T00:00:00Z", "fast"),
            snap_of("bbbb2222", "2024-09-01T00:00:00Z", "slow"),
        ];
        assert_eq!(
            pick_snapshot(&snapshots, None, "fast").unwrap().id,
            "aaaa1111"
        );
        assert_eq!(
            pick_snapshot(&snapshots, Some("latest"), "slow")
                .unwrap()
                .id,
            "bbbb2222"
        );
        assert!(pick_snapshot(&snapshots, None, "nothing").is_err());
    }

    #[test]
    fn an_explicit_snapshot_must_belong_to_the_drive_and_be_unambiguous() {
        let snapshots = vec![
            snap_of("aaaa1111", "2024-01-01T00:00:00Z", "fast"),
            snap_of("aaaa2222", "2024-02-01T00:00:00Z", "fast"),
            snap_of("bbbb2222", "2024-09-01T00:00:00Z", "slow"),
        ];
        assert_eq!(
            pick_snapshot(&snapshots, Some("aaaa1111"), "fast")
                .unwrap()
                .id,
            "aaaa1111"
        );
        assert!(pick_snapshot(&snapshots, Some("aaaa"), "fast").is_err());
        assert!(pick_snapshot(&snapshots, Some("bbbb2222"), "fast").is_err());
    }

    #[test]
    fn rel_paths_are_cleaned_and_dot_dot_is_refused() {
        assert_eq!(normalize_rel_path("/a//b/./c/").unwrap(), "a/b/c");
        assert_eq!(normalize_rel_path("/").unwrap(), "");
        assert_eq!(normalize_rel_path(".").unwrap(), "");
        assert!(normalize_rel_path("a/../b").is_err());
        assert!(normalize_rel_path("..").is_err());
        assert!(normalize_rel_path("a\0b").is_err());
    }

    #[test]
    fn a_path_include_is_rooted_under_its_volume_and_escaped() {
        assert_eq!(
            include_path_within(Some("data"), "a/b.txt"),
            "/data/a/b.txt"
        );
        assert_eq!(include_path_within(None, "data/a"), "/data/a");
        assert_eq!(include_path_within(Some("."), "a"), "/a");
        assert_eq!(
            include_path_within(Some("v"), "we*ird[1]"),
            "/v/we\\*ird\\[1]"
        );
    }
}
