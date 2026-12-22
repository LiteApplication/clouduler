//! Walking a volume into a manifest, and diffing two manifests.
//!
//! Only `scan` touches the filesystem. Hashing every file doesn't scale, so
//! `scan` hashes only when asked; ordinary sync decisions use size and mtime,
//! and hashing is reserved for rename detection and migration verification.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{DriveError, Result};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub size: u64,
    /// Nanoseconds since the epoch; second resolution would hide a same-second
    /// rewrite from a no-hash diff.
    pub mtime_nanos: i64,
    pub mode: u32,
    /// Numeric owner ID: nodes share a UID space (fixed container UIDs), not
    /// `/etc/passwd`, so replication never carries names.
    pub uid: u32,
    pub gid: u32,
    pub is_symlink: bool,
    pub link_target: Option<String>,
    /// Only present when the scan hashed.
    pub hash: Option<[u8; 32]>,
}

/// setuid/setgid: never applied to a replicated file (`beneath::sanitize_mode`),
/// so comparing them would re-send a file that carries them forever.
const SETID_BITS: u32 = 0o6000;

/// Scratch directory a volume seed unpacks into, in the volume root. It is
/// half-written while a seed runs, so scans leave it out of what replicates.
pub const SEED_STAGING: &str = ".clouduler-seed.tmp";

impl FileMeta {
    /// Whether two entries for one path differ. Uses cheap metadata unless both
    /// sides carry a hash (then the hash decides content; ownership is compared
    /// separately).
    fn differs_from(&self, other: &FileMeta) -> bool {
        let owner_changed = self.uid != other.uid || self.gid != other.gid;
        if self.is_symlink || other.is_symlink {
            return self.is_symlink != other.is_symlink
                || self.link_target != other.link_target
                || owner_changed;
        }
        if let (Some(a), Some(b)) = (self.hash, other.hash) {
            return a != b || owner_changed;
        }
        self.size != other.size
            || self.mtime_nanos != other.mtime_nanos
            || self.mode & !SETID_BITS != other.mode & !SETID_BITS
            || owner_changed
    }
}

/// One directory's metadata including owner: Postgres insists `PGDATA` and its
/// subdirectories are owned by the user it runs as.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirMeta {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

impl DirMeta {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self {
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
        }
    }
}

/// A volume's contents keyed by `/`-separated path relative to the root.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub files: BTreeMap<String, FileMeta>,
    /// Directories, path to metadata. Tracked separately because an *empty*
    /// directory is implied by no file: a receiver that only `create_dir_all`s
    /// on the way to a file lacks them, and Postgres (`pg_notify`, `pg_replslot`,
    /// `pg_twophase`, ...) refuses to start without them (`could not open
    /// directory "pg_notify"`), which only surfaced on failover.
    #[serde(default)]
    pub dirs: BTreeMap<String, DirMeta>,
    /// The root's own metadata. Not a `dirs` entry since the walk skips the root.
    #[serde(default)]
    pub root: DirMeta,
}

/// The difference needed to turn `other` into `self`, sorted (`BTreeMap`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Diff {
    /// Only in `self`: send.
    pub added: Vec<String>,
    /// In both, content differs: send.
    pub changed: Vec<String>,
    /// Only in `other`: delete.
    pub removed: Vec<String>,
    /// Directories to create on `other`, parents first.
    pub added_dirs: Vec<String>,
    /// Directories only `other` has, children first.
    pub removed_dirs: Vec<String>,
    /// Directories on both sides whose mode, uid or gid differs.
    pub changed_dirs: Vec<String>,
    /// Root metadata, if it differs.
    pub root: Option<DirMeta>,
}

impl Manifest {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Fingerprint of everything `diff` compares: equal digests of no-hash
    /// manifests mean diffing finds nothing. Detects writes since last agreement.
    pub fn digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        let mut put = |bytes: &[u8]| {
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        };
        for (path, meta) in &self.files {
            put(path.as_bytes());
            put(&meta.uid.to_le_bytes());
            put(&meta.gid.to_le_bytes());
            if meta.is_symlink {
                put(b"l");
                put(meta.link_target.as_deref().unwrap_or("").as_bytes());
            } else {
                put(b"f");
                put(&meta.size.to_le_bytes());
                put(&meta.mtime_nanos.to_le_bytes());
                put(&meta.mode.to_le_bytes());
            }
        }
        put(b"dirs");
        for (path, meta) in &self.dirs {
            put(path.as_bytes());
            put(&meta.mode.to_le_bytes());
            put(&meta.uid.to_le_bytes());
            put(&meta.gid.to_le_bytes());
        }
        hasher.finalize().to_hex().to_string()
    }

    pub fn diff(&self, other: &Manifest) -> Diff {
        let mut diff = Diff::default();
        for (path, meta) in &self.files {
            match other.files.get(path) {
                None => diff.added.push(path.clone()),
                Some(other_meta) => {
                    if meta.differs_from(other_meta) {
                        diff.changed.push(path.clone());
                    }
                }
            }
        }
        for path in other.files.keys() {
            if !self.files.contains_key(path) {
                diff.removed.push(path.clone());
            }
        }
        for (path, meta) in &self.dirs {
            match other.dirs.get(path) {
                None => diff.added_dirs.push(path.clone()),
                Some(other_meta) if other_meta != meta => diff.changed_dirs.push(path.clone()),
                Some(_) => {}
            }
        }
        for path in other.dirs.keys() {
            if !self.dirs.contains_key(path) {
                diff.removed_dirs.push(path.clone());
            }
        }
        // Children first so each `remove_dir` sees an empty directory.
        diff.removed_dirs.reverse();
        if self.root != other.root {
            diff.root = Some(self.root);
        }
        diff
    }
}

/// Open the regular file `rel` below `root` without following a symlink in ANY
/// component. The sender reads volume files as root while containers can swap a
/// file or a parent directory for a symlink at any time, so every read goes
/// through here: each directory is opened with `O_NOFOLLOW|O_DIRECTORY` relative
/// to its parent's fd, the final file with `O_NOFOLLOW`, and the opened fd must
/// be a regular file. `root` itself is trusted (it may be a link to another
/// disk). A refused symlink is reported as `NotFound`, like a file that
/// vanished: the next scan sees the new type.
pub fn open_regular_beneath(root: &Path, rel: &str) -> std::io::Result<std::fs::File> {
    use nix::errno::Errno;
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::Mode;
    use std::io::{Error, ErrorKind};
    use std::os::fd::OwnedFd;

    let parts: Vec<&str> = rel
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    if parts.is_empty() || parts.contains(&"..") {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "not a path below the volume",
        ));
    }
    let mut dir: OwnedFd = std::fs::File::open(root)?.into();
    for (i, part) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let flags = if last {
            // NONBLOCK so a swapped-in fifo can't hang the open.
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC
        } else {
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC
        };
        let fd = openat(&dir, *part, flags, Mode::empty()).map_err(|errno| {
            if matches!(errno, Errno::ELOOP | Errno::ENOTDIR) {
                Error::new(ErrorKind::NotFound, "refusing to follow a symlink")
            } else {
                Error::from(errno)
            }
        })?;
        if last {
            let file = std::fs::File::from(fd);
            if !file.metadata()?.is_file() {
                return Err(Error::new(ErrorKind::NotFound, "not a regular file"));
            }
            return Ok(file);
        }
        dir = fd;
    }
    unreachable!("parts is non-empty")
}

/// Read size for [`hash_file_beneath`].
const HASH_CHUNK: usize = 1024 * 1024;

/// Streaming blake3 of a file. Reading whole files would need them resident:
/// a multi-gigabyte database relation or core dump OOM-kills an 8GB node.
pub fn hash_file_beneath(root: &Path, rel: &str) -> std::io::Result<[u8; 32]> {
    use std::io::Read;

    let mut file = open_regular_beneath(root, rel)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_CHUNK];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(*hasher.finalize().as_bytes())
}

fn mtime_nanos(meta: &std::fs::Metadata) -> i64 {
    meta.mtime() * 1_000_000_000 + meta.mtime_nsec()
}

/// Converts a `FileMeta` nanosecond timestamp to a `FileTime`, for every writer
/// that stamps a file with a wire-carried timestamp.
pub fn nanos_to_filetime(nanos: i64) -> filetime::FileTime {
    filetime::FileTime::from_unix_time(nanos / 1_000_000_000, (nanos % 1_000_000_000) as u32)
}

/// `scan`, moved off the async runtime.
///
/// A scan stats (and with `hash_content`, hashes) every file: seconds of
/// blocking work. Inline, it stalls a tokio worker, and since this process is
/// also a raft node it misses openraft heartbeats (deadline 375ms at the default
/// 500ms interval), gets marked unreachable, loses quorum and fences itself.
/// Giveaway: `Unreachable node: deadline has elapsed` with 0% packet loss.
pub async fn scan_off_runtime(root: PathBuf, hash_content: bool) -> Result<Manifest> {
    let name = root.display().to_string();
    tokio::task::spawn_blocking(move || scan(&root, hash_content))
        .await
        .map_err(|e| DriveError::Transfer {
            message: format!("scan of {name} did not run: {e}"),
        })?
}

/// Walk `root` into a manifest. Symlinks are recorded, not followed. Hashing
/// is only worth it for verification or rename detection. A file vanishing
/// mid-walk is left out rather than failing the scan.
///
/// Blocking: in async code use `scan_off_runtime`.
/// Whether an io error just means the path no longer exists.
pub fn vanished(err: Option<&std::io::Error>) -> bool {
    err.is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

pub fn scan(root: &Path, hash_content: bool) -> Result<Manifest> {
    scan_where(root, |_| hash_content)
}

/// Like `scan_off_runtime`, hashing only the files named in `hash_paths`.
pub async fn scan_hashing_off_runtime(root: PathBuf, hash_paths: Vec<String>) -> Result<Manifest> {
    let name = root.display().to_string();
    tokio::task::spawn_blocking(move || {
        let wanted: std::collections::BTreeSet<String> = hash_paths.into_iter().collect();
        scan_where(&root, |rel| wanted.contains(rel))
    })
    .await
    .map_err(|e| DriveError::Transfer {
        message: format!("scan of {name} did not run: {e}"),
    })?
}

/// `scan`, hashing the files (by path relative to `root`) `want_hash` accepts.
pub fn scan_where(root: &Path, want_hash: impl Fn(&str) -> bool) -> Result<Manifest> {
    let mut files = BTreeMap::new();
    let mut dirs = BTreeMap::new();

    if !root.exists() {
        return Ok(Manifest::default());
    }

    let root_meta = std::fs::symlink_metadata(root).map_err(|source| DriveError::Io {
        path: root.to_path_buf(),
        source,
    })?;

    let walk = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !(e.depth() == 1 && e.file_name() == SEED_STAGING));
    for entry in walk {
        let entry = match entry {
            Ok(entry) => entry,
            // Gone between listing and stat; running databases do this constantly.
            Err(e) if vanished(e.io_error()) => continue,
            Err(e) => {
                return Err(DriveError::Io {
                    path: e.path().unwrap_or(root).to_path_buf(),
                    source: std::io::Error::other(e),
                })
            }
        };
        let path = entry.path();
        if path == root {
            continue;
        }

        let file_type = entry.file_type();

        let rel = path
            .strip_prefix(root)
            .map_err(|_| DriveError::PathEscape {
                path: path.display().to_string(),
            })?
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");

        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if vanished(Some(&e)) => continue,
            Err(source) => {
                return Err(DriveError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            }
        };

        if file_type.is_dir() {
            dirs.insert(rel, DirMeta::from_metadata(&meta));
            continue;
        }

        if file_type.is_symlink() {
            let target = match std::fs::read_link(path) {
                Ok(target) => target,
                Err(e) if vanished(Some(&e)) => continue,
                Err(source) => {
                    return Err(DriveError::Io {
                        path: path.to_path_buf(),
                        source,
                    })
                }
            };
            files.insert(
                rel,
                FileMeta {
                    size: meta.size(),
                    mtime_nanos: mtime_nanos(&meta),
                    mode: meta.mode() & 0o7777,
                    uid: meta.uid(),
                    gid: meta.gid(),
                    is_symlink: true,
                    link_target: Some(target.to_string_lossy().to_string()),
                    hash: None,
                },
            );
            continue;
        }

        if !file_type.is_file() {
            // Sockets, fifos etc.: not replicable.
            continue;
        }

        let hash = if want_hash(&rel) {
            match hash_file_beneath(root, &rel) {
                Ok(hash) => Some(hash),
                Err(e) if vanished(Some(&e)) => continue,
                Err(source) => {
                    return Err(DriveError::Io {
                        path: path.to_path_buf(),
                        source,
                    })
                }
            }
        } else {
            None
        };

        files.insert(
            rel,
            FileMeta {
                size: meta.size(),
                mtime_nanos: mtime_nanos(&meta),
                mode: meta.mode() & 0o7777,
                uid: meta.uid(),
                gid: meta.gid(),
                is_symlink: false,
                link_target: None,
                hash,
            },
        );
    }

    Ok(Manifest {
        files,
        dirs,
        root: DirMeta::from_metadata(&root_meta),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn meta(size: u64, mtime: i64) -> FileMeta {
        FileMeta {
            size,
            mtime_nanos: mtime,
            mode: 0o644,
            ..Default::default()
        }
    }

    #[test]
    fn open_regular_beneath_refuses_symlinks_in_any_component() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("vol");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(root.join("real")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret"), b"secret").unwrap();
        fs::write(root.join("real/ok"), b"ok").unwrap();
        symlink(&outside, root.join("dirlink")).unwrap();
        symlink(outside.join("secret"), root.join("filelink")).unwrap();
        symlink(&outside, root.join("real/nested")).unwrap();

        assert!(open_regular_beneath(&root, "real/ok").is_ok());
        for rel in [
            "dirlink/secret",
            "filelink",
            "real/nested/secret",
            "real",
            "../outside/secret",
        ] {
            assert!(
                open_regular_beneath(&root, rel).is_err(),
                "{rel} must be refused"
            );
            assert!(
                hash_file_beneath(&root, rel).is_err(),
                "{rel} must not hash"
            );
        }
        let err = open_regular_beneath(&root, "dirlink/secret").unwrap_err();
        assert!(vanished(Some(&err)));
    }

    #[test]
    fn scan_where_hashes_only_the_accepted_files() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
        fs::write(tmp.path().join("b.txt"), b"world").unwrap();
        let manifest = scan_where(tmp.path(), |rel| rel == "a.txt").unwrap();
        assert!(manifest.files["a.txt"].hash.is_some());
        assert!(manifest.files["b.txt"].hash.is_none());
    }

    #[test]
    fn scan_skips_the_seed_staging_directory() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join(".clouduler-seed.json"), b"{}").unwrap();
        fs::create_dir(tmp.path().join(SEED_STAGING)).unwrap();
        fs::write(tmp.path().join(SEED_STAGING).join("image.tar"), b"x").unwrap();
        fs::create_dir(tmp.path().join("sub")).unwrap();
        fs::create_dir(tmp.path().join("sub").join(SEED_STAGING)).unwrap();
        let manifest = scan(tmp.path(), false).unwrap();
        let mut names: Vec<_> = manifest
            .files
            .keys()
            .chain(manifest.dirs.keys())
            .cloned()
            .collect();
        names.sort();
        assert_eq!(
            names,
            [".clouduler-seed.json", "sub", "sub/.clouduler-seed.tmp"]
        );
    }

    #[test]
    fn scan_finds_files_and_records_relative_paths() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
        fs::create_dir(tmp.path().join("sub")).unwrap();
        fs::write(tmp.path().join("sub/b.txt"), b"world").unwrap();

        let manifest = scan(tmp.path(), false).unwrap();
        assert_eq!(manifest.files.len(), 2);
        assert!(manifest.files.contains_key("a.txt"));
        assert!(manifest.files.contains_key("sub/b.txt"));
        assert_eq!(manifest.files["a.txt"].size, 5);
        assert!(manifest.files["a.txt"].hash.is_none());
    }

    #[test]
    fn scan_with_hashing_fills_in_the_hash() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
        let manifest = scan(tmp.path(), true).unwrap();
        assert_eq!(
            manifest.files["a.txt"].hash,
            Some(*blake3::hash(b"hello").as_bytes())
        );
    }

    #[test]
    fn scan_of_missing_root_is_an_empty_manifest() {
        let manifest = scan(Path::new("/does/not/exist"), false).unwrap();
        assert!(manifest.is_empty());
    }

    #[test]
    fn scan_records_symlinks_without_following_them() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("real.txt"), b"data").unwrap();
        std::os::unix::fs::symlink("real.txt", tmp.path().join("link")).unwrap();

        let manifest = scan(tmp.path(), false).unwrap();
        let link = &manifest.files["link"];
        assert!(link.is_symlink);
        assert_eq!(link.link_target.as_deref(), Some("real.txt"));
    }

    #[test]
    fn diff_finds_added_changed_and_removed() {
        let mut old = Manifest::default();
        old.files.insert("keep.txt".into(), meta(10, 100));
        old.files.insert("gone.txt".into(), meta(5, 100));
        old.files.insert("edit.txt".into(), meta(20, 100));

        let mut new = Manifest::default();
        new.files.insert("keep.txt".into(), meta(10, 100));
        new.files.insert("edit.txt".into(), meta(21, 200));
        new.files.insert("fresh.txt".into(), meta(1, 300));

        let diff = new.diff(&old);
        assert_eq!(diff.added, vec!["fresh.txt".to_string()]);
        assert_eq!(diff.changed, vec!["edit.txt".to_string()]);
        assert_eq!(diff.removed, vec!["gone.txt".to_string()]);
    }

    #[test]
    fn diff_is_empty_for_identical_manifests() {
        let mut m = Manifest::default();
        m.files.insert("a.txt".into(), meta(1, 1));
        let diff = m.diff(&m.clone());
        assert!(diff.added.is_empty() && diff.changed.is_empty() && diff.removed.is_empty());
    }

    #[test]
    fn diff_trusts_hash_over_stale_metadata_when_both_present() {
        let mut old = Manifest::default();
        let mut new = Manifest::default();
        let mut a = meta(10, 100);
        a.hash = Some([1u8; 32]);
        let mut b = meta(10, 100);
        b.hash = Some([2u8; 32]);
        old.files.insert("f".into(), a);
        new.files.insert("f".into(), b);

        // Same size and mtime, but hashes disagree: still a change.
        let diff = new.diff(&old);
        assert_eq!(diff.changed, vec!["f".to_string()]);
    }

    #[test]
    fn diff_mode_change_alone_counts_as_changed() {
        let mut old = Manifest::default();
        let mut new = Manifest::default();
        old.files.insert("f".into(), meta(10, 100));
        let mut changed_mode = meta(10, 100);
        changed_mode.mode = 0o600;
        new.files.insert("f".into(), changed_mode);

        let diff = new.diff(&old);
        assert_eq!(diff.changed, vec!["f".to_string()]);
    }

    #[test]
    fn diff_owner_change_alone_counts_as_changed() {
        let mut old = Manifest::default();
        let mut new = Manifest::default();
        old.files.insert("f".into(), meta(10, 100));
        let mut changed_owner = meta(10, 100);
        changed_owner.uid = 1001;
        new.files.insert("f".into(), changed_owner);

        let diff = new.diff(&old);
        assert_eq!(diff.changed, vec!["f".to_string()]);
    }

    #[test]
    fn diff_reports_a_dir_whose_owner_or_mode_drifted_as_changed_not_added() {
        let mut old = Manifest::default();
        let mut new = Manifest::default();
        old.dirs.insert(
            "sub".into(),
            DirMeta {
                mode: 0o755,
                uid: 1000,
                gid: 1000,
            },
        );
        new.dirs.insert(
            "sub".into(),
            DirMeta {
                mode: 0o750,
                uid: 1001,
                gid: 1000,
            },
        );

        let diff = new.diff(&old);
        assert_eq!(diff.changed_dirs, vec!["sub".to_string()]);
        assert!(diff.added_dirs.is_empty());
        assert!(diff.removed_dirs.is_empty());
    }

    #[test]
    fn digest_changes_exactly_when_a_diff_would_find_something() {
        let mut a = Manifest::default();
        a.files.insert("f".into(), meta(10, 100));
        let same = a.clone();
        assert_eq!(a.digest(), same.digest());

        let mut resized = a.clone();
        resized.files.insert("f".into(), meta(11, 100));
        assert_ne!(a.digest(), resized.digest());

        let mut touched = a.clone();
        touched.files.insert("f".into(), meta(10, 101));
        assert_ne!(a.digest(), touched.digest());

        let mut added = a.clone();
        added.files.insert("g".into(), meta(1, 1));
        assert_ne!(a.digest(), added.digest());

        let mut with_dir = a.clone();
        with_dir.dirs.insert("d".into(), DirMeta::default());
        assert_ne!(a.digest(), with_dir.digest());
    }

    #[test]
    fn diff_reports_root_metadata_only_when_it_differs() {
        let mut old = Manifest::default();
        let mut new = Manifest::default();
        old.root = DirMeta {
            mode: 0o755,
            uid: 1000,
            gid: 1000,
        };
        new.root = old.root;
        assert_eq!(new.diff(&old).root, None);

        new.root.uid = 1001;
        assert_eq!(new.diff(&old).root, Some(new.root));
    }

    #[test]
    fn scan_records_uid_gid_of_files_dirs_and_root() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
        fs::create_dir(tmp.path().join("sub")).unwrap();

        let manifest = scan(tmp.path(), false).unwrap();
        let want_uid = nix::unistd::getuid().as_raw();
        let want_gid = nix::unistd::getgid().as_raw();
        assert_eq!(manifest.files["a.txt"].uid, want_uid);
        assert_eq!(manifest.files["a.txt"].gid, want_gid);
        assert_eq!(manifest.dirs["sub"].uid, want_uid);
        assert_eq!(manifest.root.uid, want_uid);
    }
}
