//! Directory-fd relative, non-following mutations for the receive side.
//!
//! The receiver runs as root and writes into volumes containers can modify
//! concurrently. Checking ancestors with `symlink_metadata` and then mutating
//! through the path string leaves a window in which a container swaps an ancestor
//! for a symlink. Everything here instead walks the path one component at a time
//! with `openat(O_NOFOLLOW|O_DIRECTORY)` from the volume root's fd and does the
//! final operation (`mkdirat`, `renameat`, `unlinkat`, ...) relative to the parent
//! fd, so a symlink planted at any point is refused rather than followed. The read
//! side's counterpart is `scan::open_regular_beneath`.
//!
//! The volume root itself is trusted (it may be a symlink to another disk).
//! All functions block: call them from the blocking pool.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{openat, renameat, AtFlags, OFlag};
use nix::sys::stat::{fstatat, mkdirat, utimensat, Mode, SFlag, UtimensatFlags};
use nix::sys::time::TimeSpec;
use nix::unistd::{fchownat, symlinkat, unlinkat, Gid, Uid, UnlinkatFlags};

use crate::error::{DriveError, Result};

const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;

/// The mode actually applied for a replicated entry.
///
/// The sender announces the mode and we run as root: a peer (or a tampered
/// volume on a peer) could otherwise plant a setuid-root binary on this node's
/// disk. Replicated volumes are data for containers, which have no use for the
/// bit, so setuid is dropped everywhere and setgid from non-directories.
/// Directories keep setgid (group inheritance). Whether the sender's own file
/// "legitimately" carried it can't be told from the wire, so it is never kept;
/// `Manifest::diff` ignores these bits so a stripped file is not re-sent forever.
pub fn sanitize_mode(mode: u32, is_dir: bool) -> u32 {
    let mut mode = mode & 0o7777 & !S_ISUID;
    if !is_dir {
        mode &= !S_ISGID;
    }
    mode
}

fn ioe(path: &str, e: impl Into<io::Error>) -> DriveError {
    DriveError::Io {
        path: PathBuf::from(path),
        source: e.into(),
    }
}

fn escape(rel: &str) -> DriveError {
    DriveError::PathEscape {
        path: rel.to_string(),
    }
}

fn dir_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC
}

/// Components of `rel`, validated like `resolve_relative`. `"."` (the volume root) is
/// an empty list.
pub fn parts(rel: &str) -> Result<Vec<&str>> {
    if rel.is_empty() {
        return Err(escape(rel));
    }
    if rel == "." {
        return Ok(Vec::new());
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == ".." || p.contains('\0'))
    {
        return Err(escape(rel));
    }
    Ok(parts)
}

fn is_symlink_at(dir: &impl AsFd, name: &str) -> bool {
    fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW)
        .map(|st| st.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFLNK.bits())
        .unwrap_or(false)
}

/// An open volume root.
pub struct Volume {
    fd: OwnedFd,
    root: PathBuf,
}

impl Volume {
    pub fn open(root: &Path) -> Result<Volume> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags_dir()
            .open(root)
            .map_err(|source| DriveError::Io {
                path: root.to_path_buf(),
                source,
            })?;
        Ok(Volume {
            fd: file.into(),
            root: root.to_path_buf(),
        })
    }

    /// Stamp the volume root itself (it is trusted, so it may be a link).
    pub fn stamp_root(&self, mode: u32, uid: u32, gid: u32) -> Result<()> {
        let root = self.root.display().to_string();
        let fd = self.fd.try_clone().map_err(|e| ioe(&root, e))?;
        chmod_chown_fd(&File::from(fd), mode, uid, gid, true).map_err(|e| ioe(&root, e))
    }

    /// Walk to the directory holding `rel` without following any symlink, and
    /// return it with the final component. `create` makes missing ancestors;
    /// otherwise a missing one is `Ok(None)`. A symlinked ancestor is
    /// `PathEscape`. `rel == "."` has no parent: callers handle the root.
    pub fn parent(&self, rel: &str, create: bool) -> Result<Option<Parent>> {
        let parts = parts(rel)?;
        let Some((name, ancestors)) = parts.split_last() else {
            return Err(escape(rel));
        };
        let mut dir = self.fd.try_clone().map_err(|e| ioe(rel, e))?;
        for part in ancestors {
            match open_child_dir(&dir, part, create, rel)? {
                Some(child) => dir = child,
                None => return Ok(None),
            }
        }
        Ok(Some(Parent {
            dir,
            name: (*name).to_string(),
            rel: rel.to_string(),
        }))
    }

    /// Free bytes for unprivileged-or-not writes on the volume's filesystem.
    pub fn available_bytes(&self) -> Result<u64> {
        let st = nix::sys::statvfs::fstatvfs(&self.fd)
            .map_err(|e| ioe(&self.root.display().to_string(), e))?;
        Ok((st.blocks_available() as u64).saturating_mul(st.fragment_size() as u64))
    }
}

trait DirFlagsExt {
    fn custom_flags_dir(&mut self) -> &mut Self;
}

impl DirFlagsExt for std::fs::OpenOptions {
    fn custom_flags_dir(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.custom_flags((OFlag::O_DIRECTORY | OFlag::O_CLOEXEC).bits())
    }
}

fn open_child_dir(
    dir: &impl AsFd,
    part: &str,
    create: bool,
    rel: &str,
) -> Result<Option<OwnedFd>> {
    let mut created = false;
    loop {
        match openat(dir, part, dir_flags(), Mode::empty()) {
            Ok(fd) => return Ok(Some(fd)),
            Err(Errno::ENOENT) if create && !created => {
                match mkdirat(dir, part, Mode::from_bits_truncate(0o755)) {
                    Ok(()) | Err(Errno::EEXIST) => created = true,
                    Err(e) => return Err(ioe(rel, e)),
                }
            }
            Err(Errno::ENOENT) => return Ok(None),
            Err(e @ (Errno::ELOOP | Errno::ENOTDIR)) => {
                if is_symlink_at(dir, part) {
                    return Err(escape(rel));
                }
                // A file where a directory should be: holds nothing to read or
                // delete, and can't be written under.
                return if create { Err(ioe(rel, e)) } else { Ok(None) };
            }
            Err(e) => return Err(ioe(rel, e)),
        }
    }
}

/// The directory holding one entry, plus the entry's name in it.
pub struct Parent {
    dir: OwnedFd,
    name: String,
    rel: String,
}

impl Parent {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// A hidden same-directory name for the temp file of this entry, so the final
    /// rename is atomic.
    pub fn temp_name(&self) -> String {
        format!(".{}.tmp-{}", self.name, std::process::id())
    }

    fn err(&self, e: impl Into<io::Error>) -> DriveError {
        ioe(&self.rel, e)
    }

    /// Create the temp file fresh (0600): a leftover is unlinked first (a symlink
    /// is removed, not followed) and the open refuses a link or an existing file.
    pub fn create_temp(&self, tmp: &str) -> Result<File> {
        self.remove_temp(tmp);
        let fd = openat(
            &self.dir,
            tmp,
            OFlag::O_WRONLY
                | OFlag::O_CREAT
                | OFlag::O_EXCL
                | OFlag::O_NOFOLLOW
                | OFlag::O_CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|e| self.err(e))?;
        Ok(File::from(fd))
    }

    /// Best-effort unlink of a temp name; a missing one is the normal case.
    pub fn remove_temp(&self, tmp: &str) {
        if let Err(e) = unlinkat(&self.dir, tmp, UnlinkatFlags::NoRemoveDir) {
            if e != Errno::ENOENT {
                tracing::warn!(path = %self.rel, error = %e, "removing a temp file failed");
            }
        }
    }

    /// A real directory at the entry where the sender has a file: remove the tree
    /// (rename of a file over a directory fails with EISDIR). A symlink is left for
    /// the rename to replace.
    pub fn clear_dir_in_the_way(&self) -> Result<()> {
        match fstatat(&self.dir, self.name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(st) if st.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFDIR.bits() => {
                remove_tree_at(&self.dir, &self.name).map_err(|e| self.err(e))
            }
            _ => Ok(()),
        }
    }

    /// Move the finished temp over the entry.
    pub fn commit_temp(&self, tmp: &str) -> Result<()> {
        self.clear_dir_in_the_way()?;
        renameat(&self.dir, tmp, &self.dir, self.name.as_str()).map_err(|e| self.err(e))
    }

    /// Create a symlink at the temp name, owned like the sender's.
    pub fn create_temp_symlink(&self, tmp: &str, target: &str, uid: u32, gid: u32) -> Result<()> {
        self.remove_temp(tmp);
        symlinkat(target, &self.dir, tmp).map_err(|e| self.err(e))?;
        fchownat(
            &self.dir,
            tmp,
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(|e| self.err(e))
    }

    /// The entry's content as a delta base: `None` when missing, a link, not a
    /// regular file or over `cap`.
    pub fn read_base(&self, cap: u64) -> Option<Vec<u8>> {
        let fd = openat(
            &self.dir,
            self.name.as_str(),
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let file = File::from(fd);
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > cap {
            return None;
        }
        let mut data = Vec::with_capacity(meta.len() as usize);
        file.take(cap + 1).read_to_end(&mut data).ok()?;
        (data.len() as u64 <= cap).then_some(data)
    }

    /// Unlink the entry (not a directory). Returns `false` when it is one.
    pub fn unlink(&self) -> Result<bool> {
        match unlinkat(&self.dir, self.name.as_str(), UnlinkatFlags::NoRemoveDir) {
            Ok(()) | Err(Errno::ENOENT | Errno::ENOTDIR) => Ok(true),
            Err(Errno::EISDIR) => Ok(false),
            Err(e) => Err(self.err(e)),
        }
    }

    /// Non-recursive `rmdir`; fails on a non-empty or busy directory.
    pub fn rmdir(&self) -> io::Result<()> {
        unlinkat(&self.dir, self.name.as_str(), UnlinkatFlags::RemoveDir).map_err(io::Error::from)
    }

    /// Make the entry a directory with the sender's metadata, replacing a file or
    /// symlink in the way.
    pub fn make_dir(&self, mode: u32, uid: u32, gid: u32) -> Result<()> {
        if let Ok(st) = fstatat(&self.dir, self.name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            if st.st_mode & SFlag::S_IFMT.bits() != SFlag::S_IFDIR.bits() {
                unlinkat(&self.dir, self.name.as_str(), UnlinkatFlags::NoRemoveDir)
                    .map_err(|e| self.err(e))?;
            }
        }
        match mkdirat(&self.dir, self.name.as_str(), Mode::from_bits_truncate(0o755)) {
            Ok(()) | Err(Errno::EEXIST) => {}
            Err(e) => return Err(self.err(e)),
        }
        self.set_dir_meta(mode, uid, gid)
    }

    /// chmod/chown an existing directory, never through a symlink.
    pub fn set_dir_meta(&self, mode: u32, uid: u32, gid: u32) -> Result<()> {
        let fd = match openat(&self.dir, self.name.as_str(), dir_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(e @ (Errno::ELOOP | Errno::ENOTDIR)) => {
                return Err(if is_symlink_at(&self.dir, &self.name) {
                    escape(&self.rel)
                } else {
                    self.err(e)
                })
            }
            Err(e) => return Err(self.err(e)),
        };
        chmod_chown_fd(&File::from(fd), mode, uid, gid, true).map_err(|e| self.err(e))
    }

    /// Stamp mode, owner and mtime on a file or symlink without following a link:
    /// a symlink gets `lchown` and link times only.
    pub fn stamp(&self, mode: u32, uid: u32, gid: u32, mtime: filetime::FileTime) -> Result<()> {
        let opened = openat(
            &self.dir,
            self.name.as_str(),
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        );
        match opened {
            Ok(fd) => {
                let file = File::from(fd);
                let is_dir = file.metadata().map_err(|e| self.err(e))?.is_dir();
                chmod_chown_fd(&file, mode, uid, gid, is_dir).map_err(|e| self.err(e))?;
                filetime::set_file_handle_times(&file, Some(mtime), Some(mtime))
                    .map_err(|e| self.err(e))
            }
            Err(Errno::ELOOP) => {
                fchownat(
                    &self.dir,
                    self.name.as_str(),
                    Some(Uid::from_raw(uid)),
                    Some(Gid::from_raw(gid)),
                    AtFlags::AT_SYMLINK_NOFOLLOW,
                )
                .map_err(|e| self.err(e))?;
                let ts = TimeSpec::new(mtime.unix_seconds(), i64::from(mtime.nanoseconds()));
                utimensat(
                    &self.dir,
                    self.name.as_str(),
                    &ts,
                    &ts,
                    UtimensatFlags::NoFollowSymlink,
                )
                .map_err(|e| self.err(e))
            }
            Err(e) => Err(self.err(e)),
        }
    }

    /// `renameat` this entry to `to`'s, both relative to their own parent fds.
    /// `Ok(false)` when the source is gone.
    pub fn rename_to(&self, to: &Parent) -> Result<bool> {
        to.clear_dir_in_the_way()?;
        match renameat(
            &self.dir,
            self.name.as_str(),
            &to.dir,
            to.name.as_str(),
        ) {
            Ok(()) => Ok(true),
            Err(Errno::ENOENT) => Ok(false),
            Err(e) => Err(to.err(e)),
        }
    }
}

/// Stamp mode (sanitized) and owner through an open handle.
pub fn chmod_chown_fd(file: &File, mode: u32, uid: u32, gid: u32, is_dir: bool) -> io::Result<()> {
    file.set_permissions(std::fs::Permissions::from_mode(sanitize_mode(
        mode, is_dir,
    )))?;
    std::os::unix::fs::fchown(file, Some(uid), Some(gid))
}

/// Remove `name` under `dir` recursively without following a symlink anywhere.
fn remove_tree_at(dir: &impl AsFd, name: &str) -> io::Result<()> {
    let fd = openat(dir, name, dir_flags(), Mode::empty())?;
    let mut handle = Dir::from_fd(fd)?;
    let mut entries = Vec::new();
    for entry in handle.iter() {
        let entry = entry?;
        let file_name = entry.file_name();
        if file_name.to_bytes() == b"." || file_name.to_bytes() == b".." {
            continue;
        }
        entries.push(file_name.to_owned());
    }
    for entry in entries {
        let st = fstatat(&handle, entry.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW)?;
        if st.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFDIR.bits() {
            remove_tree_at(&handle, &entry.to_string_lossy())?;
        } else {
            unlinkat(&handle, entry.as_c_str(), UnlinkatFlags::NoRemoveDir)?;
        }
    }
    drop(handle);
    unlinkat(dir, name, UnlinkatFlags::RemoveDir)?;
    Ok(())
}
