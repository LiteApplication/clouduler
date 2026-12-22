//! Filling a drive volume from the image directory it is mounted over, the way
//! a docker named volume is filled the first time it is used.
//!
//! The content comes from a throw-away container created (never started) from
//! the image, so it is the image's own files and not whatever the volume hides.
//! A marker file in the volume root records what was copied, so the decision
//! travels with the volume: replication, failover and migration carry it along
//! and the new node does not copy again.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bollard::query_parameters::DownloadFromContainerOptionsBuilder;
use futures::StreamExt;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tracing::{info, warn};

use crate::client::Docker;
use crate::container::ContainerSpec;
use crate::error::{classify, DockerError, Result};

/// Written in the volume root. Holds who seeded the volume, from which image,
/// and whether the copy finished.
pub const SEED_MARKER: &str = ".clouduler-seed.json";
/// Scratch directory in the volume root, on the same filesystem as the volume
/// so the final move is a rename.
const SEED_STAGING: &str = ".clouduler-seed.tmp"; // keep in step with cl_drive::scan::SEED_STAGING

/// One drive volume to fill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeSeed {
    /// The volume's directory on this node.
    pub host_path: String,
    /// Where it is mounted in the container, which is also the image
    /// directory the content comes from.
    pub container_path: String,
    pub mode: SeedMode,
    /// The service seeding it. A volume several services mount is only
    /// refreshed by the service that seeded it.
    pub service: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedMode {
    /// Only while the volume is empty.
    Empty,
    /// Also again whenever the image changes.
    OnImageChange,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    Seed,
    Skip(&'static str),
}

/// One seed at a time per node: replicas and services starting together must
/// not both fill the same volume.
static SEED_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn io_err(e: std::io::Error) -> DockerError {
    DockerError::Other(e.to_string())
}

fn read_marker(dir: &Path) -> Option<Value> {
    let bytes = std::fs::read(dir.join(SEED_MARKER)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_marker(dir: &Path, service: &str, image_id: &str, complete: bool) -> std::io::Result<()> {
    let tmp = dir.join(format!("{SEED_MARKER}.new"));
    let body = json!({ "service": service, "image_id": image_id, "complete": complete });
    std::fs::write(&tmp, serde_json::to_vec_pretty(&body).unwrap_or_default())?;
    std::fs::rename(tmp, dir.join(SEED_MARKER))
}

/// Entries that belong to the user's data: everything but our own files and
/// the filesystem's.
fn is_ours(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    name == SEED_MARKER
        || name == format!("{SEED_MARKER}.new")
        || name == SEED_STAGING
        || name == "lost+found"
}

fn has_content(dir: &Path) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(dir)? {
        if !is_ours(&entry?.file_name()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn decide(dir: &Path, seed: &VolumeSeed, image_id: &str) -> std::io::Result<Decision> {
    // A volume nobody has mounted yet has no directory: docker would create it
    // at the bind mount, which comes after the seed.
    std::fs::create_dir_all(dir)?;
    match read_marker(dir) {
        Some(marker) => {
            if marker["complete"].as_bool() != Some(true) {
                // A copy that did not finish (crash, full disk): ours to redo.
                return Ok(Decision::Seed);
            }
            if seed.mode == SeedMode::Empty {
                return Ok(Decision::Skip("already seeded"));
            }
            if marker["service"].as_str() != Some(seed.service.as_str()) {
                return Ok(Decision::Skip("seeded by another service"));
            }
            if marker["image_id"].as_str() == Some(image_id) {
                return Ok(Decision::Skip("image unchanged"));
            }
            Ok(Decision::Seed)
        }
        None if has_content(dir)? => Ok(Decision::Skip("volume already has content")),
        None => Ok(Decision::Seed),
    }
}

fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

/// Unpack docker's archive of the image directory into the staging directory
/// and return the directory that holds the image's files.
fn unpack_archive(archive: &Path, staging: &Path) -> Result<PathBuf> {
    let file = std::fs::File::open(archive).map_err(io_err)?;
    let mut tar = tar::Archive::new(file);
    tar.set_preserve_permissions(true);
    tar.set_unpack_xattrs(true);
    // Without this every file lands owned by the daemon (root), and an app
    // running as the image's own user cannot write to its seeded volume.
    // Only root may chown, so anywhere else the owner is left alone.
    tar.set_preserve_ownerships(running_as_root());
    let out = staging.join("x");
    std::fs::create_dir_all(&out).map_err(io_err)?;
    tar.unpack(&out).map_err(io_err)?;
    let mut top = std::fs::read_dir(&out)
        .map_err(io_err)?
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(io_err)?;
    match (top.pop(), top.is_empty()) {
        (Some(only), true) if only.file_type().map_err(io_err)?.is_dir() => Ok(only.path()),
        _ => Err(DockerError::Other(
            "the image path is not a directory".to_string(),
        )),
    }
}

/// Symlinks followed before giving up, like the kernel's own limit.
const MAX_LINK_HOPS: usize = 40;

/// Where the archive's only entry points, when that entry is a symlink:
/// docker archives a symlinked path as the link itself.
fn symlink_target(archive: &Path) -> std::io::Result<Option<String>> {
    let mut tar = tar::Archive::new(std::fs::File::open(archive)?);
    let Some(entry) = tar.entries()?.next() else {
        return Ok(None);
    };
    let entry = entry?;
    if entry.header().entry_type() != tar::EntryType::Symlink {
        return Ok(None);
    }
    Ok(entry
        .link_name()?
        .map(|target| target.to_string_lossy().into_owned()))
}

/// The absolute path a symlink at `link` with the given target leads to.
fn resolve_link(link: &str, target: &str) -> String {
    let joined = if target.starts_with('/') {
        PathBuf::from(target)
    } else {
        Path::new(link)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
    };
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for part in joined.components() {
        match part {
            std::path::Component::Normal(p) => parts.push(p.to_os_string()),
            std::path::Component::ParentDir => {
                parts.pop();
            }
            _ => {}
        }
    }
    let mut out = String::new();
    for p in parts {
        out.push('/');
        out.push_str(&p.to_string_lossy());
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Empty the volume (keeping our own files), then move the unpacked content in
/// and give the volume's root the image directory's owner and mode.
fn install(
    dir: &Path,
    staging: &Path,
    source: &Path,
    seed: &VolumeSeed,
    image_id: &str,
) -> Result<()> {
    write_marker(dir, &seed.service, image_id, false).map_err(io_err)?;
    for entry in std::fs::read_dir(dir).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        if is_ours(&entry.file_name()) {
            continue;
        }
        let path = entry.path();
        if entry.file_type().map_err(io_err)?.is_dir() {
            std::fs::remove_dir_all(&path).map_err(io_err)?;
        } else {
            std::fs::remove_file(&path).map_err(io_err)?;
        }
    }
    for entry in std::fs::read_dir(source).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        std::fs::rename(entry.path(), dir.join(entry.file_name())).map_err(io_err)?;
    }
    {
        use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
        if let Ok(meta) = std::fs::metadata(source) {
            if let Err(e) = chown(dir, Some(meta.uid()), Some(meta.gid())) {
                warn!(volume = %dir.display(), error = %e, "cannot copy the image directory's owner");
            }
            let mode = std::fs::Permissions::from_mode(meta.mode() & 0o7777);
            if let Err(e) = std::fs::set_permissions(dir, mode) {
                warn!(volume = %dir.display(), error = %e, "cannot copy the image directory's mode");
            }
        }
    }
    let _ = std::fs::remove_dir_all(staging);
    write_marker(dir, &seed.service, image_id, true).map_err(io_err)
}

impl Docker {
    /// Fill each volume in `seeds` from `image`, where its mode says to. Run
    /// before the container that mounts them is created, and only on the node
    /// that is about to run it: the volume is then the primary copy.
    pub async fn seed_volumes(&self, image: &str, seeds: &[VolumeSeed]) -> Result<()> {
        for seed in seeds {
            let _guard = SEED_LOCK.lock().await;
            self.seed_one(image, seed).await?;
        }
        Ok(())
    }

    async fn seed_one(&self, image: &str, seed: &VolumeSeed) -> Result<()> {
        let dir = PathBuf::from(&seed.host_path);
        let image_id = self
            .inner
            .inspect_image(image)
            .await
            .map_err(classify)?
            .id
            .unwrap_or_default();
        let decision = {
            let (dir, seed, image_id) = (dir.clone(), seed.clone(), image_id.clone());
            tokio::task::spawn_blocking(move || decide(&dir, &seed, &image_id))
                .await
                .map_err(|e| DockerError::Other(e.to_string()))?
                .map_err(io_err)?
        };
        if let Decision::Skip(why) = decision {
            info!(volume = %seed.host_path, reason = why, "not seeding");
            return Ok(());
        }
        info!(volume = %seed.host_path, path = %seed.container_path, %image, "seeding the volume from the image");

        let staging = dir.join(SEED_STAGING);
        let archive = staging.join("image.tar");
        {
            let staging = staging.clone();
            tokio::task::spawn_blocking(move || {
                let _ = std::fs::remove_dir_all(&staging);
                std::fs::create_dir_all(&staging)
            })
            .await
            .map_err(|e| DockerError::Other(e.to_string()))?
            .map_err(io_err)?;
        }
        let result = self
            .fetch_following_links(image, &seed.container_path, &archive)
            .await;
        let result = match result {
            Ok(()) => {
                let (dir, staging, seed, image_id) =
                    (dir.clone(), staging.clone(), seed.clone(), image_id);
                tokio::task::spawn_blocking(move || {
                    let source = unpack_archive(&archive, &staging)?;
                    install(&dir, &staging, &source, &seed, &image_id)
                })
                .await
                .map_err(|e| DockerError::Other(e.to_string()))?
            }
            Err(e) => Err(e),
        };
        let _ = tokio::fs::remove_dir_all(&staging).await;
        match result {
            // The image has nothing there: docker would give an empty volume too.
            Err(DockerError::NotFound(_)) => {
                warn!(volume = %seed.host_path, path = %seed.container_path, "the image has no such directory, nothing to seed");
                Ok(())
            }
            other => other,
        }
    }

    /// Like `fetch_image_dir`, but when `path` is a symlink in the image, fetch
    /// what it points to, as docker does when it fills a named volume.
    async fn fetch_following_links(&self, image: &str, path: &str, out: &Path) -> Result<()> {
        let mut path = path.to_string();
        for _ in 0..MAX_LINK_HOPS {
            self.fetch_image_dir(image, &path, out).await?;
            let archive = out.to_path_buf();
            let target = tokio::task::spawn_blocking(move || symlink_target(&archive))
                .await
                .map_err(|e| DockerError::Other(e.to_string()))?
                .map_err(io_err)?;
            match target {
                Some(target) => path = resolve_link(&path, &target),
                None => return Ok(()),
            }
        }
        Err(DockerError::Other(format!(
            "the image path {path} is a chain of too many symlinks"
        )))
    }

    /// Write docker's tar of `path` in `image` to `out`, through a container
    /// that is created and removed but never started.
    async fn fetch_image_dir(&self, image: &str, path: &str, out: &Path) -> Result<()> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let name = format!("clouduler-seed-{}-{nanos}", std::process::id());
        self.create(&ContainerSpec {
            name: name.clone(),
            image: image.to_string(),
            oneoff: true,
            ..Default::default()
        })
        .await?;
        let copied = async {
            let options = DownloadFromContainerOptionsBuilder::default()
                .path(path)
                .build();
            let mut stream = Box::pin(self.inner.download_from_container(&name, Some(options)));
            let mut file = tokio::fs::File::create(out).await.map_err(io_err)?;
            while let Some(chunk) = stream.next().await {
                file.write_all(&chunk.map_err(classify)?)
                    .await
                    .map_err(io_err)?;
            }
            file.flush().await.map_err(io_err)
        }
        .await;
        if let Err(e) = self.remove(&name, true).await {
            warn!(container = %name, error = %e, "cannot remove the seed container");
        }
        copied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(dir: &Path, mode: SeedMode, service: &str) -> VolumeSeed {
        VolumeSeed {
            host_path: dir.display().to_string(),
            container_path: "/opt/app".to_string(),
            mode,
            service: service.to_string(),
        }
    }

    fn tar_of(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_mode(0o750);
        dir.set_size(0);
        b.append_data(&mut dir, "app/", std::io::empty()).unwrap();
        for (name, body, mode) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(*mode);
            b.append_data(&mut h, format!("app/{name}"), *body).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn a_volume_directory_that_does_not_exist_yet_is_seeded() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("fast").join("new-volume");
        let s = seed(&dir, SeedMode::Empty, "web");
        assert_eq!(decide(&dir, &s, "sha256:a").unwrap(), Decision::Seed);
        assert!(dir.is_dir());
    }

    #[test]
    fn a_symlinked_image_path_is_followed() {
        let d = tempfile::tempdir().unwrap();
        let archive = d.path().join("l.tar");
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        b.append_link(&mut h, "app", "../srv/app").unwrap();
        std::fs::write(&archive, b.into_inner().unwrap()).unwrap();
        let target = symlink_target(&archive).unwrap().unwrap();
        assert_eq!(resolve_link("/opt/app", &target), "/srv/app");
        assert_eq!(resolve_link("/opt/app", "/data"), "/data");
        assert_eq!(resolve_link("/app", "../../x"), "/x");

        std::fs::write(&archive, tar_of(&[("f", b"x", 0o644)])).unwrap();
        assert_eq!(symlink_target(&archive).unwrap(), None);
    }

    #[test]
    fn an_empty_volume_is_seeded_and_one_with_data_is_not() {
        let d = tempfile::tempdir().unwrap();
        let s = seed(d.path(), SeedMode::Empty, "web");
        assert_eq!(decide(d.path(), &s, "sha256:a").unwrap(), Decision::Seed);
        // Our own files and lost+found do not count as content.
        std::fs::create_dir(d.path().join("lost+found")).unwrap();
        assert_eq!(decide(d.path(), &s, "sha256:a").unwrap(), Decision::Seed);
        std::fs::write(d.path().join("data"), b"x").unwrap();
        assert!(matches!(
            decide(d.path(), &s, "sha256:a").unwrap(),
            Decision::Skip(_)
        ));
    }

    #[test]
    fn a_finished_seed_is_not_repeated_unless_the_image_changes() {
        let d = tempfile::tempdir().unwrap();
        write_marker(d.path(), "web", "sha256:a", true).unwrap();
        std::fs::write(d.path().join("data"), b"x").unwrap();
        let once = seed(d.path(), SeedMode::Empty, "web");
        assert!(matches!(
            decide(d.path(), &once, "sha256:b").unwrap(),
            Decision::Skip(_)
        ));
        let follow = seed(d.path(), SeedMode::OnImageChange, "web");
        assert!(matches!(
            decide(d.path(), &follow, "sha256:a").unwrap(),
            Decision::Skip(_)
        ));
        assert_eq!(
            decide(d.path(), &follow, "sha256:b").unwrap(),
            Decision::Seed
        );
        let other = seed(d.path(), SeedMode::OnImageChange, "worker");
        assert!(matches!(
            decide(d.path(), &other, "sha256:b").unwrap(),
            Decision::Skip(_)
        ));
    }

    #[test]
    fn an_unfinished_seed_is_redone() {
        let d = tempfile::tempdir().unwrap();
        write_marker(d.path(), "web", "sha256:a", false).unwrap();
        std::fs::write(d.path().join("half"), b"x").unwrap();
        let s = seed(d.path(), SeedMode::Empty, "web");
        assert_eq!(decide(d.path(), &s, "sha256:a").unwrap(), Decision::Seed);
    }

    #[test]
    fn install_replaces_the_content_and_keeps_modes() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let vol = d.path().join("vol");
        let staging = vol.join(SEED_STAGING);
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(vol.join("stale"), b"old").unwrap();
        let archive = staging.join("image.tar");
        std::fs::write(
            &archive,
            tar_of(&[("run.sh", b"#!/bin/sh\n", 0o755), ("conf", b"k=v", 0o600)]),
        )
        .unwrap();
        let s = seed(&vol, SeedMode::OnImageChange, "web");
        let source = unpack_archive(&archive, &staging).unwrap();
        install(&vol, &staging, &source, &s, "sha256:b").unwrap();

        assert!(!vol.join("stale").exists());
        assert_eq!(std::fs::read(vol.join("conf")).unwrap(), b"k=v");
        let mode = |p: &str| std::fs::metadata(vol.join(p)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode("run.sh"), 0o755);
        assert_eq!(mode("conf"), 0o600);
        assert_eq!(
            std::fs::metadata(&vol).unwrap().permissions().mode() & 0o7777,
            0o750
        );
        assert!(!staging.exists());
        assert_eq!(
            decide(&vol, &s, "sha256:b").unwrap(),
            Decision::Skip("image unchanged")
        );
        assert_eq!(decide(&vol, &s, "sha256:c").unwrap(), Decision::Seed);
    }

    #[test]
    fn unpacking_keeps_the_owner_of_the_image_files() {
        use std::os::unix::fs::MetadataExt;
        if !running_as_root() {
            return; // only root can chown
        }
        let d = tempfile::tempdir().unwrap();
        let archive = d.path().join("a.tar");
        let mut b = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_mode(0o750);
        dir.set_size(0);
        dir.set_uid(1234);
        dir.set_gid(4321);
        b.append_data(&mut dir, "app/", std::io::empty()).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_size(1);
        h.set_mode(0o644);
        h.set_uid(1234);
        h.set_gid(4321);
        b.append_data(&mut h, "app/f", &b"x"[..]).unwrap();
        std::fs::write(&archive, b.into_inner().unwrap()).unwrap();
        let source = unpack_archive(&archive, &d.path().join("st")).unwrap();
        let m = std::fs::metadata(source.join("f")).unwrap();
        assert_eq!((m.uid(), m.gid()), (1234, 4321));
        let m = std::fs::metadata(&source).unwrap();
        assert_eq!((m.uid(), m.gid()), (1234, 4321));
    }

    #[test]
    fn an_archive_of_a_file_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let archive = d.path().join("a.tar");
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(1);
        h.set_mode(0o644);
        b.append_data(&mut h, "file", &b"x"[..]).unwrap();
        std::fs::write(&archive, b.into_inner().unwrap()).unwrap();
        assert!(unpack_archive(&archive, &d.path().join("st")).is_err());
    }
}
