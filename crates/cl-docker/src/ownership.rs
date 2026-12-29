//! Owner and mode of a volume's root, set on the host before a container starts.

use std::fs::{OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{fchown, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use nix::libc::{O_DIRECTORY, O_NOFOLLOW};

use crate::error::{DockerError, Result};

/// What a volume's root should look like. `None` leaves that part as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeOwnership {
    pub host_path: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: Option<u32>,
}

/// Creates a missing volume directory, as docker would at the bind mount.
/// The contents are left alone.
pub fn apply_volume_ownership(volumes: &[VolumeOwnership]) -> Result<()> {
    for volume in volumes {
        apply(volume).map_err(|e| {
            DockerError::Other(format!(
                "cannot set the owner or mode of {}: {e}",
                volume.host_path
            ))
        })?;
    }
    Ok(())
}

fn apply(volume: &VolumeOwnership) -> io::Result<()> {
    let path = Path::new(&volume.host_path);
    std::fs::create_dir_all(path)?;
    // A symlink planted by a container must not redirect a root chown.
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(O_DIRECTORY | O_NOFOLLOW)
        .open(path)?;
    fchown(&dir, volume.uid, volume.gid)?;
    // After the chown, which clears the setuid and setgid bits.
    if let Some(mode) = volume.mode {
        dir.set_permissions(Permissions::from_mode(mode))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume(path: &Path, mode: u32) -> VolumeOwnership {
        VolumeOwnership {
            host_path: path.display().to_string(),
            uid: None,
            gid: None,
            mode: Some(mode),
        }
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn creates_the_root_and_resets_its_mode_each_time() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("db");
        apply_volume_ownership(&[volume(&root, 0o700)]).unwrap();
        assert_eq!(mode_of(&root), 0o700);
        std::fs::set_permissions(&root, Permissions::from_mode(0o755)).unwrap();
        apply_volume_ownership(&[volume(&root, 0o700)]).unwrap();
        assert_eq!(mode_of(&root), 0o700);
    }

    #[test]
    fn refuses_a_symlinked_root() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, Permissions::from_mode(0o755)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(apply_volume_ownership(&[volume(&link, 0o700)]).is_err());
        assert_eq!(mode_of(&target), 0o755);
    }
}
