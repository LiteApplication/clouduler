//! Volume mounts use clouduler's drive syntax instead of compose named
//! volumes or host binds: `drive/volume:/container/path[:ro]`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::stack::bytesize::ByteSize;

/// A parsed volume mount. `drive`/`volume` are `None` for an anonymous
/// container path with no backing drive, and also for a `tmpfs` mount (which
/// carries its own settings in `tmpfs` instead).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "RawVolume", into = "RawVolume")]
pub struct VolumeMount {
    pub drive: Option<String>,
    pub volume: Option<String>,
    pub target: PathBuf,
    pub read_only: bool,
    /// Set for an in-memory volume with no backing drive. Mutually exclusive
    /// with `drive`/`volume`.
    pub tmpfs: Option<TmpfsOptions>,
    /// Fill the volume from the image's content at `target`. Only on a drive
    /// volume that is not read-only.
    pub seed: Option<VolumeSeed>,
    /// Owner user id the volume's root is given before each start. Drive
    /// volumes only, as are `gid` and `mode`; a tmpfs has its own in `tmpfs`.
    pub uid: Option<u32>,
    /// Owner group id of the volume's root.
    pub gid: Option<u32>,
    /// Permission bits of the volume's root.
    pub mode: Option<u32>,
}

/// When a drive volume is filled from the content of the image directory it is
/// mounted over, the way a docker named volume is.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VolumeSeed {
    /// Once, while the volume is empty.
    Image,
    /// Like `image`, and again (replacing the volume's content) whenever the
    /// image changes.
    OnImageChange,
}

/// Settings for a `type: tmpfs` volume.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TmpfsOptions {
    /// Maximum size. `None` leaves docker's own default (half the host's RAM)
    /// in effect.
    pub size: Option<ByteSize>,
    /// Permission bits of the mount's root directory (for example `0o1777`).
    /// `None` leaves docker's default (`0o1777`, root owned).
    pub mode: Option<u32>,
    /// Owner user id of the mount's root directory.
    pub uid: Option<u32>,
    /// Owner group id of the mount's root directory.
    pub gid: Option<u32>,
}

/// A tmpfs `mode`: written as octal digits (`1777`, `"0755"`, or quoted
/// `"0o755"`), held as the permission bits. Hex is refused when quoted; an
/// unquoted `0x1ff` reaches us as the number 511 and cannot be told apart
/// from plain `511`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OctalMode(u32);

impl Serialize for OctalMode {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // Written back as a string so the leading zero survives a round trip.
        s.serialize_str(&format!("{:04o}", self.0))
    }
}

impl<'de> Deserialize<'de> for OctalMode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Int(u64),
            Str(String),
        }
        let (digits, unquoted) = match Repr::deserialize(d)? {
            Repr::Int(n) => (n.to_string(), true),
            Repr::Str(s) => (s, false),
        };
        let digits = digits.trim();
        if digits.starts_with("0x") || digits.starts_with("0X") {
            return Err(serde::de::Error::custom(format!(
                "mode `{digits}` is hex, write octal digits such as 1777 or 0755"
            )));
        }
        let digits = digits.strip_prefix("0o").unwrap_or(digits);
        let bits = u32::from_str_radix(digits, 8).map_err(|_| {
            let hint = if unquoted {
                " (YAML reads an unquoted 0o755 or 0x1ff as a decimal number, quote the mode or write plain octal digits)"
            } else {
                ""
            };
            serde::de::Error::custom(format!(
                "mode `{digits}` is not an octal number such as 1777 or 0755{hint}"
            ))
        })?;
        if bits > 0o7777 {
            return Err(serde::de::Error::custom(format!(
                "mode `{digits}` is out of range, the most it can be is 7777"
            )));
        }
        Ok(OctalMode(bits))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum RawVolume {
    Short(String),
    Long(LongVolume),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LongVolume {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    source: Option<String>,
    target: String,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    tmpfs: Option<RawTmpfsOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seed: Option<VolumeSeed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<OctalMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawTmpfsOptions {
    #[serde(default)]
    size: Option<ByteSize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<OctalMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gid: Option<u32>,
}

impl TryFrom<RawVolume> for VolumeMount {
    type Error = String;

    fn try_from(raw: RawVolume) -> Result<Self, Self::Error> {
        match raw {
            RawVolume::Short(s) => parse_short(&s),
            RawVolume::Long(long) => {
                if long.kind.as_deref() == Some("bind") {
                    return Err(
                        "bind mounts are not supported, volumes must live on a drive so they can be replicated and migrated"
                            .to_string(),
                    );
                }
                let owned = long.uid.is_some() || long.gid.is_some() || long.mode.is_some();
                if long.kind.as_deref() == Some("tmpfs") {
                    if owned {
                        return Err("a tmpfs volume takes uid, gid and mode under its tmpfs key"
                            .to_string());
                    }
                    if long.source.is_some() {
                        return Err(
                            "a tmpfs volume cannot have a source, it has no backing drive"
                                .to_string(),
                        );
                    }
                    if long.seed.is_some() {
                        return Err("a tmpfs volume cannot have a seed".to_string());
                    }
                    return Ok(VolumeMount {
                        drive: None,
                        volume: None,
                        target: PathBuf::from(long.target),
                        read_only: long.read_only,
                        tmpfs: Some(long.tmpfs.map_or_else(TmpfsOptions::default, |t| {
                            TmpfsOptions {
                                size: t.size,
                                mode: t.mode.map(|m| m.0),
                                uid: t.uid,
                                gid: t.gid,
                            }
                        })),
                        seed: None,
                        uid: None,
                        gid: None,
                        mode: None,
                    });
                }
                match long.source {
                    None => {
                        if owned {
                            return Err(
                                "uid, gid and mode need a drive volume as the source".to_string()
                            );
                        }
                        if long.seed.is_some() {
                            return Err(
                                "seed needs a drive volume as the source, an anonymous volume has nothing to fill"
                                    .to_string(),
                            );
                        }
                        Ok(VolumeMount {
                            drive: None,
                            volume: None,
                            target: PathBuf::from(long.target),
                            read_only: long.read_only,
                            tmpfs: None,
                            seed: None,
                            uid: None,
                            gid: None,
                            mode: None,
                        })
                    }
                    Some(source) => {
                        let (drive, volume) = split_source(&source)?;
                        if owned && long.read_only {
                            return Err(
                                "uid, gid and mode change the volume, so it cannot be read_only"
                                    .to_string(),
                            );
                        }
                        if long.seed.is_some() {
                            if long.read_only {
                                return Err(
                                    "a seeded volume cannot be read_only, the seed has to write to it"
                                        .to_string(),
                                );
                            }
                            if volume == "." {
                                return Err("seed needs a volume of its own, not the whole drive"
                                    .to_string());
                            }
                        }
                        Ok(VolumeMount {
                            drive: Some(drive),
                            volume: Some(volume),
                            target: PathBuf::from(long.target),
                            read_only: long.read_only,
                            tmpfs: None,
                            seed: long.seed,
                            uid: long.uid,
                            gid: long.gid,
                            mode: long.mode.map(|m| m.0),
                        })
                    }
                }
            }
        }
    }
}

impl From<VolumeMount> for RawVolume {
    /// Prefers the short form; the long map form is only for an anonymous,
    /// read-only mount, which the short syntax cannot express.
    fn from(v: VolumeMount) -> Self {
        let target = v.target.to_string_lossy();
        if let Some(tmpfs) = v.tmpfs {
            return RawVolume::Long(LongVolume {
                kind: Some("tmpfs".to_string()),
                source: None,
                target: target.to_string(),
                read_only: v.read_only,
                tmpfs: Some(RawTmpfsOptions {
                    size: tmpfs.size,
                    mode: tmpfs.mode.map(OctalMode),
                    uid: tmpfs.uid,
                    gid: tmpfs.gid,
                }),
                seed: None,
                uid: None,
                gid: None,
                mode: None,
            });
        }
        let long_only = v.seed.is_some() || v.uid.is_some() || v.gid.is_some() || v.mode.is_some();
        if let (Some(d), Some(vol), true) = (&v.drive, &v.volume, long_only) {
            return RawVolume::Long(LongVolume {
                kind: Some("volume".to_string()),
                source: Some(format!("{d}/{vol}")),
                target: target.to_string(),
                read_only: v.read_only,
                tmpfs: None,
                seed: v.seed,
                uid: v.uid,
                gid: v.gid,
                mode: v.mode.map(OctalMode),
            });
        }
        match (&v.drive, &v.volume) {
            (Some(d), Some(vol)) => RawVolume::Short(if v.read_only {
                format!("{d}/{vol}:{target}:ro")
            } else {
                format!("{d}/{vol}:{target}")
            }),
            _ if !v.read_only => RawVolume::Short(target.to_string()),
            _ => RawVolume::Long(LongVolume {
                kind: Some("volume".to_string()),
                source: None,
                target: target.to_string(),
                read_only: v.read_only,
                tmpfs: None,
                seed: None,
                uid: None,
                gid: None,
                mode: None,
            }),
        }
    }
}

/// `drive/volume` split on the first slash. A bare word with no slash isn't
/// accepted: clouduler has no notion of an unbacked named volume.
fn split_source(source: &str) -> Result<(String, String), String> {
    if source.starts_with('/') {
        return Err(format!(
            "\"{source}\" is a host path, volumes must live on a drive so they can be replicated and migrated"
        ));
    }
    match source.split_once('/') {
        Some((drive, volume))
            if !drive.is_empty()
                && !volume.is_empty()
                && !volume.contains('/')
                && !drive.contains('\0')
                && !volume.contains('\0')
                && !matches!(drive, "." | "..")
                // `.` alone is the whole-drive mount; every other all-dots
                // name (`..`, `...`) is a traversal or a lookalike of one.
                && (volume == "." || !volume.chars().all(|c| c == '.')) =>
        {
            Ok((drive.to_string(), volume.to_string()))
        }
        Some(_) => Err(format!(
            "\"{source}\" is not a valid drive/volume reference"
        )),
        None => Err(format!(
            "\"{source}\" must use drive/volume syntax, e.g. fast/gitlab-data"
        )),
    }
}

fn parse_short(raw: &str) -> Result<VolumeMount, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    match parts.as_slice() {
        [target] => Ok(VolumeMount {
            drive: None,
            volume: None,
            target: PathBuf::from(target),
            read_only: false,
            tmpfs: None,
            seed: None,
            uid: None,
            gid: None,
            mode: None,
        }),
        [source, target] => {
            if source.starts_with('/') {
                return Err(format!(
                    "\"{source}\" is a host path, volumes must live on a drive so they can be replicated and migrated"
                ));
            }
            let (drive, volume) = split_source(source)?;
            Ok(VolumeMount {
                drive: Some(drive),
                volume: Some(volume),
                target: PathBuf::from(target),
                read_only: false,
                tmpfs: None,
                seed: None,
                uid: None,
                gid: None,
                mode: None,
            })
        }
        [source, target, mode] => {
            if source.starts_with('/') {
                return Err(format!(
                    "\"{source}\" is a host path, volumes must live on a drive so they can be replicated and migrated"
                ));
            }
            let (drive, volume) = split_source(source)?;
            let read_only = match *mode {
                "ro" => true,
                "rw" => false,
                other => {
                    return Err(format!(
                        "unknown volume mode \"{other}\", expected ro or rw"
                    ))
                }
            };
            Ok(VolumeMount {
                drive: Some(drive),
                volume: Some(volume),
                target: PathBuf::from(target),
                read_only,
                tmpfs: None,
                seed: None,
                uid: None,
                gid: None,
                mode: None,
            })
        }
        _ => Err(format!("invalid volume syntax \"{raw}\"")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<VolumeMount, serde_yaml::Error> {
        serde_yaml::from_str::<VolumeMount>(&format!("\"{s}\""))
    }

    #[test]
    fn rejects_traversal_and_lookalike_volume_names() {
        for bad in [
            "fast/..:/x",
            "fast/...:/x",
            "../data:/x",
            "./data:/x",
            "fast/a\\u0000b:/x",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let whole = parse("fast/.:/x").unwrap();
        assert_eq!(whole.volume.as_deref(), Some("."));
    }

    #[test]
    fn drive_volume_target() {
        let v = parse("fast/gitlab-data:/var/opt/gitlab").unwrap();
        assert_eq!(v.drive.as_deref(), Some("fast"));
        assert_eq!(v.volume.as_deref(), Some("gitlab-data"));
        assert_eq!(v.target, PathBuf::from("/var/opt/gitlab"));
        assert!(!v.read_only);
    }

    #[test]
    fn read_only_suffix() {
        let v = parse("fast/gitlab-data:/data:ro").unwrap();
        assert!(v.read_only);
    }

    #[test]
    fn anonymous_container_path() {
        let v = parse("/var/lib/whatever").unwrap();
        assert_eq!(v.drive, None);
        assert_eq!(v.volume, None);
        assert_eq!(v.target, PathBuf::from("/var/lib/whatever"));
    }

    #[test]
    fn host_bind_mount_rejected() {
        let err = parse("/srv/data:/data").unwrap_err();
        assert!(err.to_string().contains("host path"));
    }

    #[test]
    fn bare_source_without_slash_rejected() {
        let err = parse("gitlab-data:/data").unwrap_err();
        assert!(err.to_string().contains("drive/volume syntax"));
    }

    #[test]
    fn long_form_bind_rejected() {
        let err =
            serde_yaml::from_str::<VolumeMount>("{ type: bind, source: /srv/data, target: /data }")
                .unwrap_err();
        assert!(err.to_string().contains("bind mounts are not supported"));
    }

    #[test]
    fn serializes_back_to_the_short_form() {
        let v = parse("fast/gitlab-data:/data").unwrap();
        assert_eq!(
            serde_yaml::to_string(&v).unwrap().trim(),
            "fast/gitlab-data:/data"
        );

        let v = parse("fast/gitlab-data:/data:ro").unwrap();
        assert_eq!(
            serde_yaml::to_string(&v).unwrap().trim(),
            "fast/gitlab-data:/data:ro"
        );

        let v = parse("/anon").unwrap();
        assert_eq!(serde_yaml::to_string(&v).unwrap().trim(), "/anon");
    }

    #[test]
    fn an_anonymous_read_only_mount_falls_back_to_the_long_form() {
        // The short syntax's target-only case is always read-write.
        let v: VolumeMount = serde_yaml::from_str("{ target: /data, read_only: true }").unwrap();
        let encoded = serde_yaml::to_string(&v).unwrap();
        let reparsed: VolumeMount = serde_yaml::from_str(&encoded).unwrap();
        assert_eq!(reparsed, v);
    }

    #[test]
    fn tmpfs_volume_parses_with_a_size() {
        let v: VolumeMount =
            serde_yaml::from_str("{ type: tmpfs, target: /cache, tmpfs: { size: 64m } }").unwrap();
        assert_eq!(v.drive, None);
        assert_eq!(v.volume, None);
        assert_eq!(v.target, PathBuf::from("/cache"));
        let tmpfs = v.tmpfs.expect("tmpfs options");
        assert_eq!(tmpfs.size, Some(ByteSize(64 * 1024 * 1024)));
    }

    #[test]
    fn tmpfs_volume_parses_mode_uid_and_gid() {
        for mode in ["1777", "\"1777\"", "\"0o1777\""] {
            let v: VolumeMount = serde_yaml::from_str(&format!(
                "{{ type: tmpfs, target: /tmp, tmpfs: {{ size: 64m, mode: {mode}, uid: 1000, gid: 100 }} }}"
            ))
            .unwrap();
            let t = v.tmpfs.expect("tmpfs options");
            assert_eq!(t.mode, Some(0o1777), "{mode}");
            assert_eq!((t.uid, t.gid), (Some(1000), Some(100)));
        }
        let v: VolumeMount =
            serde_yaml::from_str("{ type: tmpfs, target: /t, tmpfs: { mode: \"0755\" } }").unwrap();
        assert_eq!(v.tmpfs.unwrap().mode, Some(0o755));
    }

    #[test]
    fn tmpfs_mode_must_be_octal_and_in_range() {
        for bad in ["899", "\"rwx\"", "17777", "\"0x1ff\"", "0o755"] {
            assert!(
                serde_yaml::from_str::<VolumeMount>(&format!(
                    "{{ type: tmpfs, target: /t, tmpfs: {{ mode: {bad} }} }}"
                ))
                .is_err(),
                "{bad} should be rejected"
            );
        }
    }

    #[test]
    fn tmpfs_mode_uid_gid_round_trip() {
        let v: VolumeMount = serde_yaml::from_str(
            "{ type: tmpfs, target: /t, tmpfs: { mode: 755, uid: 33, gid: 33 } }",
        )
        .unwrap();
        let back: VolumeMount = serde_yaml::from_str(&serde_yaml::to_string(&v).unwrap()).unwrap();
        assert_eq!(back, v);
    }

    #[test]
    fn tmpfs_volume_without_a_size_is_allowed() {
        let v: VolumeMount = serde_yaml::from_str("{ type: tmpfs, target: /cache }").unwrap();
        assert_eq!(v.tmpfs.expect("tmpfs options").size, None);
    }

    #[test]
    fn tmpfs_volume_with_a_source_is_rejected() {
        let err = serde_yaml::from_str::<VolumeMount>(
            "{ type: tmpfs, source: fast/data, target: /cache }",
        )
        .unwrap_err();
        assert!(err.to_string().contains("cannot have a source"), "{err}");
    }

    #[test]
    fn tmpfs_volume_round_trips() {
        let v: VolumeMount =
            serde_yaml::from_str("{ type: tmpfs, target: /cache, tmpfs: { size: 64MiB } }")
                .unwrap();
        let encoded = serde_yaml::to_string(&v).unwrap();
        let reparsed: VolumeMount = serde_yaml::from_str(&encoded).unwrap();
        assert_eq!(reparsed, v);
    }

    #[test]
    fn seed_parses_and_round_trips_in_the_long_form() {
        for (word, seed) in [
            ("image", VolumeSeed::Image),
            ("on_image_change", VolumeSeed::OnImageChange),
        ] {
            let v: VolumeMount = serde_yaml::from_str(&format!(
                "{{ type: volume, source: fast/app, target: /opt/app, seed: {word} }}"
            ))
            .unwrap();
            assert_eq!(v.seed, Some(seed));
            let back: VolumeMount =
                serde_yaml::from_str(&serde_yaml::to_string(&v).unwrap()).unwrap();
            assert_eq!(back, v);
        }
        assert_eq!(parse("fast/app:/opt/app").unwrap().seed, None);
    }

    #[test]
    fn seed_is_refused_where_it_cannot_work() {
        for bad in [
            "{ target: /opt/app, seed: image }",
            "{ type: volume, source: fast/app, target: /opt/app, read_only: true, seed: image }",
            "{ type: volume, source: fast/., target: /opt/app, seed: image }",
            "{ type: tmpfs, target: /opt/app, seed: image }",
            "{ type: volume, source: fast/app, target: /opt/app, seed: sometimes }",
        ] {
            assert!(serde_yaml::from_str::<VolumeMount>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn long_form_drive_volume() {
        let v: VolumeMount = serde_yaml::from_str(
            "{ type: volume, source: fast/gitlab-data, target: /data, read_only: true }",
        )
        .unwrap();
        assert_eq!(v.drive.as_deref(), Some("fast"));
        assert!(v.read_only);
    }

    #[test]
    fn ownership_parses_and_round_trips_in_the_long_form() {
        let v: VolumeMount = serde_yaml::from_str(
            "{ type: volume, source: fast/db, target: /db, uid: 999, gid: 998, mode: \"0700\" }",
        )
        .unwrap();
        assert_eq!((v.uid, v.gid, v.mode), (Some(999), Some(998), Some(0o700)));
        let yaml = serde_yaml::to_string(&v).unwrap();
        assert_eq!(
            serde_yaml::from_str::<VolumeMount>(&yaml).unwrap(),
            v,
            "{yaml}"
        );
    }

    #[test]
    fn ownership_is_refused_where_it_cannot_apply() {
        for (yaml, why) in [
            ("{ target: /db, uid: 999 }", "need a drive volume"),
            (
                "{ type: volume, source: fast/db, target: /db, read_only: true, gid: 999 }",
                "cannot be read_only",
            ),
            (
                "{ type: tmpfs, target: /db, mode: 700 }",
                "under its tmpfs key",
            ),
        ] {
            let err = serde_yaml::from_str::<RawVolume>(yaml)
                .map_err(|e| e.to_string())
                .and_then(VolumeMount::try_from)
                .unwrap_err();
            assert!(err.contains(why), "{yaml}: {err}");
        }
    }
}
