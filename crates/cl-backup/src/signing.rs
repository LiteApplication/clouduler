//! Commit signatures for git-backup pulls: signing the commits the cluster exports itself
//! (ssh, with its deploy key) and verifying every commit a pull would apply.
//!
//! SSH signatures (git's `gpg.format=ssh`) are verified natively with the `ssh-key` crate, so no
//! `ssh-keygen` binary is needed. OpenPGP signatures are verified with the `gpg` binary against a
//! throwaway keyring in the data dir that holds only the allowlisted keys.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use git2::{ErrorCode, Oid, Repository};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};

use crate::error::{BackupError, Result};

/// The namespace git uses for ssh commit signatures.
const SSH_NAMESPACE: &str = "git";

/// The keys a pulled commit may be signed with.
#[derive(Debug, Default)]
pub struct AllowedSigners {
    ssh: Vec<PublicKey>,
    pgp: Vec<String>,
}

impl AllowedSigners {
    /// Parses the pasted text: one ssh public key per line (`ssh-ed25519 AAAA... comment`, or git's
    /// allowed_signers form with a leading principal) and/or armored OpenPGP public key blocks.
    /// Blank lines and `#` comments are skipped; anything else is an error naming the line.
    pub fn parse(text: &str) -> std::result::Result<Self, String> {
        let mut out = Self::default();
        let mut block: Option<String> = None;
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if let Some(acc) = block.as_mut() {
                acc.push_str(line);
                acc.push('\n');
                if line.starts_with("-----END PGP PUBLIC KEY BLOCK-----") {
                    out.pgp.push(block.take().unwrap_or_default());
                }
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
                block = Some(format!("{line}\n"));
                continue;
            }
            match parse_ssh_line(line) {
                Some(key) => out.ssh.push(key),
                None => {
                    return Err(format!(
                        "line {} is neither an ssh public key nor an armored PGP public key block",
                        n + 1
                    ))
                }
            }
        }
        if block.is_some() {
            return Err("an armored PGP public key block is not terminated".to_string());
        }
        Ok(out)
    }

    pub fn is_empty(&self) -> bool {
        self.ssh.is_empty() && self.pgp.is_empty()
    }

    /// Also trusts `key` (the cluster's own deploy key, which signs its exports).
    pub fn add_ssh(&mut self, key: PublicKey) {
        self.ssh.push(key);
    }
}

fn parse_ssh_line(line: &str) -> Option<PublicKey> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    // allowed_signers: `principal [options] keytype base64 [comment]`; try each start offset.
    (0..tokens.len().min(4)).find_map(|i| PublicKey::from_openssh(&tokens[i..].join(" ")).ok())
}

/// The public half of an OpenSSH private key (the deploy key).
pub fn public_of(private_key_pem: &str) -> Result<PublicKey> {
    let key = PrivateKey::from_openssh(private_key_pem)
        .map_err(|e| BackupError::Signing(format!("cannot read the deploy key: {e}")))?;
    Ok(key.public_key().clone())
}

/// An ssh signature (armored, as git stores it in `gpgsig`) over `data`.
pub(crate) fn ssh_sign(key: &PrivateKey, data: &[u8]) -> Result<String> {
    key.sign(SSH_NAMESPACE, HashAlg::Sha512, data)
        .and_then(|sig| sig.to_pem(LineEnding::LF))
        .map_err(|e| BackupError::Signing(format!("cannot sign the commit: {e}")))
}

/// The commits a pull would apply, oldest last: everything reachable from `tip` but not from
/// `base`. With no usable `base` (first pull, or the baseline is gone from the repository) only
/// `tip` is checked, since walking all history would reject every commit made before signing
/// was turned on.
pub fn commits_to_verify(repo: &Repository, tip: Oid, base: Option<Oid>) -> Result<Vec<Oid>> {
    let Some(base) = base.filter(|b| repo.find_commit(*b).is_ok()) else {
        return Ok(vec![tip]);
    };
    let mut walk = repo.revwalk()?;
    walk.push(tip)?;
    walk.hide(base)?;
    let mut out = Vec::new();
    for oid in walk {
        out.push(oid?);
    }
    Ok(out)
}

/// Verifies every commit in `base..tip`. `Ok(Some(reason))` names the first commit that is
/// unsigned or not signed by an allowed key; `Ok(None)` means all are good. Every commit is
/// checked, not just the tip: a signed tip says nothing about the unsigned commits beneath it,
/// whose changes the tip's tree already contains.
pub fn verify_range(
    repo: &Repository,
    tip: Oid,
    base: Option<Oid>,
    signers: &AllowedSigners,
    gnupg_home: &Path,
) -> Result<Option<String>> {
    let commits = commits_to_verify(repo, tip, base)?;
    let mut keyring_ready = false;
    for oid in commits {
        let short = &oid.to_string()[..12];
        let (sig, data) = match repo.extract_signature(&oid, None) {
            Ok(pair) => pair,
            Err(e) if e.code() == ErrorCode::NotFound => {
                return Ok(Some(format!("commit {short} is not signed")));
            }
            Err(e) => return Err(e.into()),
        };
        let sig = String::from_utf8_lossy(&sig).into_owned();
        let verdict = if sig.contains("BEGIN SSH SIGNATURE") {
            verify_ssh(&sig, &data, signers)
        } else if sig.contains("BEGIN PGP SIGNATURE") {
            if !keyring_ready {
                prepare_keyring(gnupg_home, &signers.pgp)?;
                keyring_ready = true;
            }
            verify_pgp(gnupg_home, &sig, &data)
        } else {
            Err("unsupported signature format".to_string())
        };
        if let Err(why) = verdict {
            return Ok(Some(format!(
                "commit {short} is not signed by an allowed key: {why}"
            )));
        }
    }
    Ok(None)
}

fn verify_ssh(
    sig_pem: &str,
    data: &[u8],
    signers: &AllowedSigners,
) -> std::result::Result<(), String> {
    let sig = SshSig::from_pem(sig_pem).map_err(|e| format!("unreadable ssh signature: {e}"))?;
    if sig.namespace() != SSH_NAMESPACE {
        return Err(format!(
            "ssh signature has namespace {:?}, not \"git\"",
            sig.namespace()
        ));
    }
    let Some(key) = signers
        .ssh
        .iter()
        .find(|k| k.key_data() == sig.public_key())
    else {
        let fp = PublicKey::from(sig.public_key().clone()).fingerprint(HashAlg::Sha256);
        return Err(format!("ssh key {fp} is not in allowed_signers"));
    };
    key.verify(SSH_NAMESPACE, data, &sig)
        .map_err(|e| format!("bad ssh signature: {e}"))
}

/// Recreates `home` as a keyring holding exactly `keys`.
fn prepare_keyring(home: &Path, keys: &[String]) -> Result<()> {
    if keys.is_empty() {
        return Err(BackupError::Signing(
            "a commit is signed with OpenPGP but allowed_signers holds no PGP public key".into(),
        ));
    }
    let _ = std::fs::remove_dir_all(home);
    std::fs::create_dir_all(home).map_err(|source| BackupError::Io {
        path: home.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700));
    }
    let out = run_gpg(home, &["--import", "-"], keys.join("\n").as_bytes())?;
    if !out.status.success() {
        return Err(BackupError::Signing(format!(
            "gpg could not import allowed_signers: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn run_gpg(home: &Path, args: &[&str], stdin: &[u8]) -> Result<std::process::Output> {
    let mut child = Command::new("gpg")
        .arg("--homedir")
        .arg(home)
        .args(["--batch", "--no-tty", "--status-fd", "1"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            BackupError::Signing(format!(
                "cannot run gpg ({e}); install gnupg on this node to verify OpenPGP signatures"
            ))
        })?;
    if let Some(mut pipe) = child.stdin.take() {
        // A gpg that exits early closes the pipe; its exit status tells the story.
        let _ = pipe.write_all(stdin);
    }
    child
        .wait_with_output()
        .map_err(|e| BackupError::Signing(format!("gpg failed: {e}")))
}

fn verify_pgp(home: &Path, sig: &str, data: &[u8]) -> std::result::Result<(), String> {
    let sig_path = home.join("commit.sig");
    let data_path = home.join("commit.data");
    std::fs::write(&sig_path, sig).map_err(|e| e.to_string())?;
    std::fs::write(&data_path, data).map_err(|e| e.to_string())?;
    let sig_arg = sig_path.to_string_lossy().into_owned();
    let data_arg = data_path.to_string_lossy().into_owned();
    let out = run_gpg(home, &["--verify", &sig_arg, &data_arg], b"").map_err(|e| e.to_string())?;
    let status = String::from_utf8_lossy(&out.stdout);
    let has = |tag: &str| {
        status
            .lines()
            .any(|l| l.starts_with(&format!("[GNUPG:] {tag} ")))
    };
    // Only GOODSIG: expired and revoked keys report EXPKEYSIG / REVKEYSIG instead.
    if out.status.success() && has("GOODSIG") && has("VALIDSIG") {
        return Ok(());
    }
    let why = ["EXPKEYSIG", "REVKEYSIG", "BADSIG", "ERRSIG", "NO_PUBKEY"]
        .into_iter()
        .find(|t| has(t))
        .map(|t| format!("gpg reported {t}"))
        .unwrap_or_else(|| "no allowed PGP key made this signature".to_string());
    Err(why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deploy_key::DeployKeypair;
    use git2::Signature;

    fn commit(repo: &Repository, parents: &[Oid], msg: &str, key: Option<&PrivateKey>) -> Oid {
        let sig = Signature::now("t", "t@localhost").unwrap();
        let tree = repo
            .find_tree(repo.treebuilder(None).unwrap().write().unwrap())
            .unwrap();
        let parents: Vec<_> = parents
            .iter()
            .map(|p| repo.find_commit(*p).unwrap())
            .collect();
        let parent_refs: Vec<&git2::Commit> = parents.iter().collect();
        match key {
            None => repo
                .commit(None, &sig, &sig, msg, &tree, &parent_refs)
                .unwrap(),
            Some(key) => {
                let buf = repo
                    .commit_create_buffer(&sig, &sig, msg, &tree, &parent_refs)
                    .unwrap();
                let armored = ssh_sign(key, &buf).unwrap();
                repo.commit_signed(std::str::from_utf8(&buf).unwrap(), &armored, None)
                    .unwrap()
            }
        }
    }

    fn key() -> PrivateKey {
        PrivateKey::from_openssh(DeployKeypair::generate().unwrap().private_pem).unwrap()
    }

    fn signers_for(keys: &[&PrivateKey]) -> AllowedSigners {
        let text: Vec<String> = keys
            .iter()
            .map(|k| k.public_key().to_openssh().unwrap())
            .collect();
        AllowedSigners::parse(&text.join("\n")).unwrap()
    }

    #[test]
    fn parses_plain_and_allowed_signers_lines() {
        let k = key();
        let line = k.public_key().to_openssh().unwrap();
        let text = format!("# comment\n\n{line}\nme@example.com namespaces=\"git\" {line}\n");
        assert_eq!(AllowedSigners::parse(&text).unwrap().ssh.len(), 2);
        assert!(AllowedSigners::parse("garbage here").is_err());
        assert!(AllowedSigners::parse("-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n").is_err());
        assert!(AllowedSigners::parse("").unwrap().is_empty());
    }

    #[test]
    fn every_commit_in_the_range_must_be_signed_by_an_allowed_key() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path().join("r")).unwrap();
        let (good, other) = (key(), key());
        let home = dir.path().join("gnupg");

        let base = commit(&repo, &[], "base", None);
        let a = commit(&repo, &[base], "a", Some(&good));
        let b = commit(&repo, &[a], "b", Some(&good));
        let signers = signers_for(&[&good]);
        assert_eq!(
            verify_range(&repo, b, Some(base), &signers, &home).unwrap(),
            None
        );

        // An unsigned commit in the middle fails even though the tip is signed.
        let unsigned = commit(&repo, &[a], "u", None);
        let tip = commit(&repo, &[unsigned], "tip", Some(&good));
        let why = verify_range(&repo, tip, Some(base), &signers, &home)
            .unwrap()
            .unwrap();
        assert!(why.contains("is not signed"), "{why}");

        // A signature by a key outside the allowlist fails.
        let evil = commit(&repo, &[a], "evil", Some(&other));
        let why = verify_range(&repo, evil, Some(base), &signers, &home)
            .unwrap()
            .unwrap();
        assert!(why.contains("not in allowed_signers"), "{why}");

        // No baseline: only the tip is checked.
        assert_eq!(verify_range(&repo, b, None, &signers, &home).unwrap(), None);
        assert!(verify_range(&repo, unsigned, None, &signers, &home)
            .unwrap()
            .is_some());
    }

    #[test]
    fn a_tampered_commit_fails_verification() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path().join("r")).unwrap();
        let k = key();
        let c = commit(&repo, &[], "msg", Some(&k));
        let (sig, data) = repo.extract_signature(&c, None).unwrap();
        let sig = String::from_utf8_lossy(&sig).into_owned();
        let mut data = data.to_vec();
        data.extend_from_slice(b"x");
        assert!(verify_ssh(&sig, &data, &signers_for(&[&k])).is_err());
    }

    fn gpg_available() -> bool {
        Command::new("gpg")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[test]
    fn verifies_openpgp_signatures_against_a_dedicated_keyring() {
        if !gpg_available() {
            eprintln!("gpg not installed; skipping");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let signer_home = dir.path().join("signer");
        std::fs::create_dir_all(&signer_home).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&signer_home, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let gen = |args: &[&str]| {
            Command::new("gpg")
                .arg("--homedir")
                .arg(&signer_home)
                .args([
                    "--batch",
                    "--no-tty",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                ])
                .args(args)
                .output()
                .unwrap()
        };
        assert!(gen(&[
            "--quick-generate-key",
            "t@localhost",
            "ed25519",
            "sign",
            "never"
        ])
        .status
        .success());
        let public =
            String::from_utf8(gen(&["--armor", "--export", "t@localhost"]).stdout).unwrap();

        let repo = Repository::init_bare(dir.path().join("r")).unwrap();
        let sig = Signature::now("t", "t@localhost").unwrap();
        let tree = repo
            .find_tree(repo.treebuilder(None).unwrap().write().unwrap())
            .unwrap();
        let buf = repo
            .commit_create_buffer(&sig, &sig, "pgp", &tree, &[])
            .unwrap();
        let mut child = Command::new("gpg")
            .arg("--homedir")
            .arg(&signer_home)
            .args([
                "--batch",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--armor",
                "--detach-sign",
                "-u",
                "t@localhost",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&buf).unwrap();
        let armored = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
        let oid = repo
            .commit_signed(std::str::from_utf8(&buf).unwrap(), &armored, None)
            .unwrap();

        let home = dir.path().join("verify");
        let allowed = AllowedSigners::parse(&public).unwrap();
        assert_eq!(
            verify_range(&repo, oid, None, &allowed, &home).unwrap(),
            None
        );

        // A keyring without that key rejects it.
        let other = key();
        let mut denied = signers_for(&[&other]);
        denied.pgp.push(public.replace("t@localhost", "x"));
        let denied = AllowedSigners {
            ssh: denied.ssh,
            pgp: Vec::new(),
        };
        assert!(verify_range(&repo, oid, None, &denied, &home).is_err());
    }
}
