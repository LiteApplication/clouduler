//! Resolving a GitHub release and downloading its per-architecture asset.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Asset name convention this project's release workflow publishes under,
/// keyed by the same arch strings nodes report in `NodeState::arch`
/// (`std::env::consts::ARCH`, i.e. `x86_64` / `aarch64`).
fn asset_name(arch: &str) -> String {
    format!("clouduler-{arch}-unknown-linux-gnu")
}

/// Asset names of the ui bundle and the manifest tying the release's pieces together.
pub const UI_ASSET: &str = "clouduler-ui.zip";
pub const MANIFEST_ASSET: &str = "manifest.json";
/// The detached minisign signature of `manifest.json`, made in CI before the release is published.
pub const SIGNATURE_ASSET: &str = "manifest.json.minisig";

/// The maintainer's minisign public keys (`minisign.pub`), compiled in: stable releases are
/// signed with the release key, CI pre-releases with the separate pre-release key. The cluster
/// settings `self_update.release_public_key` / `prerelease_public_key` override them. While a file
/// still holds its placeholder it does not parse, and updates from that channel fail closed.
const BUILT_IN_RELEASE_KEY: &str = include_str!("../release.pub");
const BUILT_IN_PRERELEASE_KEY: &str = include_str!("../prerelease.pub");

/// Parses a minisign public key: the two-line `minisign.pub` file or just its base64 line.
pub fn parse_public_key(text: &str) -> Result<minisign_verify::PublicKey, String> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("untrusted comment:"));
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return Err("expected a minisign public key (the base64 line of minisign.pub)".into());
    };
    minisign_verify::PublicKey::from_base64(line)
        .map_err(|e| format!("not a minisign public key: {e}"))
}

/// How release manifests are verified: the optional key overrides of the cluster config and
/// whether a failed verification is tolerated (`self_update.allow_unsigned`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyPolicy {
    pub release_key: Option<String>,
    pub prerelease_key: Option<String>,
    pub allow_unsigned: bool,
}

impl From<&cl_config::SelfUpdateConfig> for VerifyPolicy {
    fn from(c: &cl_config::SelfUpdateConfig) -> Self {
        Self {
            release_key: c.release_public_key.clone(),
            prerelease_key: c.prerelease_public_key.clone(),
            allow_unsigned: c.allow_unsigned,
        }
    }
}

impl VerifyPolicy {
    /// The key a release of this channel must be signed with: the cluster setting when set,
    /// else the built-in one.
    fn key_for(&self, prerelease: bool) -> Result<minisign_verify::PublicKey, String> {
        let (custom, built_in, setting, what) = if prerelease {
            (
                &self.prerelease_key,
                BUILT_IN_PRERELEASE_KEY,
                "prerelease_public_key",
                "pre-release",
            )
        } else {
            (
                &self.release_key,
                BUILT_IN_RELEASE_KEY,
                "release_public_key",
                "release",
            )
        };
        match custom.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            Some(key) => parse_public_key(key)
                .map_err(|e| format!("self_update.{setting} is invalid: {e}")),
            None => parse_public_key(built_in).map_err(|e| {
                format!(
                    "no {what} signing key configured ({e}); set self_update.{setting} to the maintainer's minisign public key"
                )
            }),
        }
    }
}

/// Checks `signature` (the text of `manifest.json.minisig`) over the raw manifest bytes.
fn verify_manifest(
    raw: &[u8],
    signature: &str,
    key: &minisign_verify::PublicKey,
) -> Result<(), String> {
    let signature = minisign_verify::Signature::decode(signature)
        .map_err(|e| format!("{SIGNATURE_ASSET} is malformed: {e}"))?;
    key.verify(raw, &signature, true)
        .map_err(|e| format!("{MANIFEST_ASSET} has no valid signature from the release key: {e}"))
}

/// The one manifest schema this code understands.
const MANIFEST_SCHEMA: u32 = 1;

/// `manifest.json`: the compatibility contract of a release. A ui is only ever served with the
/// backend of the same manifest, and the published hashes are what nodes verify downloads against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    pub tag: String,
    pub backend: BackendManifest,
    pub ui: UiManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendManifest {
    /// What `cl_config::version()` reports for these binaries.
    pub version: String,
    pub source_hash: String,
    /// arch (`x86_64` / `aarch64`) -> its binary.
    pub arch: BTreeMap<String, ManifestAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAsset {
    pub asset: String,
    pub blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiManifest {
    pub version: String,
    pub source_hash: String,
    pub asset: String,
    pub blake3: String,
}

/// Parses and sanity-checks a `manifest.json`.
pub fn parse_manifest(raw: &[u8]) -> Result<Manifest, String> {
    let manifest: Manifest =
        serde_json::from_slice(raw).map_err(|e| format!("{MANIFEST_ASSET} is malformed: {e}"))?;
    if manifest.schema != MANIFEST_SCHEMA {
        return Err(format!(
            "{MANIFEST_ASSET} has schema {}, this version understands {MANIFEST_SCHEMA}",
            manifest.schema
        ));
    }
    Ok(manifest)
}

/// What a release source resolves to before any asset is picked.
struct RepoRef {
    owner: String,
    repo: String,
    /// `None` means "the latest release".
    tag: Option<String>,
}

/// Parse either form the operator may paste in:
/// `https://github.com/OWNER/REPO` (track latest) or
/// `https://github.com/OWNER/REPO/releases/tag/TAG` (pin one release).
fn parse_source(source: &str) -> Result<RepoRef, String> {
    let trimmed = source.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
        .ok_or_else(|| format!("{source} is not a github.com url"))?;

    let mut parts = rest.splitn(5, '/');
    let owner = parts.next().filter(|s| !s.is_empty());
    let repo = parts.next().filter(|s| !s.is_empty());
    let (owner, repo) = match (owner, repo) {
        (Some(owner), Some(repo)) => (owner.to_string(), repo.to_string()),
        _ => return Err(format!("{source} does not name an owner and repo")),
    };

    match (parts.next(), parts.next(), parts.next()) {
        (None, None, None) => Ok(RepoRef {
            owner,
            repo,
            tag: None,
        }),
        (Some("releases"), Some("tag"), Some(tag)) if !tag.is_empty() => Ok(RepoRef {
            owner,
            repo,
            tag: Some(tag.to_string()),
        }),
        _ => Err(format!(
            "{source} is neither a repo url nor a release tag url"
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub id: u64,
    pub name: String,
}

/// The release being rolled out, resolved once by the leader so every worker
/// downloads the same agreed asset even if a newer release lands mid-rollout.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedRelease {
    pub owner: String,
    pub repo: String,
    pub tag: String,
    /// arch -> the asset built for it, for every arch this release published
    /// a binary for.
    pub assets: BTreeMap<String, ReleaseAsset>,
    /// The release's `manifest.json`; `None` for a release from before the ui was shipped
    /// separately (its binary embeds the ui).
    #[serde(default)]
    pub manifest: Option<Manifest>,
    /// The ui zip asset; always present when `manifest` is.
    #[serde(default)]
    pub ui: Option<ReleaseAsset>,
    /// Why the manifest's signature was not accepted. Only ever set when
    /// `self_update.allow_unsigned` let the release through anyway.
    #[serde(default)]
    pub signature_warning: Option<String>,
}

/// Picks the assets a release is rolled out with from the names and ids it published. With a
/// manifest every asset it names must exist; without one only the legacy per-arch binaries count.
fn pick_assets(
    published: &[(String, u64)],
    manifest: Option<&Manifest>,
) -> Result<(BTreeMap<String, ReleaseAsset>, Option<ReleaseAsset>), String> {
    let find = |name: &str| {
        published
            .iter()
            .find(|(n, _)| n == name)
            .map(|(n, id)| ReleaseAsset {
                id: *id,
                name: n.clone(),
            })
    };
    let mut assets = BTreeMap::new();
    let Some(manifest) = manifest else {
        for arch in ["x86_64", "aarch64"] {
            if let Some(asset) = find(&asset_name(arch)) {
                assets.insert(arch.to_string(), asset);
            }
        }
        return Ok((assets, None));
    };
    for (arch, entry) in &manifest.backend.arch {
        let asset = find(&entry.asset).ok_or_else(|| {
            format!(
                "release {} lists {} for {arch} but did not publish it",
                manifest.tag, entry.asset
            )
        })?;
        assets.insert(arch.clone(), asset);
    }
    let ui = find(&manifest.ui.asset).ok_or_else(|| {
        format!(
            "release {} lists {} but did not publish it",
            manifest.tag, manifest.ui.asset
        )
    })?;
    Ok((assets, Some(ui)))
}

/// `octocrab::Error::GitHub` displays as just "GitHub"; this surfaces the
/// wrapped reason (rate limited, not found, ...).
fn describe(e: &octocrab::Error) -> String {
    match e {
        octocrab::Error::GitHub { source, .. } => source.message.clone(),
        other => other.to_string(),
    }
}

/// Authenticated if `token` is set; anonymous access has a much lower rate limit.
fn client(token: Option<&str>) -> Result<octocrab::Octocrab, String> {
    let mut builder = octocrab::Octocrab::builder();
    if let Some(token) = token {
        builder = builder.personal_token(token.to_string());
    }
    builder
        .build()
        .map_err(|e| format!("building github client: {e}"))
}

/// Lookup timeout; octocrab sets none, so a stalled connection would hang.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(60);

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a download may go without receiving a single byte before it is
/// abandoned. An idle limit rather than a total one: a large binary on a
/// slow link is fine as long as it keeps moving, a dead connection is not.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The http client asset downloads use: unlike the daemon's shared internal
/// client it fails a connection that stalls instead of waiting forever.
pub fn download_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(IDLE_TIMEOUT)
        .build()
        .map_err(|e| format!("building the download client: {e}"))
}

/// A published release: its tag and the release message (markdown, possibly empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSummary {
    pub tag: String,
    pub body: String,
}

/// Longest release message kept, in characters; the rest is cut so one huge body cannot bloat
/// the api answer.
pub const MAX_NOTES_CHARS: usize = 8000;

/// `body` trimmed and cut to [`MAX_NOTES_CHARS`] characters (with an ellipsis when cut).
pub fn clip_notes(body: &str) -> String {
    let body = body.trim();
    if body.chars().count() <= MAX_NOTES_CHARS {
        return body.to_string();
    }
    let mut cut: String = body.chars().take(MAX_NOTES_CHARS).collect();
    cut.push('…');
    cut
}

/// Non-draft release tags of `source`'s repo, newest first. Pre-releases are only listed with
/// `include_prereleases`.
pub async fn list_tags(
    source: &str,
    token: Option<&str>,
    include_prereleases: bool,
) -> Result<Vec<String>, String> {
    Ok(list_releases(source, token, include_prereleases)
        .await?
        .into_iter()
        .map(|r| r.tag)
        .collect())
}

/// Like [`list_tags`], with each release's message.
pub async fn list_releases(
    source: &str,
    token: Option<&str>,
    include_prereleases: bool,
) -> Result<Vec<ReleaseSummary>, String> {
    tokio::time::timeout(RESOLVE_TIMEOUT, async {
        let repo_ref = parse_source(source)?;
        let octocrab = client(token)?;
        let page = octocrab
            .repos(&repo_ref.owner, &repo_ref.repo)
            .releases()
            .list()
            .per_page(100)
            .send()
            .await
            .map_err(|e| {
                format!(
                    "listing releases of {}/{}: {}",
                    repo_ref.owner,
                    repo_ref.repo,
                    describe(&e)
                )
            })?;
        Ok(page
            .items
            .into_iter()
            .filter(|r| !r.draft && (include_prereleases || !r.prerelease))
            .map(|r| ReleaseSummary {
                tag: r.tag_name,
                body: clip_notes(r.body.as_deref().unwrap_or("")),
            })
            .collect())
    })
    .await
    .map_err(|_| {
        format!(
            "github did not answer within {}s",
            RESOLVE_TIMEOUT.as_secs()
        )
    })?
}

/// `source`'s repo pinned to `tag`, as a release tag url.
pub fn pinned_source(source: &str, tag: &str) -> Result<String, String> {
    let repo_ref = parse_source(source)?;
    Ok(format!(
        "https://github.com/{}/{}/releases/tag/{tag}",
        repo_ref.owner, repo_ref.repo
    ))
}

/// The arches in `arches` that `assets` has no binary for, sorted and deduplicated.
pub fn missing_arches<'a>(
    assets: &BTreeMap<String, ReleaseAsset>,
    arches: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let mut missing: Vec<String> = arches
        .into_iter()
        .filter(|arch| !assets.contains_key(*arch))
        .map(str::to_string)
        .collect();
    missing.sort();
    missing.dedup();
    missing
}

/// Resolves `tag` of `source` exactly as a self-update run pinned to it would, and checks it has
/// an asset for every arch in `arches`. Lets a caller refuse before it changes anything.
pub async fn validate_pinned<'a>(
    source: &str,
    tag: &str,
    token: Option<&str>,
    policy: &VerifyPolicy,
    arches: impl IntoIterator<Item = &'a str>,
) -> Result<ResolvedRelease, String> {
    let pinned = pinned_source(source, tag)?;
    let resolved = resolve(&pinned, token, policy).await?;
    let missing = missing_arches(&resolved.assets, arches);
    if !missing.is_empty() {
        return Err(format!(
            "release {} has no binary for node arch {}",
            resolved.tag,
            missing.join(", ")
        ));
    }
    Ok(resolved)
}

/// Resolve `source` to its release and the assets published per architecture.
/// Finds the release whose backend is `version`: the pinned tag `v<version>` first, then
/// whatever `release_url` points at. `resolve` fetches one source (the caller picks the
/// token / test double); the last failure is reported when none matches.
pub async fn resolve_backend_release<F, Fut>(
    release_url: &str,
    version: &str,
    mut resolve: F,
) -> Result<ResolvedRelease, String>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<ResolvedRelease, String>>,
{
    let mut candidates = Vec::new();
    if let Ok(pinned) = pinned_source(release_url, &format!("v{version}")) {
        candidates.push(pinned);
    }
    candidates.push(release_url.to_string());

    let mut last_error = String::new();
    for source in candidates {
        match resolve(source).await {
            Ok(resolved) => match resolved.manifest.as_ref() {
                Some(m) if m.backend.version == version => return Ok(resolved),
                Some(m) => {
                    last_error = format!(
                        "release {} is backend {}, not {version}",
                        resolved.tag, m.backend.version
                    )
                }
                None => last_error = format!("release {} has no manifest.json", resolved.tag),
            },
            Err(e) => last_error = e,
        }
    }
    Err(last_error)
}

pub async fn resolve(
    source: &str,
    token: Option<&str>,
    policy: &VerifyPolicy,
) -> Result<ResolvedRelease, String> {
    resolve_with(source, token, false, policy).await
}

/// Like [`resolve`]; with `prereleases` a repo url (no pinned tag) resolves to the newest
/// release of any kind, pre-releases included, instead of the latest stable one.
pub async fn resolve_with(
    source: &str,
    token: Option<&str>,
    prereleases: bool,
    policy: &VerifyPolicy,
) -> Result<ResolvedRelease, String> {
    tokio::time::timeout(
        RESOLVE_TIMEOUT,
        resolve_inner(source, token, prereleases, policy),
    )
    .await
    .map_err(|_| {
        format!(
            "github did not answer within {}s",
            RESOLVE_TIMEOUT.as_secs()
        )
    })?
}

async fn resolve_inner(
    source: &str,
    token: Option<&str>,
    prereleases: bool,
    policy: &VerifyPolicy,
) -> Result<ResolvedRelease, String> {
    let repo_ref = parse_source(source)?;
    let octocrab = client(token)?;
    let repo_handler = octocrab.repos(&repo_ref.owner, &repo_ref.repo);
    let releases = repo_handler.releases();
    let release = match &repo_ref.tag {
        Some(tag) => releases.get_by_tag(tag).await.map_err(|e| {
            format!(
                "fetching release {tag} of {}/{}: {}",
                repo_ref.owner,
                repo_ref.repo,
                describe(&e)
            )
        })?,
        None if prereleases => {
            // GitHub lists newest first; `get_latest` would skip pre-releases.
            let page = releases.list().per_page(30).send().await.map_err(|e| {
                format!(
                    "listing releases of {}/{}: {}",
                    repo_ref.owner,
                    repo_ref.repo,
                    describe(&e)
                )
            })?;
            page.items.into_iter().find(|r| !r.draft).ok_or_else(|| {
                format!(
                    "{}/{} has no published release",
                    repo_ref.owner, repo_ref.repo
                )
            })?
        }
        None => releases.get_latest().await.map_err(|e| {
            format!(
                "fetching the latest release of {}/{}: {}",
                repo_ref.owner,
                repo_ref.repo,
                describe(&e)
            )
        })?,
    };

    let published: Vec<(String, u64)> = release
        .assets
        .iter()
        .map(|a| (a.name.clone(), a.id.0))
        .collect();
    // A pre-release is only accepted on the pre-release channel, and is verified with the
    // pre-release key; a stable release must verify with the release key.
    if release.prerelease && !prereleases {
        return Err(format!(
            "release {} is a pre-release and the pre-release channel is off",
            release.tag_name
        ));
    }
    let (manifest, signature_warning) = fetch_manifest(
        &published,
        &release.tag_name,
        release.prerelease,
        &repo_ref,
        token,
        policy,
    )
    .await?;
    let (assets, ui) = pick_assets(&published, manifest.as_ref())?;
    if assets.is_empty() {
        return Err(format!(
            "release {} has no clouduler-*-unknown-linux-gnu assets",
            release.tag_name
        ));
    }

    Ok(ResolvedRelease {
        owner: repo_ref.owner,
        repo: repo_ref.repo,
        tag: release.tag_name,
        assets,
        manifest,
        ui,
        signature_warning,
    })
}

/// Downloads and verifies the release's manifest. A missing or invalid signature (or manifest,
/// or key) is an error, unless `policy.allow_unsigned` turns it into a warning.
async fn fetch_manifest(
    published: &[(String, u64)],
    tag: &str,
    prerelease: bool,
    repo_ref: &RepoRef,
    token: Option<&str>,
    policy: &VerifyPolicy,
) -> Result<(Option<Manifest>, Option<String>), String> {
    let asset = |name: &str| {
        published
            .iter()
            .find(|(n, _)| n == name)
            .map(|(n, id)| ReleaseAsset {
                id: *id,
                name: n.clone(),
            })
    };
    let client = download_client()?;
    let Some(manifest_asset) = asset(MANIFEST_ASSET) else {
        let reason =
            format!("release {tag} has no {MANIFEST_ASSET}; unsigned releases are refused");
        return tolerate(policy, reason).map(|w| (None, Some(w)));
    };
    let raw = download_asset(
        &client,
        &repo_ref.owner,
        &repo_ref.repo,
        &manifest_asset,
        token,
    )
    .await?;
    let verified = async {
        let key = policy.key_for(prerelease)?;
        let sig_asset = asset(SIGNATURE_ASSET).ok_or_else(|| {
            format!("release {tag} has no {SIGNATURE_ASSET}; unsigned releases are refused")
        })?;
        let signature =
            download_asset(&client, &repo_ref.owner, &repo_ref.repo, &sig_asset, token).await?;
        verify_manifest(&raw, &String::from_utf8_lossy(&signature), &key)
    }
    .await;
    let warning = match verified {
        Ok(()) => None,
        Err(reason) => Some(tolerate(policy, reason)?),
    };
    Ok((Some(parse_manifest(&raw)?), warning))
}

/// The failure as an error, or as a logged warning when unsigned releases are allowed.
fn tolerate(policy: &VerifyPolicy, reason: String) -> Result<String, String> {
    if policy.allow_unsigned {
        tracing::warn!("{reason}; continuing because self_update.allow_unsigned is on");
        Ok(reason)
    } else {
        Err(reason)
    }
}

/// Download one release asset's raw bytes via the GitHub API, which (unlike
/// the asset's public `browser_download_url`) works the same way whether the
/// repo is public or private, as long as `token` is set for the latter.
pub async fn download_asset(
    client: &reqwest::Client,
    owner: &str,
    repo: &str,
    asset: &ReleaseAsset,
    token: Option<&str>,
) -> Result<Vec<u8>, String> {
    let url = format!(
        "https://api.github.com/repos/{owner}/{repo}/releases/assets/{}",
        asset.id
    );
    let mut request = client
        .get(&url)
        .header("Accept", "application/octet-stream")
        .header("User-Agent", "clouduler-self-update");
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request
        .send()
        .await
        .map_err(|e| format!("downloading {}: {e}", asset.name))?;
    if !response.status().is_success() {
        return Err(format!("{url} answered {}", response.status()));
    }
    if let Some(len) = response.content_length() {
        check_download_size(&asset.name, len)?;
    }
    let mut response = response;
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("reading {} body: {e}", asset.name))?
    {
        check_download_size(&asset.name, (body.len() + chunk.len()) as u64)?;
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Largest asset a node will buffer: a compromised or misbehaving server must not exhaust memory.
const MAX_ASSET_BYTES: u64 = 512 * 1024 * 1024;

fn check_download_size(name: &str, size: u64) -> Result<(), String> {
    if size > MAX_ASSET_BYTES {
        return Err(format!(
            "{name} exceeds the {} MiB download limit",
            MAX_ASSET_BYTES / (1024 * 1024)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn notes_are_trimmed_and_clipped() {
        assert_eq!(super::clip_notes("  - Add x\n"), "- Add x");
        let long = "a".repeat(super::MAX_NOTES_CHARS + 10);
        let clipped = super::clip_notes(&long);
        assert_eq!(clipped.chars().count(), super::MAX_NOTES_CHARS + 1);
        assert!(clipped.ends_with('…'));
    }

    use super::*;

    #[test]
    fn download_size_cap_is_enforced() {
        assert!(check_download_size("a", MAX_ASSET_BYTES).is_ok());
        assert!(check_download_size("a", MAX_ASSET_BYTES + 1).is_err());
    }

    #[test]
    fn missing_arches_lists_only_absent_ones() {
        let mut assets = BTreeMap::new();
        assets.insert(
            "x86_64".to_string(),
            ReleaseAsset {
                id: 1,
                name: asset_name("x86_64"),
            },
        );
        assert!(missing_arches(&assets, ["x86_64", "x86_64"]).is_empty());
        assert_eq!(
            missing_arches(&assets, ["aarch64", "x86_64", "aarch64"]),
            vec!["aarch64".to_string()]
        );
    }

    const TEST_KEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const TEST_SIG: &str = "untrusted comment: signature from minisign secret key
RWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=
trusted comment: timestamp:1555779966\tfile:test
QtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==";

    #[test]
    fn a_signed_manifest_verifies_and_a_tampered_one_does_not() {
        let key = parse_public_key(TEST_KEY).unwrap();
        assert!(verify_manifest(b"test", TEST_SIG, &key).is_ok());
        assert!(verify_manifest(b"Test", TEST_SIG, &key).is_err());
        assert!(verify_manifest(b"test", "garbage", &key)
            .unwrap_err()
            .contains("malformed"));
    }

    #[test]
    fn a_public_key_parses_as_a_file_or_a_bare_line() {
        let file = format!("untrusted comment: minisign public key E7620F1842B4E81F\n{TEST_KEY}\n");
        assert!(parse_public_key(&file).is_ok());
        assert!(parse_public_key(&format!("  {TEST_KEY}  ")).is_ok());
        assert!(parse_public_key("").is_err());
        assert!(parse_public_key("not a key").is_err());
        assert!(parse_public_key(&format!("{TEST_KEY}\n{TEST_KEY}")).is_err());
    }

    #[test]
    fn each_channel_uses_its_own_key_and_the_placeholders_fail_closed() {
        let none = VerifyPolicy::default();
        // The built-in files hold placeholders until the maintainer's keys are committed.
        if parse_public_key(BUILT_IN_RELEASE_KEY).is_err() {
            let e = none.key_for(false).unwrap_err();
            assert!(e.contains("no release signing key configured"), "{e}");
        }
        if parse_public_key(BUILT_IN_PRERELEASE_KEY).is_err() {
            let e = none.key_for(true).unwrap_err();
            assert!(e.contains("no pre-release signing key configured"), "{e}");
        }
        // An override on one channel does not leak into the other.
        let only_release = VerifyPolicy {
            release_key: Some(TEST_KEY.into()),
            ..VerifyPolicy::default()
        };
        assert!(only_release.key_for(false).is_ok());
        if parse_public_key(BUILT_IN_PRERELEASE_KEY).is_err() {
            assert!(only_release.key_for(true).is_err());
        }
        let only_pre = VerifyPolicy {
            prerelease_key: Some(TEST_KEY.into()),
            ..VerifyPolicy::default()
        };
        assert!(only_pre.key_for(true).is_ok());
        let bad = VerifyPolicy {
            release_key: Some("junk".into()),
            ..VerifyPolicy::default()
        };
        assert!(bad
            .key_for(false)
            .unwrap_err()
            .contains("release_public_key is invalid"));
    }

    #[test]
    fn allow_unsigned_turns_a_refusal_into_a_warning() {
        let strict = VerifyPolicy::default();
        assert_eq!(tolerate(&strict, "bad".into()), Err("bad".into()));
        let lax = VerifyPolicy {
            allow_unsigned: true,
            ..VerifyPolicy::default()
        };
        assert_eq!(tolerate(&lax, "bad".into()), Ok("bad".into()));
    }

    fn sample_manifest() -> Manifest {
        parse_manifest(
            br#"{"schema":1,"tag":"v0.20.0",
            "backend":{"version":"0.20.0","source_hash":"s","arch":{
              "x86_64":{"asset":"clouduler-x86_64-unknown-linux-gnu","blake3":"aa"},
              "aarch64":{"asset":"clouduler-aarch64-unknown-linux-gnu","blake3":"bb"}}},
            "ui":{"version":"0.20.0","source_hash":"u","asset":"clouduler-ui.zip","blake3":"cc"}}"#,
        )
        .expect("parse")
    }

    #[test]
    fn a_manifest_parses_and_a_foreign_schema_is_refused() {
        let manifest = sample_manifest();
        assert_eq!(manifest.backend.arch["aarch64"].blake3, "bb");
        assert_eq!(manifest.ui.blake3, "cc");
        assert!(parse_manifest(b"{}").is_err());
        let v2 = serde_json::to_vec(&Manifest {
            schema: 2,
            ..manifest
        })
        .unwrap();
        assert!(parse_manifest(&v2).unwrap_err().contains("schema 2"));
    }

    #[test]
    fn assets_follow_the_manifest_and_all_must_exist() {
        let manifest = sample_manifest();
        let published = vec![
            ("clouduler-x86_64-unknown-linux-gnu".to_string(), 1),
            ("clouduler-aarch64-unknown-linux-gnu".to_string(), 2),
            ("clouduler-ui.zip".to_string(), 3),
            ("manifest.json".to_string(), 4),
        ];
        let (assets, ui) = pick_assets(&published, Some(&manifest)).unwrap();
        assert_eq!(assets["aarch64"].id, 2);
        assert_eq!(ui.unwrap().id, 3);
        assert!(pick_assets(&published[..2], Some(&manifest)).is_err());
        assert!(pick_assets(&published[1..], Some(&manifest)).is_err());
    }

    #[test]
    fn a_release_without_a_manifest_keeps_the_legacy_assets_and_no_ui() {
        let published = vec![("clouduler-x86_64-unknown-linux-gnu".to_string(), 9)];
        let (assets, ui) = pick_assets(&published, None).unwrap();
        assert_eq!(assets.len(), 1);
        assert!(ui.is_none());
    }

    #[test]
    fn pinned_source_replaces_any_tag() {
        for src in [
            "https://github.com/A/b",
            "https://github.com/A/b/",
            "https://github.com/A/b/releases/tag/v0.1.0",
        ] {
            assert_eq!(
                pinned_source(src, "v0.17.3").unwrap(),
                "https://github.com/A/b/releases/tag/v0.17.3"
            );
        }
        assert!(pinned_source("https://example.com/A/b", "v1").is_err());
    }

    #[test]
    fn a_bare_repo_url_resolves_to_the_latest_release() {
        let repo_ref = parse_source("https://github.com/LiteApplication/clouduler").expect("parse");
        assert_eq!(repo_ref.owner, "LiteApplication");
        assert_eq!(repo_ref.repo, "clouduler");
        assert_eq!(repo_ref.tag, None);
    }

    #[test]
    fn a_trailing_slash_on_a_bare_repo_url_is_tolerated() {
        let repo_ref =
            parse_source("https://github.com/LiteApplication/clouduler/").expect("parse");
        assert_eq!(repo_ref.tag, None);
    }

    #[test]
    fn a_release_tag_url_pins_that_tag() {
        let repo_ref =
            parse_source("https://github.com/LiteApplication/clouduler/releases/tag/v0.1.0")
                .expect("parse");
        assert_eq!(repo_ref.owner, "LiteApplication");
        assert_eq!(repo_ref.repo, "clouduler");
        assert_eq!(repo_ref.tag.as_deref(), Some("v0.1.0"));
    }

    #[test]
    fn a_non_github_url_is_rejected() {
        assert!(parse_source("https://gitlab.com/org/repo").is_err());
    }

    #[test]
    fn a_url_missing_the_repo_is_rejected() {
        assert!(parse_source("https://github.com/LiteApplication").is_err());
    }

    #[test]
    fn an_unrecognized_path_suffix_is_rejected() {
        assert!(parse_source("https://github.com/LiteApplication/clouduler/issues/1").is_err());
    }

    #[test]
    fn the_asset_name_matches_this_projects_release_convention() {
        assert_eq!(asset_name("x86_64"), "clouduler-x86_64-unknown-linux-gnu");
        assert_eq!(asset_name("aarch64"), "clouduler-aarch64-unknown-linux-gnu");
    }
}
