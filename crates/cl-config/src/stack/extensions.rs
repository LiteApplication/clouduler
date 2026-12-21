//! `x-clouduler`: clouduler's own extensions to the compose format. See
//! `docs/stacks.md` for the user facing reference.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::serde_helpers::{default_true, is_false, is_true};
use crate::stack::bytesize::ByteSize;
use crate::stack::port::Protocol;

/// Behaviours a proxy route can layer on.
///
/// Two forms are accepted. A bare string picks a middleware that needs no
/// settings (`redirect_https`, `strip_prefix`), and a single key map configures
/// one that does:
///
/// ```yaml
/// middlewares:
///   - redirect_https
///   - headers:
///       request:
///         X-Real-Source: clouduler
///       remove_response:
///         - Server
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(
    feature = "ts",
    derive(ts_rs::TS),
    // Serialized through `RawMiddleware`: a bare name, or a one-key map of settings.
    ts(export, type = "string | { [key: string]: unknown }")
)]
#[serde(try_from = "RawMiddleware", into = "RawMiddleware")]
pub enum Middleware {
    /// Answer plain HTTP with a redirect to the same URL over HTTPS.
    RedirectHttps,
    /// Strip the route's `path_prefix` before forwarding.
    StripPrefix,
    Headers(Headers),
    Cors(CorsPolicy),
    RedirectRegex(RedirectRegex),
    /// Requires a login through the cluster's `proxy.auth` portal before a
    /// request reaches the backend, so an app with no login of its own can
    /// still be protected. Bare `authenticated` lets any user of the identity
    /// provider in; the map form restricts by group.
    Authenticated(Authenticated),
}

/// Settings of the `authenticated` middleware.
///
/// ```yaml
/// middlewares:
///   - authenticated:
///       groups: [family, admins]
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct Authenticated {
    /// The user needs at least one of these groups (from the identity
    /// provider's `proxy.auth.groups_claim`). Empty means any logged-in user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Let requests from containers on the cluster's own networks through
    /// without a login. On by default, since service-to-service calls cannot
    /// do an interactive login; the check is on the real TCP peer.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub allow_internal: bool,
    /// Tell the app who the visitor is: `X-Remote-User`, `X-Remote-Groups`
    /// and, when the provider sent one, `X-Remote-Email`. Off by default. The
    /// proxy removes client-sent copies of these headers on every route.
    #[serde(default, skip_serializing_if = "is_false")]
    pub forward_headers: bool,
    /// Name of a cluster secret that signs a short-lived HS256 JWT sent as
    /// `X-Remote-Jwt`, so the app can verify the identity. Needs
    /// `forward_headers`. Mount the same secret in the app to verify it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_secret: Option<String>,
}

impl Default for Authenticated {
    fn default() -> Self {
        Self {
            groups: Vec::new(),
            allow_internal: true,
            forward_headers: false,
            jwt_secret: None,
        }
    }
}

/// Wire form. serde_yaml renders an externally tagged enum as a yaml tag
/// (`!Headers`), so the shapes are spelled out and mapped by hand.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum RawMiddleware {
    Bare(String),
    Configured(BTreeMap<String, serde_yaml::Value>),
}

impl TryFrom<RawMiddleware> for Middleware {
    type Error = String;

    fn try_from(raw: RawMiddleware) -> Result<Self, Self::Error> {
        match raw {
            RawMiddleware::Bare(name) => match name.as_str() {
                "redirect_https" => Ok(Middleware::RedirectHttps),
                "strip_prefix" => Ok(Middleware::StripPrefix),
                "authenticated" => Ok(Middleware::Authenticated(Authenticated::default())),
                // Naming one that needs settings without giving any is a
                // mistake worth reporting rather than defaulting.
                "headers" | "cors" | "redirect_regex" => {
                    Err(format!("middleware {name} needs settings, use a map"))
                }
                other => Err(format!("unknown middleware {other}")),
            },
            RawMiddleware::Configured(map) => {
                let mut entries = map.into_iter();
                let (name, value) = entries
                    .next()
                    .ok_or_else(|| "empty middleware entry".to_string())?;
                if entries.next().is_some() {
                    return Err(format!(
                        "middleware entry {name} must be the only key in its map"
                    ));
                }

                match name.as_str() {
                    "headers" => serde_yaml::from_value(value)
                        .map(Middleware::Headers)
                        .map_err(|e| format!("headers: {e}")),
                    "cors" => serde_yaml::from_value(value)
                        .map(Middleware::Cors)
                        .map_err(|e| format!("cors: {e}")),
                    "redirect_regex" => {
                        let redirect: RedirectRegex = serde_yaml::from_value(value)
                            .map_err(|e| format!("redirect_regex: {e}"))?;
                        if let Err(e) = regex::Regex::new(&redirect.regex) {
                            return Err(format!(
                                "redirect_regex: invalid regex \"{}\": {e}",
                                redirect.regex
                            ));
                        }
                        Ok(Middleware::RedirectRegex(redirect))
                    }
                    "authenticated" => {
                        let auth: Authenticated = if value.is_null() {
                            Authenticated::default()
                        } else {
                            serde_yaml::from_value(value)
                                .map_err(|e| format!("authenticated: {e}"))?
                        };
                        if auth.groups.iter().any(|g| g.trim().is_empty()) {
                            return Err(
                                "authenticated: groups must not contain an empty name".into()
                            );
                        }
                        if let Some(name) = &auth.jwt_secret {
                            if !auth.forward_headers {
                                return Err(
                                    "authenticated: jwt_secret needs forward_headers".into()
                                );
                            }
                            if name.trim().is_empty() || name.starts_with("_clouduler") {
                                return Err(
                                    "authenticated: jwt_secret must name one of your own secrets"
                                        .into(),
                                );
                            }
                        }
                        Ok(Middleware::Authenticated(auth))
                    }
                    "redirect_https" => Ok(Middleware::RedirectHttps),
                    "strip_prefix" => Ok(Middleware::StripPrefix),
                    other => Err(format!("unknown middleware {other}")),
                }
            }
        }
    }
}

impl From<Middleware> for RawMiddleware {
    fn from(mw: Middleware) -> Self {
        let name = mw.name().to_string();
        match mw {
            Middleware::RedirectHttps | Middleware::StripPrefix => RawMiddleware::Bare(name),
            Middleware::Authenticated(auth) if auth == Authenticated::default() => {
                RawMiddleware::Bare(name)
            }
            Middleware::Authenticated(auth) => RawMiddleware::Configured(BTreeMap::from([(
                name,
                serde_yaml::to_value(auth).unwrap_or(serde_yaml::Value::Null),
            )])),
            Middleware::Headers(headers) => RawMiddleware::Configured(BTreeMap::from([(
                name,
                serde_yaml::to_value(headers).unwrap_or(serde_yaml::Value::Null),
            )])),
            Middleware::Cors(cors) => RawMiddleware::Configured(BTreeMap::from([(
                name,
                serde_yaml::to_value(cors).unwrap_or(serde_yaml::Value::Null),
            )])),
            Middleware::RedirectRegex(redirect) => RawMiddleware::Configured(BTreeMap::from([(
                name,
                serde_yaml::to_value(redirect).unwrap_or(serde_yaml::Value::Null),
            )])),
        }
    }
}

impl Middleware {
    /// Stable name, for logs and for the ui.
    pub fn name(&self) -> &'static str {
        match self {
            Middleware::RedirectHttps => "redirect_https",
            Middleware::StripPrefix => "strip_prefix",
            Middleware::Headers(_) => "headers",
            Middleware::Cors(_) => "cors",
            Middleware::RedirectRegex(_) => "redirect_regex",
            Middleware::Authenticated(_) => "authenticated",
        }
    }
}

/// Cross-origin access control for one route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct CorsPolicy {
    /// Origins allowed to read the response. `["*"]` is rejected together with
    /// `allow_credentials`: browsers refuse that pairing.
    pub origins: Vec<String>,
    #[serde(
        default = "default_cors_methods",
        skip_serializing_if = "is_default_cors_methods"
    )]
    pub methods: Vec<String>,
    /// Headers a request may set. Empty echoes `Access-Control-Request-Headers`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_credentials: bool,
    /// How long a browser may cache a preflight result.
    #[cfg_attr(feature = "ts", ts(optional, as = "Option<String>"))]
    #[serde(
        default,
        with = "humantime_serde::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_age: Option<Duration>,
}

fn default_cors_methods() -> Vec<String> {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .into_iter()
        .map(String::from)
        .collect()
}

fn is_default_cors_methods(methods: &[String]) -> bool {
    methods == default_cors_methods().as_slice()
}

/// Header rewriting in both directions.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct Headers {
    /// Set on the request going to the container.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub request: BTreeMap<String, String>,
    /// Set on the response going back to the client.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub response: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_request: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_response: Vec<String>,
}

/// Rewrites a request's URL via regex and redirects to the result, instead of
/// the fixed-string target a UI-managed redirect rule uses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct RedirectRegex {
    /// Matched against the full request URL (`scheme://host/path?query`), not
    /// just the path, so a rewrite can also change the host.
    pub regex: String,
    /// The replacement, with `$1`, `$2`, ... substituted from the regex's
    /// capture groups.
    pub replacement: String,
    /// 301/308 (permanent) when true, 302/307 (temporary) when false.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub permanent: bool,
}

/// One HTTP route published through the reverse proxy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(
    feature = "ts",
    derive(ts_rs::TS),
    ts(export, rename = "ProxyRouteConfig")
)]
#[serde(deny_unknown_fields)]
pub struct ProxyRoute {
    /// Bare label gets the network's domain appended.
    pub host: String,
    /// Declared network this route is published on.
    pub network: String,
    /// Container port traffic is forwarded to.
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub middlewares: Vec<Middleware>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticky: Option<bool>,

    /// Largest request body to forward, e.g. `10MB`; bigger gets 413. Unset means
    /// no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_size: Option<ByteSize>,

    /// Let `Upgrade` requests through (websockets). On by default.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub websockets: bool,

    /// Forward the client's `Host` header instead of the backend's address. Off by
    /// default; needed for absolute URLs or virtual hosting.
    #[serde(default, skip_serializing_if = "is_false")]
    pub preserve_host: bool,

    /// How long to wait for the backend's response headers, connection time
    /// included. Unset means 30s, or no limit on an `http2` route; `0s`
    /// removes the limit on any route.
    #[cfg_attr(feature = "ts", ts(optional, as = "Option<String>"))]
    #[serde(
        default,
        with = "humantime_serde::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub response_timeout: Option<Duration>,

    /// Talk to the container in cleartext HTTP/2 (h2c), as gRPC needs. Per route,
    /// so routes on one host and port can mix h2c and HTTP/1.1. Upgrade requests
    /// on such a route still use HTTP/1.1.
    #[serde(default, skip_serializing_if = "is_false")]
    pub http2: bool,

    /// Publish this hostname's DNS through Cloudflare's proxy (orange cloud).
    /// Public networks only. A hostname is only proxied when every route behind it
    /// sets this.
    #[serde(default, skip_serializing_if = "is_false")]
    pub cloudflare_proxy: bool,

    /// Let clients on another network that reaches this route's network be
    /// answered with the node's address on their own network (`proxy.dns_server`),
    /// skipping the router. On by default; false answers with the route's own
    /// network address. Names are compared fully qualified; the shortcut is off
    /// for a hostname once any route behind it sets this false.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub private_shortcut: bool,
}

/// A non HTTP port routed over the overlay rather than the reverse proxy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExposePort {
    pub port: u16,
    pub published: u16,
    #[serde(default, skip_serializing_if = "is_default_protocol")]
    pub protocol: Protocol,
    pub network: String,
    /// Announce the real client to the backend with a PROXY protocol header.
    ///
    /// A published port is relayed in userspace (`cl_net::expose`), so the backend
    /// otherwise sees this node's bridge address for every client, which breaks
    /// per-client rate limits, fail2ban and allowlists (one abusive client gets
    /// the relay banned for everyone).
    ///
    /// Off by default: a backend not expecting the header sees a malformed
    /// request, so enable it on the backend first. TCP only; rejected on UDP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub proxy_protocol: bool,
    /// A hostname published for this port like a proxy route's `host` on
    /// `network` (DNS only: no TLS and no proxy routing, the port itself is
    /// what clients connect to). The network must have a domain. Published on
    /// every node, as the port is bound on each.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Same as `ProxyRoute::private_shortcut`, for `host`: false makes the
    /// client DNS server answer every client with the expose network's own
    /// address instead of the node's address on the client's network.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub private_shortcut: bool,
    /// Bind the port on every node (the default), each forwarding to
    /// whichever node runs the container. False binds it only on the nodes
    /// currently running the container, so it is not listened on, opened to
    /// containers or published in DNS anywhere else.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub all_nodes: bool,
}

fn is_default_protocol(p: &Protocol) -> bool {
    *p == Protocol::default()
}

/// Bind-mounts the host's docker socket into the container: the one escape
/// hatch from drive-backed mounts, for containers that control docker itself
/// (CI runners, docker-in-docker builds).
///
/// Equivalent to root on the host; only grant it to services trusted with root.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DockerSocket {
    /// Path the socket is mounted at inside the container.
    pub target: PathBuf,
    /// Read-write by default, as most docker clients must create containers.
    /// `mode: clouduler` refuses read-write, so it needs `read_only: true`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_only: bool,
    /// Which socket gets mounted.
    #[serde(default, skip_serializing_if = "DockerSocketMode::is_local")]
    pub mode: DockerSocketMode,
}

/// Where a `docker_socket` mount is served from.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum DockerSocketMode {
    /// The node's real docker socket: the full engine API, root on the host.
    #[default]
    Local,
    /// Clouduler's own socket: only the read-only image endpoints scanners (grype,
    /// syft) use, answered for every image in the cluster.
    Clouduler,
}

impl DockerSocketMode {
    fn is_local(&self) -> bool {
        *self == Self::Local
    }
}

/// What to do when the registry serves a newer image for a service's tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutoUpdateMode {
    /// Nothing happens on its own; updates are applied from the Updates page.
    #[default]
    Off,
    /// The leader updates the instance as if the Updates page's button had
    /// been clicked, once the delay has passed.
    Apply,
    /// The leader only raises an `update.available` alert.
    Notify,
}

impl AutoUpdateMode {
    fn parse(word: &str) -> Result<Self, String> {
        match word {
            "apply" | "true" => Ok(Self::Apply),
            "notify" => Ok(Self::Notify),
            "off" | "false" => Ok(Self::Off),
            other => Err(format!(
                "auto_update mode must be apply, notify or off, not \"{other}\""
            )),
        }
    }
}

/// `x-clouduler.auto_update` as written, at stack or service level.
///
/// Short forms: `true` / `"apply"`, `false`, `"notify"`. They set the mode
/// and a delay of zero. The map form `{mode, delay}` sets only the fields it
/// names, and the others are inherited (service from stack).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AutoUpdateSetting {
    pub mode: Option<AutoUpdateMode>,
    pub delay: Option<Duration>,
}

/// The resolved setting of one service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AutoUpdate {
    pub mode: AutoUpdateMode,
    /// How long after a newer digest is first seen it is applied.
    pub delay: Duration,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum RawAutoUpdate {
    Flag(bool),
    Word(String),
    Map(RawAutoUpdateMap),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAutoUpdateMap {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(
        default,
        with = "humantime_serde::option",
        skip_serializing_if = "Option::is_none"
    )]
    delay: Option<Duration>,
}

impl TryFrom<RawAutoUpdate> for AutoUpdateSetting {
    type Error = String;

    fn try_from(raw: RawAutoUpdate) -> Result<Self, String> {
        let short = |mode| AutoUpdateSetting {
            mode: Some(mode),
            delay: Some(Duration::ZERO),
        };
        match raw {
            RawAutoUpdate::Flag(true) => Ok(short(AutoUpdateMode::Apply)),
            RawAutoUpdate::Flag(false) => Ok(short(AutoUpdateMode::Off)),
            RawAutoUpdate::Word(w) => AutoUpdateMode::parse(&w).map(short),
            RawAutoUpdate::Map(m) => Ok(AutoUpdateSetting {
                mode: m.mode.as_deref().map(AutoUpdateMode::parse).transpose()?,
                delay: m.delay,
            }),
        }
    }
}

impl From<AutoUpdateSetting> for RawAutoUpdate {
    fn from(s: AutoUpdateSetting) -> Self {
        let word = |m: AutoUpdateMode| match m {
            AutoUpdateMode::Off => "off",
            AutoUpdateMode::Apply => "apply",
            AutoUpdateMode::Notify => "notify",
        };
        RawAutoUpdate::Map(RawAutoUpdateMap {
            mode: s.mode.map(|m| word(m).to_string()),
            delay: s.delay,
        })
    }
}

impl<'de> Deserialize<'de> for AutoUpdateSetting {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = RawAutoUpdate::deserialize(d)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

impl Serialize for AutoUpdateSetting {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        RawAutoUpdate::from(*self).serialize(s)
    }
}

impl AutoUpdateSetting {
    /// This setting layered over `base`: fields it leaves unset come from
    /// `base`.
    pub fn over(self, base: Option<AutoUpdateSetting>) -> AutoUpdateSetting {
        let base = base.unwrap_or_default();
        AutoUpdateSetting {
            mode: self.mode.or(base.mode),
            delay: self.delay.or(base.delay),
        }
    }

    pub fn resolve(self) -> AutoUpdate {
        AutoUpdate {
            mode: self.mode.unwrap_or_default(),
            delay: self.delay.unwrap_or_default(),
        }
    }
}

/// Per volume override of the drive's sync interval, plus the actions to run
/// around each replication. The interval is raised to
/// `MIN_VOLUME_SYNC_INTERVAL` when used.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct VolumeSyncOverride {
    #[serde(
        default,
        with = "humantime_serde::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub interval: Option<Duration>,
    /// Rejected by validation: replication cannot be turned off per volume.
    /// Kept as a field so the error can say why instead of "unknown field".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Name of one of this service's `actions`, run in its container on the
    /// primary node before each replication. A failure skips that
    /// replication. Service level only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// Action run after each replication attempt, whether it succeeded or
    /// was skipped because `before` failed. Service level only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// Per service/stack override of whether a restic backup stops this service's
/// containers first. `None` defers to the drive backup target, then to
/// stopping; see `StackFile::effective_backup_stop_before`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct BackupOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_before: Option<bool>,
}

/// Clouduler extensions on a single service.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ServiceExtensions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy: Vec<ProxyRoute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expose: Vec<ExposePort>,
    /// What this service's containers may reach, by network. Same entries as a
    /// stack network's `allowed`; a list here replaces the stack's list for
    /// that network, for this service only. Networks not listed here keep the
    /// stack's list.
    #[serde(
        default,
        deserialize_with = "super::allowed::map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub allowed: BTreeMap<String, Vec<super::allowed::AllowedTarget>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub volume_sync: BTreeMap<String, VolumeSyncOverride>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update: Option<AutoUpdateSetting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_socket: Option<DockerSocket>,
    /// Other services that must land on the same node. Transitively closed; see
    /// `StackFile::colocate_group`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub colocate: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupOverride>,
    /// Named commands an operator can run in this service's containers with
    /// one click. The key is the button's label.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub actions: BTreeMap<String, ServiceAction>,
    /// Alert muting, severity overrides and log watches for this service's
    /// containers, merged over the stack's. See [`super::StackAlerts`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts: Option<super::StackAlerts>,
    /// Bindings for this service's OpenTofu module (stored beside the stack,
    /// not in this file). Having a module is enough to enable the feature;
    /// this block adds secrets, configs and plain variables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terraform: Option<TerraformService>,
    /// Run this service on a cron schedule: a job, or one of its actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<super::Schedule>,
}

/// `x-clouduler.terraform`: what a service's module is handed as variables.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TerraformService {
    /// `false` pauses applies for this service. On by default.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Cluster secrets passed as `TF_VAR_<var>` (environment only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<TfSecretBinding>,
    /// Cluster configs passed as `TF_VAR_<var>` and/or written as a file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configs: Vec<TfConfigBinding>,
    /// Plain string variables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
    /// Module outputs written back as cluster secrets or configs after each
    /// successful apply. Part of this block, so changing a mapping re-applies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<TfOutputBinding>,
}

impl Default for TerraformService {
    fn default() -> Self {
        Self {
            enabled: true,
            secrets: Vec::new(),
            configs: Vec::new(),
            vars: BTreeMap::new(),
            outputs: Vec::new(),
        }
    }
}

/// One module output written to a cluster secret or config. Exactly one of
/// `secret` / `config` names the target object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TfOutputBinding {
    /// Name of the module's `output` block.
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<String>,
}

/// The object a [`TfOutputBinding`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TfOutputTarget<'a> {
    Secret(&'a str),
    Config(&'a str),
}

impl TfOutputBinding {
    /// `None` unless exactly one of `secret` / `config` is set.
    pub fn target(&self) -> Option<TfOutputTarget<'_>> {
        match (&self.secret, &self.config) {
            (Some(s), None) => Some(TfOutputTarget::Secret(s)),
            (None, Some(c)) => Some(TfOutputTarget::Config(c)),
            _ => None,
        }
    }
}

pub use crate::names::check_object_name;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TfSecretBinding {
    pub source: String,
    pub var: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TfConfigBinding {
    pub source: String,
    /// Variable name receiving the config's text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub var: Option<String>,
    /// File name (relative to the module's work dir) the config is written to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl TerraformService {
    /// Checks var names, duplicates and paths. `prefix` is the yaml path used in errors.
    pub fn validate(&self, prefix: &str) -> Result<(), crate::error::ConfigError> {
        use crate::error::ConfigError;
        let mut vars = std::collections::BTreeSet::new();
        let mut take_var = |field: String, var: &str| -> Result<(), ConfigError> {
            if !is_identifier(var) {
                return Err(ConfigError::invalid(
                    field,
                    format!("{var:?} is not a valid variable name (letters, digits, _ and -, not starting with a digit)"),
                ));
            }
            if !vars.insert(var.to_string()) {
                return Err(ConfigError::invalid(
                    field,
                    format!("variable {var:?} is bound more than once"),
                ));
            }
            Ok(())
        };
        for (i, s) in self.secrets.iter().enumerate() {
            take_var(format!("{prefix}.secrets[{i}].var"), &s.var)?;
        }
        let mut paths = std::collections::BTreeSet::new();
        for (i, c) in self.configs.iter().enumerate() {
            if c.var.is_none() && c.path.is_none() {
                return Err(ConfigError::invalid(
                    format!("{prefix}.configs[{i}]"),
                    "needs at least one of `var` or `path`",
                ));
            }
            if let Some(v) = &c.var {
                take_var(format!("{prefix}.configs[{i}].var"), v)?;
            }
            if let Some(p) = &c.path {
                let field = format!("{prefix}.configs[{i}].path");
                check_tf_path(p).map_err(|m| ConfigError::invalid(field.clone(), m))?;
                if !paths.insert(p.clone()) {
                    return Err(ConfigError::invalid(
                        field,
                        format!("path {p:?} is used more than once"),
                    ));
                }
            }
        }
        for v in self.vars.keys() {
            take_var(format!("{prefix}.vars.{v}"), v)?;
        }
        self.validate_outputs(prefix)
    }

    fn validate_outputs(&self, prefix: &str) -> Result<(), crate::error::ConfigError> {
        use crate::error::ConfigError;
        let mut names = std::collections::BTreeSet::new();
        let mut targets = std::collections::BTreeSet::new();
        for (i, o) in self.outputs.iter().enumerate() {
            let field = format!("{prefix}.outputs[{i}]");
            if !is_identifier(&o.output) {
                return Err(ConfigError::invalid(
                    format!("{field}.output"),
                    format!("{:?} is not a valid output name (letters, digits, _ and -, not starting with a digit)", o.output),
                ));
            }
            if !names.insert(o.output.as_str()) {
                return Err(ConfigError::invalid(
                    format!("{field}.output"),
                    format!("output {:?} is mapped more than once", o.output),
                ));
            }
            let target = o.target().ok_or_else(|| {
                ConfigError::invalid(&field, "needs exactly one of `secret` or `config`")
            })?;
            let (kind, name, inputs): (&str, &str, Vec<&str>) = match target {
                TfOutputTarget::Secret(n) => (
                    "secret",
                    n,
                    self.secrets.iter().map(|b| b.source.as_str()).collect(),
                ),
                TfOutputTarget::Config(n) => (
                    "config",
                    n,
                    self.configs.iter().map(|b| b.source.as_str()).collect(),
                ),
            };
            check_object_name(name)
                .map_err(|m| ConfigError::invalid(format!("{field}.{kind}"), m))?;
            if !targets.insert(target) {
                return Err(ConfigError::invalid(
                    format!("{field}.{kind}"),
                    format!("{kind} {name:?} is written by more than one output"),
                ));
            }
            if inputs.contains(&name) {
                return Err(ConfigError::invalid(
                    format!("{field}.{kind}"),
                    format!(
                        "{kind} {name:?} is also an input of this module: an output would feed back into its own apply"
                    ),
                ));
            }
        }
        Ok(())
    }
}

fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn check_tf_path(p: &str) -> Result<(), String> {
    if p.is_empty() {
        return Err("path is empty".into());
    }
    if p.starts_with('/') || p.starts_with('\\') || p.contains('\0') {
        return Err("path must be relative".into());
    }
    if p.split(['/', '\\'])
        .any(|c| c == ".." || c.is_empty() || c == ".")
    {
        return Err("path may not contain `..`, `.` or empty components".into());
    }
    let lower = p.to_ascii_lowercase();
    if lower.ends_with(".tf") || lower.ends_with(".tfstate") {
        return Err("path may not end in .tf or .tfstate".into());
    }
    Ok(())
}

/// A predefined command, run in a container when its action is triggered.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServiceAction {
    /// A shell string (run as `sh -c`) or an exec array.
    pub cmd: super::Command,
    /// User to run as. Defaults to the container's own user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// How long to wait for the command, default 30s, at most 300s.
    #[serde(
        default,
        with = "humantime_serde::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub timeout: Option<Duration>,
    /// Ask for confirmation in the UI before running. Off by default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirm: bool,
    /// Whether the action gets a button in the UI. Turn off for one that only
    /// exists to be a `volume_sync` `before`/`after` hook. On by default.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub show_in_ui: bool,
    /// Run in a separate one-off container (same image, mounts, environment,
    /// network and address) while the service's container is stopped, so the
    /// command can touch open files (`pg_resetwal`). The service restarts
    /// afterwards. Off by default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub standalone: bool,
    /// Image for the one-off container instead of the service's own. Needs
    /// `standalone: true`; pulled first when it is not on the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
}

impl ServiceAction {
    pub fn argv(&self) -> Vec<String> {
        match &self.cmd {
            super::Command::Shell(s) => vec!["sh".to_string(), "-c".to_string(), s.clone()],
            super::Command::Exec(v) => v.clone(),
        }
    }
}

/// Stack wide defaults under the top level `x-clouduler` key. Services
/// inherit these for any field they don't set themselves.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct StackDefaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update: Option<AutoUpdateSetting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub volume_sync: BTreeMap<String, VolumeSyncOverride>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupOverride>,
    /// `alerts: false` or a map. See [`super::StackAlerts`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts: Option<super::StackAlerts>,
    /// Pins the subnet of the stack's overlay network instead of taking the next
    /// free one. Only applied at creation: docker cannot re-address a live network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<ipnet::Ipv4Net>,
    /// Lower is more important (default 0). Stacks start and restart in
    /// ascending order and are stopped in descending order when a node is
    /// fenced. -1 also marks the stacks `clouduler emergency` brings back when
    /// it is given no stack name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    /// Display name shown instead of the stack name in the UI. Cosmetic only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pretty_name: Option<String>,
    /// Icon shown next to the stack in the UI: an `http(s)` URL, or
    /// `/api/served/<file>` for a config named `_clouduler_serve_<file>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Links shown on the stack's page, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<StackLink>,
}

/// Configs named `_clouduler_serve_<file>` are served, to signed-in users, at
/// `/api/served/<file>`.
pub const SERVED_PREFIX: &str = "_clouduler_serve_";
/// URL path prefix of served files.
pub const SERVED_URL_PREFIX: &str = "/api/served/";

/// One entry of `x-clouduler.links`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StackLink {
    /// Text shown for the link.
    pub name: String,
    /// `http(s)://...`, or a path on this cluster such as `/stacks/other`.
    pub url: String,
}

/// Longest `pretty_name` or link name, in characters.
pub const MAX_LABEL_CHARS: usize = 100;
/// Most links one stack may carry.
pub const MAX_LINKS: usize = 20;

impl StackDefaults {
    /// Checks `pretty_name`, `icon` and `links`. Only schemes a browser can show safely
    /// are accepted, so a stack file cannot plant a `javascript:` link.
    pub fn validate_presentation(&self) -> Result<(), crate::error::ConfigError> {
        use crate::error::ConfigError;
        if let Some(name) = &self.pretty_name {
            check_label("x-clouduler.pretty_name", name)?;
        }
        if let Some(icon) = &self.icon {
            let ok = match icon.strip_prefix(SERVED_URL_PREFIX) {
                Some(file) => check_object_name(&format!("{SERVED_PREFIX}{file}")).is_ok(),
                None => is_web_url(icon),
            };
            if !ok {
                return Err(ConfigError::invalid(
                    "x-clouduler.icon",
                    format!(
                        "must be an http(s) URL or {SERVED_URL_PREFIX}<file> for a config named {SERVED_PREFIX}<file>, got {icon:?}"
                    ),
                ));
            }
        }
        if self.links.len() > MAX_LINKS {
            return Err(ConfigError::invalid(
                "x-clouduler.links",
                format!("at most {MAX_LINKS} links"),
            ));
        }
        for (i, link) in self.links.iter().enumerate() {
            check_label(&format!("x-clouduler.links[{i}].name"), &link.name)?;
            let ok =
                is_web_url(&link.url) || (link.url.starts_with('/') && !link.url.starts_with("//"));
            if !ok {
                return Err(ConfigError::invalid(
                    format!("x-clouduler.links[{i}].url"),
                    format!(
                        "must be an http(s) URL or a path starting with /, got {:?}",
                        link.url
                    ),
                ));
            }
        }
        Ok(())
    }
}

fn check_label(at: &str, text: &str) -> Result<(), crate::error::ConfigError> {
    if text.trim().is_empty() || text.chars().count() > MAX_LABEL_CHARS {
        return Err(crate::error::ConfigError::invalid(
            at,
            format!("must be 1 to {MAX_LABEL_CHARS} characters"),
        ));
    }
    Ok(())
}

fn is_web_url(s: &str) -> bool {
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"));
    matches!(rest, Some(r) if !r.is_empty() && !r.contains(char::is_whitespace))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_route() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            r#"
proxy:
  - host: gitlab
    network: wan
    port: 80
    middlewares: [redirect_https, strip_prefix]
    sticky: true
"#,
        )
        .unwrap();
        let route = &ext.proxy[0];
        assert_eq!(route.host, "gitlab");
        assert_eq!(route.network, "wan");
        assert_eq!(route.port, 80);
        assert!(route.tls);
        assert_eq!(
            route.middlewares,
            vec![Middleware::RedirectHttps, Middleware::StripPrefix]
        );
        assert_eq!(route.sticky, Some(true));
    }

    #[test]
    fn parses_the_reverse_proxy_settings() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            r#"
proxy:
  - host: files
    network: wan
    port: 80
    max_body_size: 10MB
    websockets: false
    preserve_host: true
    response_timeout: 30s
    http2: true
"#,
        )
        .expect("parse");
        let route = &ext.proxy[0];
        assert_eq!(route.max_body_size, Some(ByteSize(10_000_000)));
        assert!(!route.websockets);
        assert!(route.preserve_host);
        assert_eq!(route.response_timeout, Some(Duration::from_secs(30)));
        assert!(route.http2);
    }

    /// Every new knob is optional and defaults to the pre-existing behaviour.
    #[test]
    fn the_proxy_settings_default_to_the_previous_behaviour() {
        let ext: ServiceExtensions =
            serde_yaml::from_str("proxy:\n  - host: site\n    network: wan\n    port: 80\n")
                .expect("parse");
        let route = &ext.proxy[0];
        assert_eq!(route.max_body_size, None);
        assert!(route.websockets, "websockets must stay on by default");
        assert!(!route.preserve_host);
        assert_eq!(route.response_timeout, None);
        assert!(!route.http2, "routes stay HTTP/1.1 unless asked");
    }

    /// Asserts the settings survive a real stack file end to end.
    #[test]
    fn the_example_stack_carries_its_proxy_settings() {
        let raw = include_str!("../../../../examples/stacks/gitlab.yaml");
        let file: serde_yaml::Value = serde_yaml::from_str(raw).expect("example parses");
        let ext = &file["services"]["gitlab"]["x-clouduler"];
        let ext: ServiceExtensions = serde_yaml::from_value(ext.clone()).expect("extensions parse");
        let route = &ext.proxy[0];
        assert_eq!(route.max_body_size, Some(ByteSize(2 * 1024 * 1024 * 1024)));
        assert!(route.preserve_host);
        assert!(route.websockets);
        assert_eq!(route.response_timeout, Some(Duration::from_secs(120)));
    }

    #[test]
    fn parses_expose() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            r#"
expose:
  - port: 22
    published: 2222
    protocol: tcp
    network: tailscale
"#,
        )
        .unwrap();
        let e = &ext.expose[0];
        assert_eq!(e.port, 22);
        assert_eq!(e.published, 2222);
        assert_eq!(e.protocol, Protocol::Tcp);
    }

    #[test]
    fn parses_volume_sync() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            r#"
volume_sync:
  gitlab-data:
    interval: 1h
    enabled: false
"#,
        )
        .unwrap();
        let o = &ext.volume_sync["gitlab-data"];
        assert_eq!(o.interval, Some(Duration::from_secs(3600)));
        // Still parsed so validation can reject it with an explanation.
        assert_eq!(o.enabled, Some(false));
    }

    #[test]
    fn parses_auto_update_and_node() {
        let ext: ServiceExtensions = serde_yaml::from_str("auto_update: true\nnode: n1\n").unwrap();
        assert_eq!(
            ext.auto_update.unwrap().resolve().mode,
            AutoUpdateMode::Apply
        );
        assert_eq!(ext.node.as_deref(), Some("n1"));
    }

    fn parse_auto(v: &str) -> Result<AutoUpdateSetting, serde_yaml::Error> {
        let ext: ServiceExtensions = serde_yaml::from_str(&format!("auto_update: {v}\n"))?;
        Ok(ext.auto_update.unwrap())
    }

    #[test]
    fn auto_update_short_forms_mean_zero_delay() {
        for (v, mode) in [
            ("false", AutoUpdateMode::Off),
            ("true", AutoUpdateMode::Apply),
            ("apply", AutoUpdateMode::Apply),
            ("notify", AutoUpdateMode::Notify),
        ] {
            let s = parse_auto(v).unwrap();
            assert_eq!(s.mode, Some(mode), "{v}");
            assert_eq!(s.delay, Some(Duration::ZERO), "{v}");
        }
        let err = parse_auto("sometimes").unwrap_err().to_string();
        assert!(err.contains("auto_update mode must be"), "{err}");
        assert!(parse_auto("3").is_err());
    }

    #[test]
    fn auto_update_map_form() {
        let s = parse_auto("{ mode: apply, delay: 24h }").unwrap();
        assert_eq!(s.mode, Some(AutoUpdateMode::Apply));
        assert_eq!(s.delay, Some(Duration::from_secs(86400)));
        let only_delay = parse_auto("{ delay: 1h }").unwrap();
        assert_eq!(only_delay.mode, None);
        assert!(parse_auto("{ mode: apply, delay: soon }").is_err());
        assert!(parse_auto("{ mode: apply, wait: 1h }").is_err());
        assert!(parse_auto("{ mode: nope }").is_err());
    }

    #[test]
    fn auto_update_round_trips() {
        for v in [
            "false",
            "notify",
            "{ mode: apply, delay: 2h }",
            "{ delay: 5m }",
        ] {
            let setting = parse_auto(v).unwrap();
            let ext = ServiceExtensions {
                auto_update: Some(setting),
                ..Default::default()
            };
            let back: ServiceExtensions =
                serde_yaml::from_str(&serde_yaml::to_string(&ext).unwrap()).unwrap();
            assert_eq!(back.auto_update, Some(setting), "{v}");
        }
    }

    #[test]
    fn parses_docker_socket() {
        let ext: ServiceExtensions =
            serde_yaml::from_str("docker_socket:\n  target: /var/run/docker.sock\n").unwrap();
        let ds = ext.docker_socket.expect("docker_socket");
        assert_eq!(ds.target, PathBuf::from("/var/run/docker.sock"));
        assert!(!ds.read_only, "read-write is the default");
    }

    #[test]
    fn docker_socket_read_only_opt_in() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            "docker_socket:\n  target: /var/run/docker.sock\n  read_only: true\n",
        )
        .unwrap();
        assert!(ext.docker_socket.unwrap().read_only);
    }

    #[test]
    fn docker_socket_mode_defaults_to_local() {
        let ext: ServiceExtensions =
            serde_yaml::from_str("docker_socket:\n  target: /var/run/docker.sock\n").unwrap();
        assert_eq!(ext.docker_socket.unwrap().mode, DockerSocketMode::Local);
    }

    #[test]
    fn docker_socket_mode_clouduler_parses() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            "docker_socket:\n  target: /var/run/docker.sock\n  mode: clouduler\n  read_only: true\n",
        )
        .unwrap();
        assert_eq!(ext.docker_socket.unwrap().mode, DockerSocketMode::Clouduler);
    }

    #[test]
    fn docker_socket_rejects_an_unknown_mode() {
        let err = serde_yaml::from_str::<ServiceExtensions>(
            "docker_socket:\n  target: /var/run/docker.sock\n  mode: remote\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("remote"), "{err}");
    }

    #[test]
    fn docker_socket_rejects_unknown_keys() {
        let err = serde_yaml::from_str::<ServiceExtensions>(
            "docker_socket:\n  target: /var/run/docker.sock\n  bogus: 1\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("bogus"), "{err}");
    }

    #[test]
    fn parses_backup_stop_before() {
        let ext: ServiceExtensions =
            serde_yaml::from_str("backup:\n  stop_before: false\n").unwrap();
        assert_eq!(
            ext.backup,
            Some(BackupOverride {
                stop_before: Some(false)
            })
        );
    }

    #[test]
    fn backup_rejects_unknown_keys() {
        let err = serde_yaml::from_str::<ServiceExtensions>("backup:\n  bogus: 1\n").unwrap_err();
        assert!(err.to_string().contains("bogus"), "{err}");
    }

    #[test]
    fn parses_colocate() {
        let ext: ServiceExtensions = serde_yaml::from_str("colocate: [db, cache]\n").unwrap();
        assert_eq!(ext.colocate, vec!["db".to_string(), "cache".to_string()]);
    }

    #[test]
    fn unknown_key_rejected() {
        let err = serde_yaml::from_str::<ServiceExtensions>("bogus: 1\n").unwrap_err();
        assert!(err.to_string().contains("bogus"));
    }

    #[test]
    fn bare_and_configured_middlewares_both_parse() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            r#"
proxy:
  - host: site
    network: wan
    port: 80
    middlewares:
      - redirect_https
      - strip_prefix
      - headers:
          request:
            X-Real-Source: clouduler
          remove_response:
            - Server
"#,
        )
        .expect("parse");

        let mw = &ext.proxy[0].middlewares;
        assert_eq!(
            mw.iter().map(|m| m.name()).collect::<Vec<_>>(),
            vec!["redirect_https", "strip_prefix", "headers"]
        );

        match &mw[2] {
            Middleware::Headers(headers) => {
                assert_eq!(
                    headers.request.get("X-Real-Source").map(String::as_str),
                    Some("clouduler")
                );
                assert_eq!(headers.remove_response, vec!["Server"]);
                assert!(headers.response.is_empty());
            }
            other => panic!("expected headers, got {other:?}"),
        }
    }

    #[test]
    fn cors_middleware_parses_with_defaults() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            r#"
proxy:
  - host: api
    network: wan
    port: 80
    middlewares:
      - cors:
          origins: ["https://app.example.com"]
"#,
        )
        .expect("parse");
        match &ext.proxy[0].middlewares[0] {
            Middleware::Cors(cors) => {
                assert_eq!(cors.origins, vec!["https://app.example.com"]);
                assert_eq!(cors.methods, default_cors_methods());
                assert!(cors.headers.is_empty());
                assert!(!cors.allow_credentials);
                assert_eq!(cors.max_age, None);
            }
            other => panic!("expected cors, got {other:?}"),
        }
    }

    #[test]
    fn bare_cors_is_rejected() {
        let err = serde_yaml::from_str::<ServiceExtensions>(
            "proxy:\n  - host: api\n    network: wan\n    port: 80\n    middlewares: [cors]\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("needs settings"), "{err}");
    }

    #[test]
    fn middleware_config_rejects_unknown_keys() {
        let err = serde_yaml::from_str::<ServiceExtensions>(
            r#"
proxy:
  - host: site
    network: wan
    port: 80
    middlewares:
      - headers:
          request: {}
          bogus: 1
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("bogus"), "{err}");
    }

    #[test]
    fn authenticated_takes_groups_and_round_trips() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            "proxy:\n  - host: site\n    network: wan\n    port: 80\n    middlewares:\n      - authenticated:\n          groups: [family]\n          allow_internal: false\n",
        )
        .unwrap();
        let Middleware::Authenticated(auth) = &ext.proxy[0].middlewares[0] else {
            panic!("expected authenticated");
        };
        assert_eq!(auth.groups, vec!["family"]);
        assert!(!auth.allow_internal);
        let back: ServiceExtensions =
            serde_yaml::from_str(&serde_yaml::to_string(&ext).unwrap()).unwrap();
        assert_eq!(back.proxy[0].middlewares, ext.proxy[0].middlewares);
    }

    #[test]
    fn authenticated_forwards_identity_only_when_asked() {
        let parse = |body: &str| {
            serde_yaml::from_str::<ServiceExtensions>(&format!(
                "proxy:\n  - host: site\n    network: wan\n    port: 80\n    middlewares:\n      - authenticated:\n{body}"
            ))
        };
        let ext =
            parse("          forward_headers: true\n          jwt_secret: sso-key\n").unwrap();
        let Middleware::Authenticated(auth) = &ext.proxy[0].middlewares[0] else {
            panic!("expected authenticated");
        };
        assert!(auth.forward_headers);
        assert_eq!(auth.jwt_secret.as_deref(), Some("sso-key"));
        let back: ServiceExtensions =
            serde_yaml::from_str(&serde_yaml::to_string(&ext).unwrap()).unwrap();
        assert_eq!(back.proxy[0].middlewares, ext.proxy[0].middlewares);
        let plain = parse("          groups: [a]\n").unwrap();
        let Middleware::Authenticated(auth) = &plain.proxy[0].middlewares[0] else {
            panic!("expected authenticated");
        };
        assert!(!auth.forward_headers && auth.jwt_secret.is_none());
        let err = parse("          jwt_secret: sso-key\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("needs forward_headers"), "{err}");
        let err = parse("          forward_headers: true\n          jwt_secret: _clouduler_x\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("your own secrets"), "{err}");
    }

    #[test]
    fn authenticated_is_a_bare_middleware() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            "proxy:\n  - host: site\n    network: wan\n    port: 80\n    middlewares: [authenticated]\n",
        )
        .expect("parse");
        assert_eq!(
            ext.proxy[0].middlewares,
            vec![Middleware::Authenticated(Authenticated::default())]
        );
    }

    #[test]
    fn redirect_regex_parses_with_capture_groups() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            r#"
proxy:
  - host: site
    network: wan
    port: 80
    middlewares:
      - redirect_regex:
          regex: "^/old/(.*)"
          replacement: "/new/$1"
          permanent: false
"#,
        )
        .expect("parse");
        match &ext.proxy[0].middlewares[0] {
            Middleware::RedirectRegex(r) => {
                assert_eq!(r.regex, "^/old/(.*)");
                assert_eq!(r.replacement, "/new/$1");
                assert!(!r.permanent);
            }
            other => panic!("expected redirect_regex, got {other:?}"),
        }
    }

    #[test]
    fn redirect_regex_defaults_to_permanent() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            "proxy:\n  - host: site\n    network: wan\n    port: 80\n    middlewares:\n      - redirect_regex:\n          regex: \"^/a$\"\n          replacement: \"/b\"\n",
        )
        .expect("parse");
        match &ext.proxy[0].middlewares[0] {
            Middleware::RedirectRegex(r) => assert!(r.permanent),
            other => panic!("expected redirect_regex, got {other:?}"),
        }
    }

    #[test]
    fn redirect_regex_rejects_an_invalid_pattern() {
        let err = serde_yaml::from_str::<ServiceExtensions>(
            "proxy:\n  - host: site\n    network: wan\n    port: 80\n    middlewares:\n      - redirect_regex:\n          regex: \"(unclosed\"\n          replacement: \"/b\"\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid regex"), "{err}");
    }

    #[test]
    fn middlewares_round_trip() {
        let original = Middleware::Headers(Headers {
            request: BTreeMap::from([("A".to_string(), "b".to_string())]),
            ..Default::default()
        });
        let encoded = serde_yaml::to_string(&original).expect("encode");
        let decoded: Middleware = serde_yaml::from_str(&encoded).expect("decode");
        assert_eq!(decoded, original);
    }
}

#[cfg(test)]
mod action_tests {
    use super::*;

    #[test]
    fn parses_actions() {
        let ext: ServiceExtensions = serde_yaml::from_str(
            "actions:\n  Reset WAL:\n    cmd: pg_resetwal -f /var/lib/postgresql/data\n    user: postgres\n    timeout: 1m\n    confirm: true\n    show_in_ui: false\n  Ping:\n    cmd: [echo, hi]\n",
        )
        .unwrap();
        let wal = &ext.actions["Reset WAL"];
        assert_eq!(wal.argv()[..2], ["sh", "-c"]);
        assert_eq!(wal.user.as_deref(), Some("postgres"));
        assert!(!wal.standalone);
        assert_eq!(wal.timeout, Some(Duration::from_secs(60)));
        assert!(wal.confirm);
        assert!(!wal.show_in_ui);
        assert!(ext.actions["Ping"].show_in_ui);
        assert!(!ext.actions["Ping"].confirm);
        assert_eq!(ext.actions["Ping"].argv(), ["echo", "hi"]);
    }
}
