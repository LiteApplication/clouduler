//! Container log retention and log shipping.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::error::{ConfigError, Result};

pub const DEFAULT_LOG_MAX_SIZE: &str = "10m";
pub const DEFAULT_LOG_MAX_FILE: u32 = 3;

/// Drivers a service may pick with `logging.driver`. All of them keep
/// `clouduler logs` and `docker logs` working; `none` keeps nothing.
pub const LOG_DRIVERS: [&str; 4] = ["json-file", "local", "journald", "none"];

/// Label names the shipper sets itself.
const RESERVED_LABELS: [&str; 4] = ["stack", "service", "instance", "node"];

/// The driver clouduler gives containers that do not pick one.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "kebab-case")]
pub enum LogDriver {
    #[default]
    JsonFile,
    Local,
}

impl LogDriver {
    pub fn as_str(self) -> &'static str {
        match self {
            LogDriver::JsonFile => "json-file",
            LogDriver::Local => "local",
        }
    }
}

/// Log retention for every container, and an optional sink the logs are shipped to.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// Docker log driver for containers that do not set `logging:`.
    #[serde(default)]
    pub driver: LogDriver,
    /// Largest size of one log file before it rotates, e.g. `10m`.
    #[serde(default = "default_max_size")]
    pub max_size: String,
    /// How many rotated files are kept per container.
    #[serde(default = "default_max_file")]
    pub max_file: u32,
    /// Where container logs are sent. Absent means they stay on the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ship: Option<LogShipConfig>,
}

fn default_max_size() -> String {
    DEFAULT_LOG_MAX_SIZE.to_string()
}

fn default_max_file() -> u32 {
    DEFAULT_LOG_MAX_FILE
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            driver: LogDriver::default(),
            max_size: default_max_size(),
            max_file: default_max_file(),
            ship: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum LogSinkKind {
    Loki,
    Syslog,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum SyslogProtocol {
    #[default]
    Udp,
    Tcp,
    Tls,
}

/// Syslog facility names (RFC 5424 table 1).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum SyslogFacility {
    Kern,
    #[default]
    User,
    Mail,
    Daemon,
    Auth,
    Syslog,
    Lpr,
    News,
    Uucp,
    Cron,
    Authpriv,
    Ftp,
    Local0,
    Local1,
    Local2,
    Local3,
    Local4,
    Local5,
    Local6,
    Local7,
}

impl SyslogFacility {
    pub fn code(self) -> u8 {
        use SyslogFacility::*;
        match self {
            Kern => 0,
            User => 1,
            Mail => 2,
            Daemon => 3,
            Auth => 4,
            Syslog => 5,
            Lpr => 6,
            News => 7,
            Uucp => 8,
            Cron => 9,
            Authpriv => 10,
            Ftp => 11,
            Local0 => 16,
            Local1 => 17,
            Local2 => 18,
            Local3 => 19,
            Local4 => 20,
            Local5 => 21,
            Local6 => 22,
            Local7 => 23,
        }
    }
}

/// The sink container logs are shipped to. `url` and `tenant` are for `loki`;
/// `address`, `protocol` and `facility` for `syslog`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields)]
pub struct LogShipConfig {
    #[serde(rename = "type")]
    #[cfg_attr(feature = "ts", ts(rename = "type"))]
    pub kind: LogSinkKind,
    /// Off keeps the settings but ships nothing.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Loki base URL, e.g. `https://loki.example.org`. The push path is added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Loki `X-Scope-OrgID`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Syslog `host:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default)]
    pub protocol: SyslogProtocol,
    #[serde(default)]
    pub facility: SyslogFacility,
    /// Name of a cluster secret holding the whole `Authorization` header value
    /// (Loki only), e.g. `Bearer abc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_secret: Option<String>,
    /// Extra static labels on every line (structured data for syslog).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

fn default_true() -> bool {
    true
}

/// The driver and options a container is created with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveLogging {
    pub driver: String,
    pub options: BTreeMap<String, String>,
}

impl LoggingConfig {
    /// The log settings for a service: the cluster defaults, then the service's
    /// own `logging:`. The size caps are only inherited by drivers that take them.
    pub fn effective(&self, service: Option<&crate::stack::ServiceLogging>) -> EffectiveLogging {
        let driver = service
            .and_then(|s| s.driver.clone())
            .unwrap_or_else(|| self.driver.as_str().to_string());
        let mut options = BTreeMap::new();
        if driver == "json-file" || driver == "local" {
            options.insert("max-size".to_string(), self.max_size.clone());
            options.insert("max-file".to_string(), self.max_file.to_string());
        }
        if let Some(s) = service {
            options.extend(s.options.clone());
        }
        EffectiveLogging { driver, options }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if !valid_size(&self.max_size) || size_is_zero(&self.max_size) {
            return Err(ConfigError::invalid(
                "logging.max_size",
                format!("\"{}\" is not a size like 10m, 500k or 1g", self.max_size),
            ));
        }
        if self.max_file == 0 {
            return Err(ConfigError::invalid(
                "logging.max_file",
                "must be at least 1",
            ));
        }
        if let Some(ship) = &self.ship {
            ship.validate()?;
        }
        Ok(())
    }
}

impl LogShipConfig {
    fn validate(&self) -> Result<()> {
        let bad = |field: &str, msg: &str| {
            Err(ConfigError::invalid(format!("logging.ship.{field}"), msg))
        };
        match self.kind {
            LogSinkKind::Loki => {
                let Some(url) = self.url.as_deref() else {
                    return bad("url", "is required for a loki sink");
                };
                if !(url.starts_with("http://") || url.starts_with("https://"))
                    || url.contains(char::is_whitespace)
                    || url
                        .split_once("://")
                        .is_some_and(|(_, rest)| rest.is_empty())
                {
                    return bad("url", "must be an http:// or https:// URL");
                }
                if self.address.is_some() {
                    return bad("address", "is only for a syslog sink");
                }
            }
            LogSinkKind::Syslog => {
                let Some(address) = self.address.as_deref() else {
                    return bad("address", "is required for a syslog sink");
                };
                if !valid_host_port(address) {
                    return bad("address", "must be host:port");
                }
                if self.url.is_some() || self.tenant.is_some() {
                    return bad("url", "url and tenant are only for a loki sink");
                }
                if self.auth_secret.is_some() {
                    return bad("auth_secret", "is only for a loki sink");
                }
            }
        }
        if let Some(tenant) = &self.tenant {
            if tenant.is_empty() || tenant.contains(char::is_whitespace) {
                return bad("tenant", "must not be empty or contain spaces");
            }
        }
        if let Some(name) = &self.auth_secret {
            if name.is_empty() {
                return bad("auth_secret", "must not be empty");
            }
            // The secret is sent to the sink as a header: a reserved one (the cluster's own
            // tokens and keys, which no API reads back) must not be exportable this way.
            if name.starts_with("_clouduler") {
                return bad("auth_secret", "must name one of your own secrets");
            }
        }
        for key in self.labels.keys() {
            let mut chars = key.chars();
            let ok = chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !ok {
                return bad("labels", &format!("\"{key}\" is not a valid label name"));
            }
            if RESERVED_LABELS.contains(&key.as_str()) {
                return bad(
                    "labels",
                    &format!("\"{key}\" is set by clouduler and cannot be overridden"),
                );
            }
        }
        Ok(())
    }
}

fn valid_host_port(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    !host.is_empty()
        && !host.contains(char::is_whitespace)
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

/// `10m`, `500k`, `1g`, `100` (bytes), with an optional trailing `b`.
fn valid_size(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let digits = lower.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = &lower[digits.len()..];
    !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit())
        && matches!(unit, "" | "b" | "k" | "kb" | "m" | "mb" | "g" | "gb")
}

fn size_is_zero(s: &str) -> bool {
    s.trim_end_matches(|c: char| c.is_ascii_alphabetic())
        .chars()
        .all(|c| c == '0')
}

/// Checks a service's `logging:` block: the driver is one that keeps logs
/// readable, and its options are ones docker accepts for that driver.
pub fn validate_service_logging(
    at: &str,
    driver: Option<&str>,
    options: &BTreeMap<String, String>,
) -> Result<()> {
    if let Some(d) = driver {
        if !LOG_DRIVERS.contains(&d) {
            return Err(ConfigError::invalid(
                format!("{at}.driver"),
                format!(
                    "\"{d}\" is not supported, use one of {}. Remote drivers would break `clouduler logs`: ship logs with `logging.ship` in cluster.yaml instead",
                    LOG_DRIVERS.join(", ")
                ),
            ));
        }
    }
    let effective = driver.unwrap_or("json-file");
    let allowed: &[&str] = match effective {
        "json-file" => &[
            "max-size",
            "max-file",
            "compress",
            "tag",
            "labels",
            "labels-regex",
            "env",
            "env-regex",
        ],
        "local" => &["max-size", "max-file", "compress"],
        "journald" => &["tag", "labels", "labels-regex", "env", "env-regex"],
        _ => &[],
    };
    for (key, value) in options {
        let field = format!("{at}.options.{key}");
        if !allowed.contains(&key.as_str()) {
            let hint = if allowed.is_empty() {
                format!("the {effective} driver takes no options")
            } else {
                format!(
                    "not an option of {effective}, use one of {}",
                    allowed.join(", ")
                )
            };
            return Err(ConfigError::invalid(field, hint));
        }
        match key.as_str() {
            "max-size" if !valid_size(value) => {
                return Err(ConfigError::invalid(
                    field,
                    format!("\"{value}\" is not a size like 10m, 500k or 1g"),
                ));
            }
            "max-file" if value.parse::<u32>().map_or(true, |n| n == 0) => {
                return Err(ConfigError::invalid(
                    field,
                    "must be a whole number, at least 1",
                ));
            }
            "compress" if value != "true" && value != "false" => {
                return Err(ConfigError::invalid(field, "must be true or false"));
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_cap_json_file_logs() {
        let cfg = LoggingConfig::default();
        let e = cfg.effective(None);
        assert_eq!(e.driver, "json-file");
        assert_eq!(e.options["max-size"], "10m");
        assert_eq!(e.options["max-file"], "3");
    }

    #[test]
    fn size_validation() {
        assert!(valid_size("10m") && valid_size("500K") && valid_size("1gb") && valid_size("100"));
        assert!(!valid_size("m") && !valid_size("10x") && !valid_size("") && !valid_size("-1"));
    }

    #[test]
    fn rejects_unknown_driver_and_option() {
        let o = BTreeMap::new();
        let err = validate_service_logging("services.a.logging", Some("fluentd"), &o).unwrap_err();
        assert!(err.to_string().contains("logging.ship"));
        let mut o = BTreeMap::new();
        o.insert("max-size".to_string(), "x".to_string());
        assert!(validate_service_logging("a", Some("local"), &o).is_err());
        let mut o = BTreeMap::new();
        o.insert("tag".to_string(), "x".to_string());
        assert!(validate_service_logging("a", Some("local"), &o).is_err());
        assert!(validate_service_logging("a", Some("journald"), &o).is_ok());
        assert!(validate_service_logging("a", Some("none"), &o).is_err());
    }

    fn service_logging(yaml: &str) -> crate::stack::ServiceLogging {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn service_options_override_the_cluster_defaults() {
        let cfg = LoggingConfig::default();
        let e = cfg.effective(Some(&service_logging("options: { max-size: 1m }")));
        assert_eq!(e.driver, "json-file");
        assert_eq!(e.options["max-size"], "1m");
        assert_eq!(e.options["max-file"], "3");
        // numbers in YAML are accepted as option values
        let e = cfg.effective(Some(&service_logging("options: { max-file: 7 }")));
        assert_eq!(e.options["max-file"], "7");
    }

    #[test]
    fn other_drivers_do_not_inherit_the_size_caps() {
        let cfg = LoggingConfig::default();
        let e = cfg.effective(Some(&service_logging("driver: journald")));
        assert_eq!(e.driver, "journald");
        assert!(e.options.is_empty());
        let e = cfg.effective(Some(&service_logging("driver: local")));
        assert_eq!(e.options["max-size"], "10m");
        let e = cfg.effective(Some(&service_logging("driver: none")));
        assert!(e.options.is_empty());
    }
}
