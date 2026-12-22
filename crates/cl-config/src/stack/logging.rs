//! A service's `logging:` block.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::de;

/// Log driver and options for one service. Anything left out comes from
/// `logging` in cluster.yaml.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceLogging {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(
        default,
        deserialize_with = "de::map_or_list",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub options: BTreeMap<String, String>,
}

impl super::StackFile {
    pub(super) fn validate_logging(&self) -> crate::error::Result<()> {
        for (name, svc) in &self.services {
            if let Some(l) = &svc.logging {
                crate::cluster::validate_service_logging(
                    &format!("services.{name}.logging"),
                    l.driver.as_deref(),
                    &l.options,
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::stack::StackFile;

    fn parse(logging: &str) -> crate::error::Result<StackFile> {
        StackFile::parse(&format!(
            "services:\n  a:\n    image: x\n    logging:\n{logging}"
        ))
    }

    #[test]
    fn compose_logging_block_is_parsed_and_checked() {
        let f = parse(
            "      driver: json-file\n      options:\n        max-size: 5m\n        max-file: 2\n",
        )
        .unwrap();
        let l = f.services["a"].logging.clone().unwrap();
        assert_eq!(l.options["max-file"], "2");
        assert!(parse("      driver: syslog\n").is_err());
        assert!(parse("      options:\n        max-size: huge\n").is_err());
        assert!(parse("      bogus: 1\n").is_err());
    }
}
