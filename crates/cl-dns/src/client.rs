//! The DNS client every caller goes through: routes a zone id to the provider that owns the zone.
//!
//! Cloudflare keeps its own opaque zone ids. Zones served by another provider use `<provider>:<zone>` as their id, so a
//! zone id alone says where to send a request and the callers (record reconciler, ACME hooks) stay provider agnostic.

use crate::api::{Cloudflare, Record, RecordInput, RecordType};
use crate::error::{DnsError, Result};

/// What the ACME propagation check needs to know about a zone's authoritative nameservers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneInfo {
    /// The zone apex.
    pub name: String,
    /// Nameserver hostnames the provider reports. Empty means "look the zone's NS records up".
    pub name_servers: Vec<String>,
    /// Hosts to ask when no public NS record can be found, such as a private zone's own primary.
    pub fallback_servers: Vec<String>,
}

pub struct DnsClient {
    cloudflare: Option<Cloudflare>,
}

impl DnsClient {
    /// A client with no zones at all.
    pub fn new() -> Self {
        DnsClient { cloudflare: None }
    }

    pub fn with_cloudflare(mut self, cloudflare: Cloudflare) -> Self {
        self.cloudflare = Some(cloudflare);
        self
    }

    fn cloudflare(&self) -> Result<&Cloudflare> {
        self.cloudflare
            .as_ref()
            .ok_or_else(|| DnsError::Invalid("no cloudflare token is configured".to_string()))
    }

    /// Resolves a zone name to the id every other call takes.
    pub async fn zone_id(&self, name: &str) -> Result<String> {
        self.cloudflare()?.zone_id(name).await
    }

    pub async fn zone_info(&self, zone_id: &str) -> Result<ZoneInfo> {
        let (name, name_servers) = self.cloudflare()?.zone_info(zone_id).await?;
        Ok(ZoneInfo {
            name,
            name_servers,
            fallback_servers: Vec::new(),
        })
    }

    /// Lists records in a zone, optionally filtered by name and/or type.
    pub async fn list_records(
        &self,
        zone_id: &str,
        name: Option<&str>,
        kind: Option<RecordType>,
    ) -> Result<Vec<Record>> {
        self.cloudflare()?.list_records(zone_id, name, kind).await
    }

    pub async fn create_record(&self, zone_id: &str, record: &RecordInput) -> Result<Record> {
        self.cloudflare()?.create_record(zone_id, record).await
    }

    pub async fn update_record(
        &self,
        zone_id: &str,
        record_id: &str,
        record: &RecordInput,
    ) -> Result<Record> {
        self.cloudflare()?
            .update_record(zone_id, record_id, record)
            .await
    }

    pub async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<()> {
        self.cloudflare()?.delete_record(zone_id, record_id).await
    }
}

impl Default for DnsClient {
    fn default() -> Self {
        Self::new()
    }
}

impl From<Cloudflare> for DnsClient {
    fn from(cloudflare: Cloudflare) -> Self {
        DnsClient::new().with_cloudflare(cloudflare)
    }
}
