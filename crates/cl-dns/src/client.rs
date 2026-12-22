//! The DNS client every caller goes through: routes a zone id to the provider that owns the zone.
//!
//! Cloudflare keeps its own opaque zone ids. Zones served by another provider use `<provider>:<zone>` as their id, so a
//! zone id alone says where to send a request and the callers (record reconciler, ACME hooks) stay provider agnostic.
//!
//! Providers other than Cloudflare return TXT content as the plain value (no quotes) and take it the same way; the
//! client strips quotes from what the reconciler hands it, since the ownership tag is written quoted.

use std::collections::HashMap;

use crate::api::{Cloudflare, Record, RecordInput, RecordType};
use crate::desec::Desec;
use crate::error::{DnsError, Result};
use crate::rfc2136::Rfc2136;
use crate::txt::txt_plain;
use crate::webhook::Webhook;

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

/// A zone served by something other than Cloudflare.
enum Provider {
    Desec(Desec),
    Webhook(Webhook),
    Rfc2136(Rfc2136),
}

impl Provider {
    fn kind(&self) -> &'static str {
        match self {
            Provider::Desec(_) => "desec",
            Provider::Webhook(_) => "webhook",
            Provider::Rfc2136(_) => "rfc2136",
        }
    }
}

pub struct DnsClient {
    cloudflare: Option<Cloudflare>,
    /// Lowercase zone name to its provider.
    zones: HashMap<String, Provider>,
}

impl DnsClient {
    /// A client with no zones at all.
    pub fn new() -> Self {
        DnsClient {
            cloudflare: None,
            zones: HashMap::new(),
        }
    }

    pub fn with_cloudflare(mut self, cloudflare: Cloudflare) -> Self {
        self.cloudflare = Some(cloudflare);
        self
    }

    /// Serves `zone` with deSEC. `base_url` overrides desec.io, for a self-hosted instance.
    pub fn with_desec(mut self, zone: &str, token: &str, base_url: Option<&str>) -> Self {
        self.zones.insert(
            zone.to_ascii_lowercase(),
            Provider::Desec(Desec::new(token, base_url)),
        );
        self
    }

    /// Serves `zone` with RFC 2136 dynamic updates to `server`, signed with a base64 TSIG key.
    pub fn with_rfc2136(
        mut self,
        zone: &str,
        server: &str,
        key_name: &str,
        algorithm: &str,
        secret: &str,
    ) -> Result<Self> {
        self.add_rfc2136(zone, server, key_name, algorithm, secret)?;
        Ok(self)
    }

    /// Like `with_rfc2136`, but keeps the client usable when the settings are rejected.
    pub fn add_rfc2136(
        &mut self,
        zone: &str,
        server: &str,
        key_name: &str,
        algorithm: &str,
        secret: &str,
    ) -> Result<()> {
        self.zones.insert(
            zone.to_ascii_lowercase(),
            Provider::Rfc2136(Rfc2136::new(server, key_name, algorithm, secret)?),
        );
        Ok(())
    }

    /// Serves `zone` through a webhook, with an optional bearer secret.
    pub fn with_webhook(mut self, zone: &str, url: &str, secret: Option<String>) -> Self {
        self.zones.insert(
            zone.to_ascii_lowercase(),
            Provider::Webhook(Webhook::new(url, secret)),
        );
        self
    }

    fn cloudflare(&self) -> Result<&Cloudflare> {
        self.cloudflare
            .as_ref()
            .ok_or_else(|| DnsError::Invalid("no cloudflare token is configured".to_string()))
    }

    /// The provider and zone name behind a non-Cloudflare zone id.
    fn route<'a>(&'a self, zone_id: &'a str) -> Option<(&'a Provider, &'a str)> {
        let (kind, zone) = zone_id.split_once(':')?;
        let provider = self.zones.get(zone)?;
        (provider.kind() == kind).then_some((provider, zone))
    }

    /// Resolves a zone name to the id every other call takes.
    pub async fn zone_id(&self, name: &str) -> Result<String> {
        let key = name.to_ascii_lowercase();
        let Some(provider) = self.zones.get(&key) else {
            return self.cloudflare()?.zone_id(name).await;
        };
        match provider {
            Provider::Desec(desec) => desec.check_zone(&key).await?,
            Provider::Rfc2136(rfc) => rfc.check_zone(&key).await?,
            Provider::Webhook(_) => {}
        }
        Ok(format!("{}:{}", provider.kind(), key))
    }

    pub async fn zone_info(&self, zone_id: &str) -> Result<ZoneInfo> {
        let Some((provider, zone)) = self.route(zone_id) else {
            let (name, name_servers) = self.cloudflare()?.zone_info(zone_id).await?;
            return Ok(ZoneInfo {
                name,
                name_servers,
                fallback_servers: Vec::new(),
            });
        };
        Ok(match provider {
            // deSEC's nameservers are in the zone's public NS records.
            Provider::Desec(_) | Provider::Webhook(_) => ZoneInfo {
                name: zone.to_string(),
                ..ZoneInfo::default()
            },
            // The zone's public NS records say where the CA looks; a private zone has none, and its
            // own primary is the only server there is to ask.
            Provider::Rfc2136(rfc) => ZoneInfo {
                name: zone.to_string(),
                name_servers: Vec::new(),
                fallback_servers: vec![rfc.server_host()],
            },
        })
    }

    /// Lists records in a zone, optionally filtered by name and/or type.
    pub async fn list_records(
        &self,
        zone_id: &str,
        name: Option<&str>,
        kind: Option<RecordType>,
    ) -> Result<Vec<Record>> {
        let Some((provider, zone)) = self.route(zone_id) else {
            return self.cloudflare()?.list_records(zone_id, name, kind).await;
        };
        let mut records = match provider {
            Provider::Desec(desec) => desec.list_records(zone, name, kind).await?,
            Provider::Webhook(hook) => hook.list_records(zone, name, kind).await?,
            Provider::Rfc2136(rfc) => rfc.list_records(zone, name, kind).await?,
        };
        for record in &mut records {
            record.zone_id = Some(zone_id.to_string());
        }
        Ok(records)
    }

    pub async fn create_record(&self, zone_id: &str, record: &RecordInput) -> Result<Record> {
        let Some((provider, zone)) = self.route(zone_id) else {
            return self.cloudflare()?.create_record(zone_id, record).await;
        };
        let input = plain_input(record);
        let mut created = match provider {
            Provider::Desec(desec) => desec.create_record(zone, &input).await?,
            Provider::Webhook(hook) => hook.create_record(zone, &input).await?,
            Provider::Rfc2136(rfc) => rfc.create_record(zone, &input).await?,
        };
        created.zone_id = Some(zone_id.to_string());
        Ok(created)
    }

    pub async fn update_record(
        &self,
        zone_id: &str,
        record_id: &str,
        record: &RecordInput,
    ) -> Result<Record> {
        let Some((provider, zone)) = self.route(zone_id) else {
            return self
                .cloudflare()?
                .update_record(zone_id, record_id, record)
                .await;
        };
        let input = plain_input(record);
        let mut updated = match provider {
            Provider::Desec(desec) => desec.update_record(zone, record_id, &input).await?,
            Provider::Webhook(hook) => hook.update_record(zone, record_id, &input).await?,
            Provider::Rfc2136(rfc) => rfc.update_record(zone, record_id, &input).await?,
        };
        updated.zone_id = Some(zone_id.to_string());
        Ok(updated)
    }

    pub async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<()> {
        let Some((provider, zone)) = self.route(zone_id) else {
            return self.cloudflare()?.delete_record(zone_id, record_id).await;
        };
        match provider {
            Provider::Desec(desec) => desec.delete_record(zone, record_id).await,
            Provider::Webhook(hook) => hook.delete_record(zone, record_id).await,
            Provider::Rfc2136(rfc) => rfc.delete_record(zone, record_id).await,
        }
    }
}

/// The record as a provider other than Cloudflare takes it: TXT content unquoted, no comment.
fn plain_input(record: &RecordInput) -> RecordInput {
    let mut input = record.clone();
    if input.kind == RecordType::TXT {
        input.content = txt_plain(&input.content);
    }
    input.comment = None;
    input.proxied = false;
    input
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

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn a_desec_zone_gets_a_prefixed_id_and_routes_there() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "name": "example.net", "minimum_ttl": 3600 }),
                ),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                { "subname": "a", "type": "A", "ttl": 3600, "records": ["1.1.1.1"] }
            ])))
            .mount(&server)
            .await;
        let client = DnsClient::new().with_desec("Example.net", "tok", Some(&server.uri()));
        let id = client.zone_id("example.net").await.unwrap();
        assert_eq!(id, "desec:example.net");
        let records = client.list_records(&id, None, None).await.unwrap();
        assert_eq!(records[0].zone_id.as_deref(), Some("desec:example.net"));
        let info = client.zone_info(&id).await.unwrap();
        assert_eq!(info.name, "example.net");
        assert!(info.name_servers.is_empty());
    }

    #[tokio::test]
    async fn a_zone_without_a_provider_needs_cloudflare() {
        let client = DnsClient::new();
        let err = client.zone_id("example.org").await.unwrap_err();
        assert!(err.to_string().contains("cloudflare"), "{err}");
    }

    #[test]
    fn the_quoted_ownership_tag_is_sent_plain() {
        let input = RecordInput {
            name: "_clouduler.a.example.net".into(),
            kind: RecordType::TXT,
            content: "\"cluster=home;key=A:a.example.net\"".into(),
            ttl: 1,
            proxied: false,
            comment: Some("x".into()),
        };
        let plain = plain_input(&input);
        assert_eq!(plain.content, "cluster=home;key=A:a.example.net");
        assert!(plain.comment.is_none());
    }
}
