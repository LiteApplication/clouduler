//! Generic HTTP webhook provider: one endpoint that is sent JSON actions (`list`, `create`, `update`, `delete`) and
//! answers with JSON, so any DNS service with an API can be fronted by a few lines of script. The body shapes are
//! documented in docs/content/features/dns-publishing.mdx.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{Record, RecordInput, RecordType};
use crate::error::{DnsError, Result};
use crate::http::{self, Reply};

pub struct Webhook {
    http: reqwest::Client,
    url: String,
    secret: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListReply {
    #[serde(default)]
    records: Vec<WireRecord>,
}

#[derive(Debug, Deserialize)]
struct WireRecord {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    content: String,
    #[serde(default)]
    ttl: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct WriteReply {
    #[serde(default)]
    id: Option<String>,
}

impl Webhook {
    pub fn new(url: impl Into<String>, secret: Option<String>) -> Self {
        Webhook {
            http: http::client(),
            url: url.into(),
            secret: secret.filter(|s| !s.is_empty()),
        }
    }

    async fn call(&self, body: Value) -> Result<Reply> {
        let reply = http::send(&self.url, || {
            let mut req = self.http.post(&self.url).json(&body);
            if let Some(secret) = &self.secret {
                req = req.bearer_auth(secret);
            }
            req
        })
        .await?;
        Ok(reply)
    }

    pub async fn list_records(
        &self,
        zone: &str,
        name: Option<&str>,
        kind: Option<RecordType>,
    ) -> Result<Vec<Record>> {
        let mut body = json!({ "action": "list", "zone": zone });
        if let Some(name) = name {
            body["name"] = json!(name);
        }
        if let Some(kind) = kind {
            body["type"] = json!(type_str(kind));
        }
        let reply = self.call(body).await?;
        if !reply.status.is_success() {
            return Err(http::failure(&reply));
        }
        let parsed: ListReply = serde_json::from_str(&reply.body).map_err(|_| DnsError::Api {
            code: reply.status.as_u16() as u32,
            message: format!("unexpected response body: {}", preview(&reply.body)),
        })?;
        Ok(parsed
            .records
            .into_iter()
            .map(|r| {
                let name = r.name.trim_end_matches('.').to_ascii_lowercase();
                let kind = parse_type(&r.kind);
                Record {
                    id: Some(
                        r.id.filter(|id| !id.is_empty())
                            .unwrap_or_else(|| derived_id(&r.kind, &name, &r.content)),
                    ),
                    zone_id: None,
                    name,
                    kind,
                    content: r.content,
                    ttl: r.ttl.unwrap_or(1),
                    proxied: false,
                    comment: None,
                }
            })
            .collect())
    }

    pub async fn create_record(&self, zone: &str, input: &RecordInput) -> Result<Record> {
        let body = json!({ "action": "create", "zone": zone, "record": wire(input) });
        let reply = self.call(body).await?;
        if !reply.status.is_success() {
            return Err(http::failure(&reply));
        }
        let id = serde_json::from_str::<WriteReply>(&reply.body)
            .ok()
            .and_then(|r| r.id)
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| {
                derived_id(
                    type_str(input.kind),
                    &input.name.to_ascii_lowercase(),
                    &input.content,
                )
            });
        Ok(record_of(input, id))
    }

    pub async fn update_record(&self, zone: &str, id: &str, input: &RecordInput) -> Result<Record> {
        let body = json!({ "action": "update", "zone": zone, "id": id, "record": wire(input) });
        let reply = self.call(body).await?;
        if !reply.status.is_success() {
            return Err(http::failure(&reply));
        }
        let new_id = serde_json::from_str::<WriteReply>(&reply.body)
            .ok()
            .and_then(|r| r.id)
            .filter(|new| !new.is_empty())
            .unwrap_or_else(|| id.to_string());
        Ok(record_of(input, new_id))
    }

    /// A webhook that no longer has the record answers 404: that is the state we wanted.
    pub async fn delete_record(&self, zone: &str, id: &str) -> Result<()> {
        let mut body = json!({ "action": "delete", "zone": zone, "id": id });
        if let Some((kind, name, content)) = split_derived(id) {
            body["record"] = json!({ "name": name, "type": kind, "content": content });
        }
        let reply = self.call(body).await?;
        if reply.status.is_success() || reply.status == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(http::failure(&reply))
        }
    }
}

fn wire(input: &RecordInput) -> Value {
    json!({
        "name": input.name,
        "type": type_str(input.kind),
        "content": input.content,
        "ttl": input.ttl,
    })
}

fn record_of(input: &RecordInput, id: String) -> Record {
    Record {
        id: Some(id),
        zone_id: None,
        name: input.name.to_ascii_lowercase(),
        kind: input.kind,
        content: input.content.clone(),
        ttl: input.ttl,
        proxied: false,
        comment: None,
    }
}

fn derived_id(kind: &str, name: &str, content: &str) -> String {
    format!("{kind}|{name}|{content}")
}

fn split_derived(id: &str) -> Option<(&str, &str, &str)> {
    let mut parts = id.splitn(3, '|');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(kind), Some(name), Some(content)) => Some((kind, name, content)),
        _ => None,
    }
}

fn type_str(kind: RecordType) -> &'static str {
    match kind {
        RecordType::A => "A",
        RecordType::AAAA => "AAAA",
        RecordType::CNAME => "CNAME",
        RecordType::TXT => "TXT",
        RecordType::Other => "OTHER",
    }
}

fn parse_type(s: &str) -> RecordType {
    match s.to_ascii_uppercase().as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "CNAME" => RecordType::CNAME,
        "TXT" => RecordType::TXT,
        _ => RecordType::Other,
    }
}

fn preview(body: &str) -> String {
    body.trim().chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn input() -> RecordInput {
        RecordInput {
            name: "_acme-challenge.a.example.org".to_string(),
            kind: RecordType::TXT,
            content: "tok".to_string(),
            ttl: 60,
            proxied: false,
            comment: None,
        }
    }

    #[tokio::test]
    async fn create_sends_the_record_with_the_bearer_secret() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(header("Authorization", "Bearer s3cret"))
            .and(body_json(json!({
                "action": "create", "zone": "example.org",
                "record": { "name": "_acme-challenge.a.example.org", "type": "TXT", "content": "tok", "ttl": 60 }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "r-1" })))
            .expect(1)
            .mount(&server)
            .await;
        let hook = Webhook::new(server.uri(), Some("s3cret".to_string()));
        let rec = hook.create_record("example.org", &input()).await.unwrap();
        assert_eq!(rec.id.as_deref(), Some("r-1"));
    }

    #[tokio::test]
    async fn a_reply_without_an_id_gets_a_derived_one() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let hook = Webhook::new(server.uri(), None);
        let rec = hook.create_record("example.org", &input()).await.unwrap();
        assert_eq!(
            rec.id.as_deref(),
            Some("TXT|_acme-challenge.a.example.org|tok")
        );
    }

    #[tokio::test]
    async fn list_filters_and_maps_records() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_json(json!({
                "action": "list", "zone": "example.org",
                "name": "a.example.org", "type": "A"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "records": [
                    { "id": "7", "name": "A.example.org.", "type": "A", "content": "1.2.3.4", "ttl": 300 },
                    { "name": "a.example.org", "type": "MX", "content": "10 mail" }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let hook = Webhook::new(server.uri(), None);
        let records = hook
            .list_records("example.org", Some("a.example.org"), Some(RecordType::A))
            .await
            .unwrap();
        assert_eq!(records[0].id.as_deref(), Some("7"));
        assert_eq!(records[0].name, "a.example.org");
        assert_eq!(records[0].ttl, 300);
        assert_eq!(records[1].kind, RecordType::Other);
        assert_eq!(records[1].ttl, 1);
    }

    #[tokio::test]
    async fn update_and_delete_carry_the_id() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_json(json!({
                "action": "update", "zone": "example.org", "id": "7",
                "record": { "name": "_acme-challenge.a.example.org", "type": "TXT", "content": "tok", "ttl": 60 }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_json(
                json!({ "action": "delete", "zone": "example.org", "id": "7" }),
            ))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        let hook = Webhook::new(server.uri(), None);
        let rec = hook
            .update_record("example.org", "7", &input())
            .await
            .unwrap();
        assert_eq!(rec.id.as_deref(), Some("7"));
        hook.delete_record("example.org", "7").await.unwrap();
    }

    #[tokio::test]
    async fn derived_ids_send_the_record_on_delete() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_json(json!({
                "action": "delete", "zone": "example.org", "id": "A|a.example.org|1.2.3.4",
                "record": { "name": "a.example.org", "type": "A", "content": "1.2.3.4" }
            })))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let hook = Webhook::new(server.uri(), None);
        hook.delete_record("example.org", "A|a.example.org|1.2.3.4")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn an_error_status_carries_the_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(422).set_body_string("bad record"))
            .mount(&server)
            .await;
        let hook = Webhook::new(server.uri(), None);
        let err = hook
            .create_record("example.org", &input())
            .await
            .unwrap_err();
        assert!(matches!(&err, DnsError::Api { code: 422, message } if message == "bad record"));
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let elsewhere = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&elsewhere)
            .await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(307).insert_header("Location", elsewhere.uri().as_str()),
            )
            .mount(&server)
            .await;
        let hook = Webhook::new(server.uri(), Some("s3cret".to_string()));
        let err = hook
            .create_record("example.org", &input())
            .await
            .unwrap_err();
        assert!(matches!(err, DnsError::Api { code: 307, .. }), "{err}");
        assert!(elsewhere.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_rejected_secret_is_an_auth_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let hook = Webhook::new(server.uri(), Some("wrong".to_string()));
        let err = hook
            .list_records("example.org", None, None)
            .await
            .unwrap_err();
        assert!(matches!(err, DnsError::Auth(_)));
    }
}
