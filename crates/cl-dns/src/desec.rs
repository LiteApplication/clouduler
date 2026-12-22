//! deSEC (desec.io) provider. deSEC stores whole RRsets (one name and type with every value), so the one-record-per-id
//! model clouduler works in is mapped on top: a record id is `TYPE|name|content` and every write reads the RRset, edits
//! its value list and writes it back.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::api::{Record, RecordInput, RecordType};
use crate::error::{DnsError, Result};
use crate::http::{self, Reply};
use crate::txt::{txt_quote, txt_unquote};

const DEFAULT_BASE_URL: &str = "https://desec.io/api/v1";
/// What "automatic" ttl (1) becomes when the zone allows it: low enough to follow changes, high enough to be polite.
const AUTO_TTL: u32 = 300;
/// deSEC's default minimum, used until the zone says otherwise.
const DEFAULT_MIN_TTL: u32 = 3600;

/// One lock per zone (per API base), shared by every client of it: an RRset
/// is changed by reading it, editing the values and writing it all back, so
/// two writers (a certificate challenge and a record publish) would otherwise
/// each drop the other's value.
fn zone_lock(base_url: &str, zone: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .entry(format!("{base_url}|{zone}"))
        .or_default()
        .clone()
}

pub struct Desec {
    http: reqwest::Client,
    base_url: String,
    token: String,
    min_ttl: Mutex<HashMap<String, u32>>,
}

#[derive(Debug, Deserialize)]
struct Domain {
    #[serde(default)]
    minimum_ttl: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct RRset {
    #[serde(default)]
    subname: String,
    #[serde(rename = "type")]
    kind: String,
    ttl: u32,
    records: Vec<String>,
}

impl Desec {
    /// `base_url` is for a self-hosted deSEC or a test server; `None` is desec.io.
    pub fn new(token: impl Into<String>, base_url: Option<&str>) -> Self {
        Desec {
            http: http::client(),
            base_url: base_url
                .unwrap_or(DEFAULT_BASE_URL)
                .trim_end_matches('/')
                .to_string(),
            token: token.into(),
            min_ttl: Mutex::new(HashMap::new()),
        }
    }

    fn req(&self, method: reqwest::Method, url: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, url)
            .header("Authorization", format!("Token {}", self.token))
    }

    /// Checks the token can see the zone and learns the zone's minimum ttl.
    pub async fn check_zone(&self, zone: &str) -> Result<()> {
        let url = format!("{}/domains/{}/", self.base_url, zone);
        let reply = http::send(&url, || self.req(reqwest::Method::GET, &url)).await?;
        if reply.status == reqwest::StatusCode::NOT_FOUND {
            return Err(DnsError::ZoneNotFound(zone.to_string()));
        }
        if !reply.status.is_success() {
            return Err(http::failure(&reply));
        }
        let domain: Domain = serde_json::from_str(&reply.body).map_err(|_| DnsError::Api {
            code: reply.status.as_u16() as u32,
            message: format!("unexpected response body: {}", reply.body),
        })?;
        self.min_ttl.lock().insert(
            zone.to_string(),
            domain.minimum_ttl.unwrap_or(DEFAULT_MIN_TTL),
        );
        Ok(())
    }

    fn min_ttl(&self, zone: &str) -> u32 {
        self.min_ttl
            .lock()
            .get(zone)
            .copied()
            .unwrap_or(DEFAULT_MIN_TTL)
    }

    /// The ttl "automatic" (1) is stored as in this zone.
    fn auto_ttl(&self, zone: &str) -> u32 {
        AUTO_TTL.max(self.min_ttl(zone))
    }

    fn wire_ttl(&self, zone: &str, ttl: u32) -> u32 {
        if ttl <= 1 {
            self.auto_ttl(zone)
        } else {
            ttl.max(self.min_ttl(zone))
        }
    }

    pub async fn list_records(
        &self,
        zone: &str,
        name: Option<&str>,
        kind: Option<RecordType>,
    ) -> Result<Vec<Record>> {
        let mut query: Vec<String> = Vec::new();
        if let Some(name) = name {
            query.push(format!("subname={}", subname(zone, name)?));
        }
        if let Some(kind) = kind {
            query.push(format!("type={}", type_str(kind)));
        }
        let mut url = format!("{}/domains/{}/rrsets/", self.base_url, zone);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&query.join("&"));
        }

        let mut out = Vec::new();
        let mut first_try = true;
        loop {
            let reply = http::send(&url, || self.req(reqwest::Method::GET, &url)).await?;
            // Past 500 matches deSEC insists on a cursor; the `first` link starts the walk.
            if first_try && reply.status == reqwest::StatusCode::BAD_REQUEST {
                if let Some(first) = link(&reply, "first") {
                    first_try = false;
                    url = first;
                    continue;
                }
            }
            first_try = false;
            if !reply.status.is_success() {
                return Err(zone_failure(&reply, zone));
            }
            let sets: Vec<RRset> =
                serde_json::from_str(&reply.body).map_err(|_| DnsError::Api {
                    code: reply.status.as_u16() as u32,
                    message: format!("unexpected response body: {}", reply.body),
                })?;
            for set in &sets {
                out.extend(self.records_of(zone, set));
            }
            match link(&reply, "next") {
                Some(next) => url = next,
                None => break,
            }
        }
        Ok(out)
    }

    fn records_of(&self, zone: &str, set: &RRset) -> Vec<Record> {
        let kind = parse_type(&set.kind);
        let name = fqdn(zone, &set.subname);
        let auto = self.auto_ttl(zone);
        set.records
            .iter()
            .map(|raw| {
                let content = from_wire(kind, raw);
                Record {
                    id: Some(record_id(&set.kind, &name, &content)),
                    zone_id: None,
                    name: name.clone(),
                    kind,
                    content,
                    ttl: if set.ttl == auto { 1 } else { set.ttl },
                    proxied: false,
                    comment: None,
                }
            })
            .collect()
    }

    async fn get_rrset(&self, zone: &str, sub: &str, kind: &str) -> Result<Option<RRset>> {
        let url = self.rrset_url(zone, sub, kind);
        let reply = http::send(&url, || self.req(reqwest::Method::GET, &url)).await?;
        if reply.status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !reply.status.is_success() {
            return Err(http::failure(&reply));
        }
        serde_json::from_str(&reply.body)
            .map(Some)
            .map_err(|_| DnsError::Api {
                code: reply.status.as_u16() as u32,
                message: format!("unexpected response body: {}", reply.body),
            })
    }

    fn rrset_url(&self, zone: &str, sub: &str, kind: &str) -> String {
        let sub = if sub.is_empty() { "@" } else { sub };
        format!(
            "{}/domains/{}/rrsets/{}/{}/",
            self.base_url, zone, sub, kind
        )
    }

    async fn write_rrset(
        &self,
        zone: &str,
        sub: &str,
        kind: &str,
        ttl: u32,
        records: &[String],
        existing: bool,
    ) -> Result<()> {
        let reply = if existing {
            let url = self.rrset_url(zone, sub, kind);
            let body = serde_json::json!({ "ttl": ttl, "records": records });
            http::send(&url, || self.req(reqwest::Method::PATCH, &url).json(&body)).await?
        } else {
            let url = format!("{}/domains/{}/rrsets/", self.base_url, zone);
            let body = serde_json::json!({
                "subname": sub, "type": kind, "ttl": ttl, "records": records,
            });
            http::send(&url, || self.req(reqwest::Method::POST, &url).json(&body)).await?
        };
        check_write(&reply)
    }

    pub async fn create_record(&self, zone: &str, input: &RecordInput) -> Result<Record> {
        let lock = zone_lock(&self.base_url, zone);
        let _guard = lock.lock().await;
        self.create_locked(zone, input).await
    }

    async fn create_locked(&self, zone: &str, input: &RecordInput) -> Result<Record> {
        let sub = subname(zone, &input.name)?;
        let kind = type_str(input.kind);
        let ttl = self.wire_ttl(zone, input.ttl);
        let wire = to_wire(input.kind, &input.content);
        let existing = self.get_rrset(zone, &sub, kind).await?;
        match existing {
            Some(set) => {
                let mut records = set.records;
                if !records.contains(&wire) {
                    records.push(wire);
                }
                self.write_rrset(zone, &sub, kind, ttl, &records, true)
                    .await?;
            }
            None => {
                self.write_rrset(zone, &sub, kind, ttl, &[wire], false)
                    .await?;
            }
        }
        Ok(self.record_for(zone, input))
    }

    fn record_for(&self, zone: &str, input: &RecordInput) -> Record {
        Record {
            id: Some(record_id(
                type_str(input.kind),
                &input.name.to_ascii_lowercase(),
                &input.content,
            )),
            zone_id: None,
            name: input.name.to_ascii_lowercase(),
            kind: input.kind,
            content: input.content.clone(),
            ttl: if input.ttl <= 1 {
                1
            } else {
                self.wire_ttl(zone, input.ttl)
            },
            proxied: false,
            comment: None,
        }
    }

    pub async fn update_record(&self, zone: &str, id: &str, input: &RecordInput) -> Result<Record> {
        let lock = zone_lock(&self.base_url, zone);
        let _guard = lock.lock().await;
        let (old_kind, old_name, old_content) = parse_id(id)?;
        let same_set =
            old_kind == type_str(input.kind) && old_name.eq_ignore_ascii_case(&input.name);
        if !same_set {
            self.delete_locked(zone, id).await?;
            return self.create_locked(zone, input).await;
        }
        let sub = subname(zone, &input.name)?;
        let kind = type_str(input.kind);
        let old_wire = to_wire(input.kind, &old_content);
        let new_wire = to_wire(input.kind, &input.content);
        let mut records = match self.get_rrset(zone, &sub, kind).await? {
            Some(set) => set.records,
            None => Vec::new(),
        };
        let existing = !records.is_empty();
        records.retain(|r| *r != old_wire && *r != new_wire);
        records.push(new_wire);
        let ttl = self.wire_ttl(zone, input.ttl);
        self.write_rrset(zone, &sub, kind, ttl, &records, existing)
            .await?;
        Ok(self.record_for(zone, input))
    }

    pub async fn delete_record(&self, zone: &str, id: &str) -> Result<()> {
        let lock = zone_lock(&self.base_url, zone);
        let _guard = lock.lock().await;
        self.delete_locked(zone, id).await
    }

    async fn delete_locked(&self, zone: &str, id: &str) -> Result<()> {
        let (kind_str, name, content) = parse_id(id)?;
        let sub = subname(zone, &name)?;
        let kind = parse_type(&kind_str);
        let Some(set) = self.get_rrset(zone, &sub, &kind_str).await? else {
            return Ok(());
        };
        let wire = to_wire(kind, &content);
        let remaining: Vec<String> = set
            .records
            .iter()
            .filter(|r| **r != wire && from_wire(kind, r) != content)
            .cloned()
            .collect();
        if remaining.len() == set.records.len() {
            return Ok(());
        }
        if remaining.is_empty() {
            let url = self.rrset_url(zone, &sub, &kind_str);
            let reply = http::send(&url, || self.req(reqwest::Method::DELETE, &url)).await?;
            check_write(&reply)
        } else {
            self.write_rrset(zone, &sub, &kind_str, set.ttl, &remaining, true)
                .await
        }
    }
}

fn check_write(reply: &Reply) -> Result<()> {
    if reply.status.is_success() {
        Ok(())
    } else {
        Err(http::failure(reply))
    }
}

fn zone_failure(reply: &Reply, zone: &str) -> DnsError {
    if reply.status == reqwest::StatusCode::NOT_FOUND {
        DnsError::ZoneNotFound(zone.to_string())
    } else {
        http::failure(reply)
    }
}

/// The `rel` link of a paginated reply: `Link: <url>; rel="next", <url>; rel="first"`.
fn link(reply: &Reply, rel: &str) -> Option<String> {
    let header = reply.headers.get("link")?.to_str().ok()?;
    header.split(',').find_map(|part| {
        let (target, params) = part.split_once(';')?;
        let wanted = format!("rel=\"{rel}\"");
        params.split(';').any(|p| p.trim() == wanted).then(|| {
            target
                .trim()
                .trim_start_matches('<')
                .trim_end_matches('>')
                .to_string()
        })
    })
}

/// The part of `name` left of the zone: empty for the apex.
fn subname(zone: &str, name: &str) -> Result<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let zone = zone.to_ascii_lowercase();
    if name == zone {
        return Ok(String::new());
    }
    name.strip_suffix(&format!(".{zone}"))
        .map(str::to_string)
        .ok_or_else(|| DnsError::Invalid(format!("{name} is not inside the zone {zone}")))
}

fn fqdn(zone: &str, sub: &str) -> String {
    if sub.is_empty() {
        zone.to_ascii_lowercase()
    } else {
        format!("{sub}.{zone}").to_ascii_lowercase()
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
    match s {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "CNAME" => RecordType::CNAME,
        "TXT" => RecordType::TXT,
        _ => RecordType::Other,
    }
}

fn to_wire(kind: RecordType, content: &str) -> String {
    match kind {
        RecordType::TXT => txt_quote(content),
        RecordType::CNAME if !content.ends_with('.') => format!("{content}."),
        _ => content.to_string(),
    }
}

fn from_wire(kind: RecordType, raw: &str) -> String {
    match kind {
        RecordType::TXT => txt_unquote(raw),
        RecordType::CNAME => raw.trim_end_matches('.').to_string(),
        _ => raw.to_string(),
    }
}

fn record_id(kind: &str, name: &str, content: &str) -> String {
    format!("{kind}|{name}|{content}")
}

fn parse_id(id: &str) -> Result<(String, String, String)> {
    let mut parts = id.splitn(3, '|');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(kind), Some(name), Some(content)) => {
            Ok((kind.to_string(), name.to_string(), content.to_string()))
        }
        _ => Err(DnsError::RecordNotFound(id.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn desec(server: &MockServer) -> Desec {
        Mock::given(method("GET"))
            .and(path("/domains/example.net/"))
            .and(header("Authorization", "Token tok"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "name": "example.net", "minimum_ttl": 3600 }),
                ),
            )
            .mount(server)
            .await;
        let d = Desec::new("tok", Some(&server.uri()));
        d.check_zone("example.net").await.unwrap();
        d
    }

    /// An RRset store that answers like deSEC, slowly enough that unserialized
    /// read-modify-write cycles would overlap.
    struct Store(std::sync::Mutex<Option<Vec<String>>>);

    impl wiremock::Respond for Store {
        fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
            let mut set = self.0.lock().unwrap();
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let records = || -> Vec<String> {
                body["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect()
            };
            match req.method.as_str() {
                "GET" => match &*set {
                    Some(records) => ResponseTemplate::new(200)
                        .set_delay(std::time::Duration::from_millis(100))
                        .set_body_json(serde_json::json!({
                            "subname": "a", "type": "TXT", "ttl": 3600, "records": records,
                        })),
                    None => {
                        ResponseTemplate::new(404).set_delay(std::time::Duration::from_millis(100))
                    }
                },
                _ => {
                    *set = Some(records());
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({}))
                }
            }
        }
    }

    #[tokio::test]
    async fn concurrent_writes_to_one_rrset_do_not_drop_each_other() {
        struct Shared(Arc<Store>);
        impl wiremock::Respond for Shared {
            fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
                self.0.respond(req)
            }
        }
        let server = MockServer::start().await;
        let shared = Arc::new(Store(std::sync::Mutex::new(None)));
        Mock::given(path("/domains/example.net/rrsets/a/TXT/"))
            .respond_with(Shared(shared.clone()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/domains/example.net/rrsets/"))
            .respond_with(Shared(shared.clone()))
            .mount(&server)
            .await;
        let a = Desec::new("tok", Some(&server.uri()));
        let b = Desec::new("tok", Some(&server.uri()));
        let make = |content: &str| RecordInput {
            name: "a.example.net".to_string(),
            kind: RecordType::TXT,
            content: content.to_string(),
            ttl: 3600,
            proxied: false,
            comment: None,
        };
        let (one, two) = (make("one"), make("two"));
        let (x, y) = tokio::join!(
            a.create_record("example.net", &one),
            b.create_record("example.net", &two),
        );
        x.unwrap();
        y.unwrap();
        let records = shared.0.lock().unwrap().clone().unwrap();
        assert_eq!(records.len(), 2, "{records:?}");
    }

    #[tokio::test]
    async fn a_zone_the_token_cannot_see_is_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/domains/nope.net/"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let d = Desec::new("tok", Some(&server.uri()));
        let err = d.check_zone("nope.net").await.unwrap_err();
        assert!(matches!(err, DnsError::ZoneNotFound(z) if z == "nope.net"));
    }

    #[tokio::test]
    async fn a_bad_token_is_an_auth_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(401).set_body_string("Invalid token."))
            .mount(&server)
            .await;
        let d = Desec::new("bad", Some(&server.uri()));
        assert!(matches!(
            d.check_zone("example.net").await,
            Err(DnsError::Auth(_))
        ));
    }

    #[tokio::test]
    async fn rrsets_come_back_as_one_record_per_value() {
        let server = MockServer::start().await;
        let d = desec(&server).await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                { "subname": "", "type": "A", "ttl": 3600, "records": ["1.1.1.1", "2.2.2.2"] },
                { "subname": "www", "type": "CNAME", "ttl": 7200, "records": ["host.example.net."] },
                { "subname": "_acme-challenge.www", "type": "TXT", "ttl": 3600, "records": ["\"abc\""] },
                { "subname": "", "type": "MX", "ttl": 3600, "records": ["10 mail.example.net."] }
            ])))
            .mount(&server)
            .await;
        let records = d.list_records("example.net", None, None).await.unwrap();
        assert_eq!(records.len(), 5);
        assert_eq!(records[0].name, "example.net");
        assert_eq!(
            records[0].ttl, 1,
            "the zone's auto ttl reads back as automatic"
        );
        assert_eq!(records[2].content, "host.example.net");
        assert_eq!(records[2].ttl, 7200);
        assert_eq!(records[3].content, "abc");
        assert_eq!(records[3].name, "_acme-challenge.www.example.net");
        assert_eq!(records[4].kind, RecordType::Other);
    }

    #[tokio::test]
    async fn listing_follows_the_next_link() {
        let server = MockServer::start().await;
        let d = desec(&server).await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/"))
            .and(query_param("cursor", "c2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                { "subname": "b", "type": "A", "ttl": 3600, "records": ["2.2.2.2"] }
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "Link",
                        format!(
                            "<{}/domains/example.net/rrsets/?cursor=c2>; rel=\"next\"",
                            server.uri()
                        )
                        .as_str(),
                    )
                    .set_body_json(serde_json::json!([
                        { "subname": "a", "type": "A", "ttl": 3600, "records": ["1.1.1.1"] }
                    ])),
            )
            .with_priority(5)
            .mount(&server)
            .await;
        let records = d.list_records("example.net", None, None).await.unwrap();
        let names: Vec<_> = records.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["a.example.net", "b.example.net"]);
    }

    #[tokio::test]
    async fn listing_filters_by_subname_and_type() {
        let server = MockServer::start().await;
        let d = desec(&server).await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/"))
            .and(query_param("subname", "_acme-challenge.www"))
            .and(query_param("type", "TXT"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(1)
            .mount(&server)
            .await;
        let records = d
            .list_records(
                "example.net",
                Some("_acme-challenge.www.example.net"),
                Some(RecordType::TXT),
            )
            .await
            .unwrap();
        assert!(records.is_empty());
    }

    fn input(name: &str, kind: RecordType, content: &str, ttl: u32) -> RecordInput {
        RecordInput {
            name: name.to_string(),
            kind,
            content: content.to_string(),
            ttl,
            proxied: false,
            comment: Some("ignored".to_string()),
        }
    }

    #[tokio::test]
    async fn creating_in_a_new_rrset_posts_it_with_the_zones_minimum_ttl() {
        let server = MockServer::start().await;
        let d = desec(&server).await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/_acme-challenge/TXT/"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/domains/example.net/rrsets/"))
            .and(body_json(serde_json::json!({
                "subname": "_acme-challenge", "type": "TXT", "ttl": 3600, "records": ["\"tok123\""]
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let rec = d
            .create_record(
                "example.net",
                &input("_acme-challenge.example.net", RecordType::TXT, "tok123", 60),
            )
            .await
            .unwrap();
        assert_eq!(rec.content, "tok123");
        assert!(rec.id.is_some());
    }

    #[tokio::test]
    async fn creating_next_to_an_existing_value_patches_the_rrset() {
        let server = MockServer::start().await;
        let d = desec(&server).await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/@/A/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(
                { "subname": "", "type": "A", "ttl": 3600, "records": ["1.1.1.1"] }
            )))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/domains/example.net/rrsets/@/A/"))
            .and(body_json(
                serde_json::json!({ "ttl": 3600, "records": ["1.1.1.1", "2.2.2.2"] }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        d.create_record(
            "example.net",
            &input("example.net", RecordType::A, "2.2.2.2", 1),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_cname_target_is_sent_as_an_absolute_name() {
        let server = MockServer::start().await;
        let d = desec(&server).await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/app/CNAME/"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/domains/example.net/rrsets/"))
            .and(body_json(serde_json::json!({
                "subname": "app", "type": "CNAME", "ttl": 3600, "records": ["host.example.net."]
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        d.create_record(
            "example.net",
            &input("app.example.net", RecordType::CNAME, "host.example.net", 1),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn deleting_the_last_value_deletes_the_rrset() {
        let server = MockServer::start().await;
        let d = desec(&server).await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/www/A/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(
                { "subname": "www", "type": "A", "ttl": 3600, "records": ["1.1.1.1"] }
            )))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/domains/example.net/rrsets/www/A/"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        d.delete_record("example.net", "A|www.example.net|1.1.1.1")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn deleting_one_of_two_values_keeps_the_other() {
        let server = MockServer::start().await;
        let d = desec(&server).await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/www/A/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(
                { "subname": "www", "type": "A", "ttl": 3600, "records": ["1.1.1.1", "2.2.2.2"] }
            )))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/domains/example.net/rrsets/www/A/"))
            .and(body_json(
                serde_json::json!({ "ttl": 3600, "records": ["2.2.2.2"] }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        d.delete_record("example.net", "A|www.example.net|1.1.1.1")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn deleting_a_value_that_is_gone_is_fine() {
        let server = MockServer::start().await;
        let d = desec(&server).await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/www/A/"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        d.delete_record("example.net", "A|www.example.net|1.1.1.1")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn updating_a_value_replaces_it_in_place() {
        let server = MockServer::start().await;
        let d = desec(&server).await;
        Mock::given(method("GET"))
            .and(path("/domains/example.net/rrsets/www/A/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(
                { "subname": "www", "type": "A", "ttl": 3600, "records": ["1.1.1.1"] }
            )))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/domains/example.net/rrsets/www/A/"))
            .and(body_json(
                serde_json::json!({ "ttl": 3600, "records": ["3.3.3.3"] }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        d.update_record(
            "example.net",
            "A|www.example.net|1.1.1.1",
            &input("www.example.net", RecordType::A, "3.3.3.3", 1),
        )
        .await
        .unwrap();
    }

    #[test]
    fn names_map_to_subnames() {
        assert_eq!(subname("example.net", "example.net").unwrap(), "");
        assert_eq!(subname("example.net", "A.B.Example.net.").unwrap(), "a.b");
        assert!(subname("example.net", "example.org").is_err());
    }
}
