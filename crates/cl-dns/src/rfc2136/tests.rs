use super::*;
use std::sync::{Arc, Mutex};

use hickory_proto::op::OpCode;
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{DNSClass, TSigResponseContext};
use tokio::net::TcpListener;

const SECRET: &str = "c2VjcmV0LXRzaWcta2V5LWZvci10ZXN0cw==";

#[derive(Default)]
struct Zone {
    records: Vec<DnsRecord>,
    signed_updates: usize,
    updates: usize,
    refuse_axfr: bool,
    /// Answer without a TSIG, as a forger on the path would.
    unsigned_replies: bool,
}

fn soa() -> DnsRecord {
    let name = fqdn_name("example.org").unwrap();
    DnsRecord::from_rdata(
        name.clone(),
        300,
        RData::SOA(SOA::new(name.clone(), name, 1, 3600, 600, 86400, 300)),
    )
}

fn handle(zone: &Mutex<Zone>, request: Message) -> Message {
    let mut zone = zone.lock().unwrap();
    let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
    reply.queries = request.queries.clone();
    if request.metadata.op_code == OpCode::Update {
        zone.updates += 1;
        if request.signature.is_some() {
            zone.signed_updates += 1;
        }
        for rec in &request.authorities {
            match rec.dns_class {
                DNSClass::IN => {
                    if !zone
                        .records
                        .iter()
                        .any(|r| r.name == rec.name && r.data == rec.data)
                    {
                        zone.records.push(rec.clone());
                    }
                }
                DNSClass::NONE => zone
                    .records
                    .retain(|r| !(r.name == rec.name && r.data == rec.data)),
                _ => zone.records.retain(|r| {
                    !(r.name == rec.name && r.data.record_type() == rec.data.record_type())
                }),
            }
        }
        return reply;
    }
    let query = &request.queries[0];
    match query.query_type() {
        WireType::AXFR => {
            if zone.refuse_axfr {
                reply.metadata.response_code = ResponseCode::Refused;
                return reply;
            }
            reply.answers.push(soa());
            reply.answers.extend(zone.records.iter().cloned());
            reply.answers.push(soa());
        }
        WireType::SOA => reply.answers.push(soa()),
        kind => reply.answers.extend(
            zone.records
                .iter()
                .filter(|r| r.name == *query.name() && r.data.record_type() == kind)
                .cloned(),
        ),
    }
    reply
}

fn signer() -> TSigner {
    TSigner::new(
        BASE64_STANDARD.decode(SECRET).unwrap(),
        TsigAlgorithm::HmacSha256,
        fqdn_name("clouduler.").unwrap(),
        TSIG_FUDGE,
    )
    .unwrap()
}

async fn serve() -> (Rfc2136, Arc<Mutex<Zone>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let zone = Arc::new(Mutex::new(Zone::default()));
    let shared = zone.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let zone = shared.clone();
            tokio::spawn(async move {
                while let Ok(raw) = read_frame(&mut stream).await {
                    let request = Message::from_vec(&raw).unwrap();
                    let request_mac = request.signature.as_ref().map(|s| s.data.mac.to_vec());
                    let id = request.metadata.id;
                    let mut reply = handle(&zone, request);
                    let unsigned = zone.lock().unwrap().unsigned_replies;
                    if let (Some(mac), false) = (request_mac, unsigned) {
                        let context = TSigResponseContext::new(id, now(), signer(), mac, None);
                        let tsig = context.sign(&reply.to_vec().unwrap()).unwrap();
                        reply.signature = Some(tsig);
                    }
                    if write_frame(&mut stream, &reply.to_vec().unwrap())
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    let client = Rfc2136::new(&addr.to_string(), "clouduler.", "hmac-sha256", SECRET).unwrap();
    (client, zone)
}

fn input(name: &str, kind: RecordType, content: &str) -> RecordInput {
    RecordInput {
        name: name.to_string(),
        kind,
        content: content.to_string(),
        ttl: 1,
        proxied: false,
        comment: Some("ignored".to_string()),
    }
}

#[tokio::test]
async fn an_unsigned_success_is_not_believed() {
    let (client, zone) = serve().await;
    zone.lock().unwrap().unsigned_replies = true;
    let err = client
        .create_record(
            "example.org",
            &input("app.example.org", RecordType::A, "192.0.2.7"),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DnsError::Auth(_)), "{err}");
}

#[tokio::test]
async fn the_zone_is_checked_with_an_soa_query() {
    let (client, _) = serve().await;
    client.check_zone("example.org").await.unwrap();
}

#[tokio::test]
async fn creating_sends_a_signed_update_and_the_record_can_be_found() {
    let (client, zone) = serve().await;
    client
        .create_record(
            "example.org",
            &input("app.example.org", RecordType::A, "192.0.2.7"),
        )
        .await
        .unwrap();
    {
        let zone = zone.lock().unwrap();
        assert_eq!(zone.updates, 1);
        assert_eq!(zone.signed_updates, 1, "updates carry a TSIG");
        assert_eq!(zone.records[0].ttl, AUTO_TTL);
    }
    let found = client
        .list_records("example.org", Some("app.example.org"), Some(RecordType::A))
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].content, "192.0.2.7");
    assert_eq!(found[0].ttl, 1, "the auto ttl reads back as automatic");
    assert_eq!(found[0].id.as_deref(), Some("A|app.example.org|192.0.2.7"));
}

#[tokio::test]
async fn a_txt_value_round_trips_without_quotes() {
    let (client, _) = serve().await;
    client
        .create_record(
            "example.org",
            &input(
                "_acme-challenge.app.example.org",
                RecordType::TXT,
                "tok-123",
            ),
        )
        .await
        .unwrap();
    let found = client
        .list_records(
            "example.org",
            Some("_acme-challenge.app.example.org"),
            Some(RecordType::TXT),
        )
        .await
        .unwrap();
    assert_eq!(found[0].content, "tok-123");
}

#[tokio::test]
async fn listing_a_whole_zone_transfers_it() {
    let (client, _) = serve().await;
    client
        .create_record(
            "example.org",
            &input("a.example.org", RecordType::A, "192.0.2.1"),
        )
        .await
        .unwrap();
    client
        .create_record(
            "example.org",
            &input("www.example.org", RecordType::CNAME, "a.example.org"),
        )
        .await
        .unwrap();
    client
        .create_record(
            "example.org",
            &input(
                "_clouduler.a.example.org",
                RecordType::TXT,
                "\"cluster=home\"",
            ),
        )
        .await
        .ok();
    let all = client
        .list_records("example.org", None, None)
        .await
        .unwrap();
    assert!(all
        .iter()
        .any(|r| r.name == "a.example.org" && r.content == "192.0.2.1"));
    let cname = all.iter().find(|r| r.kind == RecordType::CNAME).unwrap();
    assert_eq!(cname.content, "a.example.org", "no trailing dot");
    assert!(all.iter().all(|r| r.kind != RecordType::Other));
}

#[tokio::test]
async fn an_unsigned_zone_transfer_is_not_believed() {
    let (client, zone) = serve().await;
    zone.lock().unwrap().unsigned_replies = true;
    let err = client
        .list_records("example.org", None, None)
        .await
        .unwrap_err();
    assert!(matches!(err, DnsError::Auth(_)), "{err}");
}

#[tokio::test]
async fn updating_replaces_the_old_value() {
    let (client, zone) = serve().await;
    let created = client
        .create_record(
            "example.org",
            &input("a.example.org", RecordType::A, "192.0.2.1"),
        )
        .await
        .unwrap();
    client
        .update_record(
            "example.org",
            created.id.as_deref().unwrap(),
            &input("a.example.org", RecordType::A, "192.0.2.2"),
        )
        .await
        .unwrap();
    let zone = zone.lock().unwrap();
    assert_eq!(zone.records.len(), 1);
    assert_eq!(
        zone.records[0].data,
        RData::A(A("192.0.2.2".parse().unwrap()))
    );
}

#[tokio::test]
async fn deleting_removes_only_that_value() {
    let (client, zone) = serve().await;
    for ip in ["192.0.2.1", "192.0.2.2"] {
        client
            .create_record("example.org", &input("a.example.org", RecordType::A, ip))
            .await
            .unwrap();
    }
    client
        .delete_record("example.org", "A|a.example.org|192.0.2.1")
        .await
        .unwrap();
    let zone = zone.lock().unwrap();
    assert_eq!(zone.records.len(), 1);
    assert_eq!(
        zone.records[0].data,
        RData::A(A("192.0.2.2".parse().unwrap()))
    );
}

#[tokio::test]
async fn a_refused_transfer_says_what_to_allow() {
    let (client, zone) = serve().await;
    zone.lock().unwrap().refuse_axfr = true;
    let err = client
        .list_records("example.org", None, None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("allow AXFR"), "{err}");
}

#[tokio::test]
async fn a_name_outside_the_zone_is_refused_before_sending() {
    let (client, zone) = serve().await;
    let err = client
        .create_record(
            "example.org",
            &input("a.example.net", RecordType::A, "192.0.2.1"),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DnsError::Invalid(_)), "{err}");
    assert_eq!(zone.lock().unwrap().updates, 0);
}

#[test]
fn a_bad_key_is_rejected_up_front() {
    assert!(Rfc2136::new("127.0.0.1", "k.", "hmac-sha256", "not base64!!").is_err());
    assert!(Rfc2136::new("127.0.0.1", "k.", "hmac-md5", SECRET).is_err());
}

#[test]
fn servers_default_to_port_53() {
    assert_eq!(normalize_server("ns1.example.org"), "ns1.example.org:53");
    assert_eq!(
        normalize_server("ns1.example.org:5353"),
        "ns1.example.org:5353"
    );
    assert_eq!(normalize_server("192.0.2.53"), "192.0.2.53:53");
    assert_eq!(normalize_server("2001:db8::53"), "[2001:db8::53]:53");
    assert_eq!(
        normalize_server("[2001:db8::53]:5300"),
        "[2001:db8::53]:5300"
    );
}

#[test]
fn the_server_host_drops_the_port() {
    let client = Rfc2136::new("ns1.example.org:5353", "k.", "hmac-sha256", SECRET).unwrap();
    assert_eq!(client.server_host(), "ns1.example.org");
    let v6 = Rfc2136::new("[2001:db8::53]:53", "k.", "hmac-sha256", SECRET).unwrap();
    assert_eq!(v6.server_host(), "2001:db8::53");
}

#[test]
fn long_txt_values_are_split_into_character_strings() {
    let chunks = txt_chunks(&"x".repeat(600));
    assert_eq!(chunks.len(), 3);
    assert!(chunks.iter().all(|c| c.len() <= 255));
}
