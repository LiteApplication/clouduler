//! RFC 2136 dynamic updates, signed with TSIG (RFC 8945). Works against any server that takes them: BIND, Knot,
//! PowerDNS, CoreDNS with the right plugin. Everything goes over TCP to the zone's primary: updates are
//! `UPDATE` messages, an exact record lookup is a plain query, and listing a whole zone is an AXFR signed with the same
//! key (so the key must be allowed to transfer the zone).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::prelude::{Engine, BASE64_STANDARD};
use hickory_proto::op::update_message::{append, delete_by_rdata, zone_transfer};
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
use hickory_proto::rr::rdata::{A, AAAA, CNAME, TXT};
use hickory_proto::rr::{
    Name, RData, Record as DnsRecord, RecordSet, RecordType as WireType, TSigner,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::api::{Record, RecordInput, RecordType};
use crate::error::{DnsError, Result};

/// What "automatic" ttl (1) is written as.
const AUTO_TTL: u32 = 300;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const TSIG_FUDGE: u16 = 300;
/// An AXFR of more messages than this is not a zone clouduler should be reconciling.
const MAX_TRANSFER_MESSAGES: usize = 10_000;

pub struct Rfc2136 {
    /// `host:port`, the port defaulting to 53.
    server: String,
    signer: TSigner,
}

impl Rfc2136 {
    /// `secret` is the TSIG key in base64, as `tsig-keygen` prints it.
    pub fn new(server: &str, key_name: &str, algorithm: &str, secret: &str) -> Result<Self> {
        let key = BASE64_STANDARD
            .decode(secret.trim())
            .map_err(|e| DnsError::Invalid(format!("the TSIG key is not valid base64: {e}")))?;
        let algorithm = match algorithm.to_ascii_lowercase().as_str() {
            "" | "hmac-sha256" => TsigAlgorithm::HmacSha256,
            "hmac-sha384" => TsigAlgorithm::HmacSha384,
            "hmac-sha512" => TsigAlgorithm::HmacSha512,
            other => {
                return Err(DnsError::Invalid(format!(
                "unsupported TSIG algorithm {other} (use hmac-sha256, hmac-sha384 or hmac-sha512)"
            )))
            }
        };
        let name = Name::from_ascii(key_name)
            .map_err(|e| DnsError::Invalid(format!("bad TSIG key name {key_name}: {e}")))?;
        let signer = TSigner::new(key, algorithm, name, TSIG_FUDGE)
            .map_err(|e| DnsError::Invalid(format!("cannot use the TSIG key: {e}")))?;
        Ok(Rfc2136 {
            server: normalize_server(server),
            signer,
        })
    }

    /// The server's host, for the ACME propagation check's last resort.
    pub fn server_host(&self) -> String {
        match self.server.rsplit_once(':') {
            Some((host, _)) => host.trim_matches(|c| c == '[' || c == ']').to_string(),
            None => self.server.clone(),
        }
    }

    /// Confirms the server answers for the zone.
    pub async fn check_zone(&self, zone: &str) -> Result<()> {
        let reply = self.query(zone, WireType::SOA).await?;
        if reply
            .answers
            .iter()
            .any(|r| r.data.record_type() == WireType::SOA)
        {
            Ok(())
        } else {
            Err(DnsError::ZoneNotFound(zone.to_string()))
        }
    }

    pub async fn list_records(
        &self,
        zone: &str,
        name: Option<&str>,
        kind: Option<RecordType>,
    ) -> Result<Vec<Record>> {
        let Some(name) = name else {
            let mut records = self.transfer(zone).await?;
            if let Some(kind) = kind {
                records.retain(|r| r.kind == kind);
            }
            return Ok(records);
        };
        let kinds = match kind {
            Some(kind) => vec![kind],
            None => vec![
                RecordType::A,
                RecordType::AAAA,
                RecordType::CNAME,
                RecordType::TXT,
            ],
        };
        let wanted = name.trim_end_matches('.').to_ascii_lowercase();
        let mut out = Vec::new();
        for kind in kinds {
            let reply = self.query(name, wire_type(kind)).await?;
            out.extend(
                reply
                    .answers
                    .iter()
                    .filter_map(convert)
                    .filter(|r| r.name == wanted && r.kind == kind),
            );
        }
        Ok(out)
    }

    pub async fn create_record(&self, zone: &str, input: &RecordInput) -> Result<Record> {
        let (zone_name, record) = self.prepare(zone, input)?;
        let mut set =
            RecordSet::with_ttl(record.name.clone(), record.data.record_type(), record.ttl);
        set.insert(record, 0);
        self.send_update(append(set, zone_name, false, false))
            .await?;
        Ok(record_of(input))
    }

    pub async fn update_record(&self, zone: &str, id: &str, input: &RecordInput) -> Result<Record> {
        self.delete_record(zone, id).await?;
        self.create_record(zone, input).await
    }

    pub async fn delete_record(&self, zone: &str, id: &str) -> Result<()> {
        let (kind, name, content) = parse_id(id)?;
        let old = RecordInput {
            name,
            kind,
            content,
            ttl: 1,
            proxied: false,
            comment: None,
        };
        let (zone_name, record) = self.prepare(zone, &old)?;
        let mut set = RecordSet::with_ttl(record.name.clone(), record.data.record_type(), 0);
        set.insert(record, 0);
        self.send_update(delete_by_rdata(set, zone_name, false))
            .await
    }

    fn prepare(&self, zone: &str, input: &RecordInput) -> Result<(Name, DnsRecord)> {
        let zone_name = fqdn_name(zone)?;
        let name = fqdn_name(&input.name)?;
        if !zone_name.zone_of(&name) {
            return Err(DnsError::Invalid(format!(
                "{} is not inside the zone {zone}",
                input.name
            )));
        }
        let ttl = if input.ttl <= 1 { AUTO_TTL } else { input.ttl };
        let data = rdata_of(input.kind, &input.content)?;
        Ok((zone_name, DnsRecord::from_rdata(name, ttl, data)))
    }

    async fn send_update(&self, mut message: Message) -> Result<()> {
        let verifier = message
            .finalize(&self.signer, now())
            .map_err(|e| DnsError::Invalid(format!("cannot sign the update: {e}")))?;
        let bytes = message
            .to_vec()
            .map_err(|e| DnsError::Invalid(format!("cannot encode the update: {e}")))?;
        let mut stream = self.connect().await?;
        write_frame(&mut stream, &bytes).await?;
        let raw = read_frame(&mut stream).await?;
        let reply = Message::from_vec(&raw)
            .map_err(|e| DnsError::Resolve(format!("bad reply from {}: {e}", self.server)))?;
        // An unsigned reply (an error from a server that did not get as far as the key) is only
        // trusted for the failure it reports; a signed one has to verify.
        match (&reply.signature, verifier) {
            (Some(_), Some(mut verifier)) => {
                verifier.verify(&raw).map_err(|e| {
                    DnsError::Auth(format!(
                        "the reply from {} failed TSIG verification: {e}",
                        self.server
                    ))
                })?;
            }
            // A success the server did not sign could come from anyone on the path (RFC 8945 5.3).
            (None, _) if reply.response_code == ResponseCode::NoError => {
                return Err(DnsError::Auth(format!(
                    "the reply from {} is not signed with the TSIG key",
                    self.server
                )));
            }
            _ => {}
        }
        check_rcode(reply.response_code, &self.server)
    }

    async fn query(&self, name: &str, kind: WireType) -> Result<Message> {
        let mut message = Message::query();
        message.metadata.recursion_desired = false;
        message.add_query(Query::query(fqdn_name(name)?, kind));
        let bytes = message
            .to_vec()
            .map_err(|e| DnsError::Invalid(format!("cannot encode the query: {e}")))?;
        let mut stream = self.connect().await?;
        write_frame(&mut stream, &bytes).await?;
        let raw = read_frame(&mut stream).await?;
        let reply = Message::from_vec(&raw)
            .map_err(|e| DnsError::Resolve(format!("bad reply from {}: {e}", self.server)))?;
        match reply.response_code {
            // A name with nothing at it.
            ResponseCode::NXDomain => Ok(reply),
            code => check_rcode(code, &self.server).map(|()| reply),
        }
    }

    /// Every A, AAAA, CNAME and TXT record of the zone.
    async fn transfer(&self, zone: &str) -> Result<Vec<Record>> {
        let mut message = zone_transfer(fqdn_name(zone)?, None);
        let mut verifier = message
            .finalize(&self.signer, now())
            .map_err(|e| DnsError::Invalid(format!("cannot sign the zone transfer: {e}")))?;
        let bytes = message
            .to_vec()
            .map_err(|e| DnsError::Invalid(format!("cannot encode the zone transfer: {e}")))?;
        let mut stream = self.connect().await?;
        write_frame(&mut stream, &bytes).await?;

        let mut records = Vec::new();
        let mut soa_seen = 0;
        for _ in 0..MAX_TRANSFER_MESSAGES {
            let raw = read_frame(&mut stream).await?;
            let reply = Message::from_vec(&raw)
                .map_err(|e| DnsError::Resolve(format!("bad reply from {}: {e}", self.server)))?;
            if reply.response_code == ResponseCode::NoError {
                // Every message of the transfer must carry a TSIG that chains from the
                // request's: the listing decides which records clouduler owns, so a
                // forged one must not get through (RFC 8945 5.3). A server that signs only
                // some messages of a long transfer is not supported.
                match (&reply.signature, verifier.as_mut()) {
                    (Some(_), Some(verifier)) => {
                        verifier.verify(&raw).map_err(|e| {
                            DnsError::Auth(format!(
                                "the zone transfer from {} failed TSIG verification: {e}",
                                self.server
                            ))
                        })?;
                    }
                    _ => {
                        return Err(DnsError::Auth(format!(
                            "the zone transfer from {} is not signed with the TSIG key",
                            self.server
                        )))
                    }
                }
            }
            if reply.response_code != ResponseCode::NoError {
                return Err(match reply.response_code {
                    ResponseCode::Refused => DnsError::Api {
                        code: 5,
                        message: format!(
                            "{} refused the zone transfer of {zone}: allow AXFR for this TSIG key",
                            self.server
                        ),
                    },
                    code => rcode_error(code, &self.server),
                });
            }
            for record in &reply.answers {
                if record.data.record_type() == WireType::SOA {
                    soa_seen += 1;
                } else if let Some(record) = convert(record) {
                    records.push(record);
                }
            }
            // A transfer starts and ends with the zone's SOA.
            if soa_seen >= 2 {
                return Ok(records);
            }
        }
        Err(DnsError::Resolve(format!(
            "the zone transfer of {zone} from {} never ended",
            self.server
        )))
    }

    async fn connect(&self) -> Result<TcpStream> {
        tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(&self.server))
            .await
            .map_err(|_| DnsError::Resolve(format!("timed out connecting to {}", self.server)))?
            .map_err(|e| DnsError::Resolve(format!("cannot connect to {}: {e}", self.server)))
    }
}

async fn write_frame(stream: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    let len = u16::try_from(bytes.len())
        .map_err(|_| DnsError::Invalid("the message is too large for DNS over TCP".to_string()))?;
    let mut framed = Vec::with_capacity(bytes.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(bytes);
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&framed))
        .await
        .map_err(|_| DnsError::Resolve("timed out sending to the dns server".to_string()))?
        .map_err(|e| DnsError::Resolve(format!("cannot send to the dns server: {e}")))
}

async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let read = async {
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut buf).await?;
        std::io::Result::Ok(buf)
    };
    tokio::time::timeout(IO_TIMEOUT, read)
        .await
        .map_err(|_| DnsError::Resolve("timed out waiting for the dns server".to_string()))?
        .map_err(|e| DnsError::Resolve(format!("cannot read from the dns server: {e}")))
}

fn check_rcode(code: ResponseCode, server: &str) -> Result<()> {
    if code == ResponseCode::NoError {
        Ok(())
    } else {
        Err(rcode_error(code, server))
    }
}

fn rcode_error(code: ResponseCode, server: &str) -> DnsError {
    match code {
        // The server does not know the key, or the key is not allowed to update the zone.
        ResponseCode::NotAuth => DnsError::Auth(format!(
            "{server} did not accept the TSIG key (NOTAUTH): check the key name, secret and the zone's update policy"
        )),
        ResponseCode::Refused => DnsError::Api {
            code: 5,
            message: format!("{server} refused the request (REFUSED)"),
        },
        code => DnsError::Api {
            code: u16::from(code) as u32,
            message: format!("{server} answered {code}"),
        },
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `host` or `host:port` (or an IPv6 literal) as something `TcpStream::connect` takes.
fn normalize_server(server: &str) -> String {
    let server = server.trim();
    if server.parse::<SocketAddr>().is_ok() {
        return server.to_string();
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(ip) => format!("{ip}:53"),
            IpAddr::V6(ip) => format!("[{ip}]:53"),
        };
    }
    match server.rsplit_once(':') {
        Some((_, port)) if port.parse::<u16>().is_ok() => server.to_string(),
        _ => format!("{server}:53"),
    }
}

fn fqdn_name(name: &str) -> Result<Name> {
    let mut parsed = Name::from_ascii(name.trim_end_matches('.'))
        .map_err(|e| DnsError::Invalid(format!("bad dns name {name}: {e}")))?;
    parsed.set_fqdn(true);
    Ok(parsed)
}

fn wire_type(kind: RecordType) -> WireType {
    match kind {
        RecordType::A => WireType::A,
        RecordType::AAAA => WireType::AAAA,
        RecordType::CNAME => WireType::CNAME,
        RecordType::TXT => WireType::TXT,
        RecordType::Other => WireType::NULL,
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

fn rdata_of(kind: RecordType, content: &str) -> Result<RData> {
    let bad =
        |what: &str| DnsError::Invalid(format!("{content} is not a valid {what} record value"));
    Ok(match kind {
        RecordType::A => RData::A(A(content.parse::<Ipv4Addr>().map_err(|_| bad("A"))?)),
        RecordType::AAAA => {
            RData::AAAA(AAAA(content.parse::<Ipv6Addr>().map_err(|_| bad("AAAA"))?))
        }
        RecordType::CNAME => RData::CNAME(CNAME(fqdn_name(content)?)),
        RecordType::TXT => RData::TXT(TXT::new(txt_chunks(content))),
        RecordType::Other => {
            return Err(DnsError::Invalid(
                "cannot write this record type".to_string(),
            ))
        }
    })
}

/// A TXT value as the <character-string>s of one record, each at most 255 bytes.
fn txt_chunks(plain: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut chunk = String::new();
    for c in plain.chars() {
        if chunk.len() + c.len_utf8() > 255 {
            chunks.push(std::mem::take(&mut chunk));
        }
        chunk.push(c);
    }
    chunks.push(chunk);
    chunks
}

/// A wire record as the reconciler sees it, or `None` for a type it never manages.
fn convert(record: &DnsRecord) -> Option<Record> {
    let (kind, content) = match &record.data {
        RData::A(a) => (RecordType::A, a.0.to_string()),
        RData::AAAA(a) => (RecordType::AAAA, a.0.to_string()),
        RData::CNAME(c) => (
            RecordType::CNAME,
            c.0.to_ascii().trim_end_matches('.').to_ascii_lowercase(),
        ),
        RData::TXT(t) => (
            RecordType::TXT,
            t.txt_data
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk))
                .collect::<String>(),
        ),
        _ => return None,
    };
    let name = record
        .name
        .to_ascii()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    Some(Record {
        id: Some(record_id(kind, &name, &content)),
        zone_id: None,
        name,
        kind,
        content,
        ttl: if record.ttl == AUTO_TTL {
            1
        } else {
            record.ttl
        },
        proxied: false,
        comment: None,
    })
}

fn record_of(input: &RecordInput) -> Record {
    let name = input.name.trim_end_matches('.').to_ascii_lowercase();
    Record {
        id: Some(record_id(input.kind, &name, &input.content)),
        zone_id: None,
        name,
        kind: input.kind,
        content: input.content.clone(),
        ttl: input.ttl,
        proxied: false,
        comment: None,
    }
}

fn record_id(kind: RecordType, name: &str, content: &str) -> String {
    format!("{}|{name}|{content}", type_str(kind))
}

fn parse_id(id: &str) -> Result<(RecordType, String, String)> {
    let mut parts = id.splitn(3, '|');
    let (Some(kind), Some(name), Some(content)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(DnsError::RecordNotFound(id.to_string()));
    };
    let kind = match kind {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "CNAME" => RecordType::CNAME,
        "TXT" => RecordType::TXT,
        _ => return Err(DnsError::RecordNotFound(id.to_string())),
    };
    Ok((kind, name.to_string(), content.to_string()))
}

#[cfg(test)]
mod tests;
