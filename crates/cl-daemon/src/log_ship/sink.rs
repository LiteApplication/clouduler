//! The sinks container logs are shipped to: Loki's push API and syslog (RFC 5424).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use cl_config::{LogShipConfig, LogSinkKind, SyslogProtocol};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

use super::time::format_rfc3339_micros;
use super::Entry;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest message body of one syslog datagram; a UDP packet that outgrows the
/// path MTU is lost without a word.
const UDP_MAX_MSG: usize = 1800;
const STREAM_MAX_MSG: usize = 16 * 1024;

/// Why a batch did not go out.
#[derive(Debug, PartialEq, Eq)]
pub enum SinkError {
    /// Worth trying again: the sink is down, busy or unreachable.
    Retry(String),
    /// The sink refused the batch itself; sending it again changes nothing.
    Fatal(String),
}

impl SinkError {
    pub fn message(&self) -> &str {
        match self {
            SinkError::Retry(m) | SinkError::Fatal(m) => m,
        }
    }
}

pub enum Sink {
    Loki(Loki),
    Syslog(Syslog),
}

impl Sink {
    /// `auth` is the `Authorization` header value, for Loki.
    pub fn new(cfg: &LogShipConfig, auth: Option<String>) -> Result<Self, String> {
        match cfg.kind {
            LogSinkKind::Loki => Loki::new(cfg, auth).map(Sink::Loki),
            LogSinkKind::Syslog => Syslog::new(cfg).map(Sink::Syslog),
        }
    }

    pub async fn send(&mut self, batch: &[Entry]) -> Result<(), SinkError> {
        match self {
            Sink::Loki(s) => s.send(batch).await,
            Sink::Syslog(s) => s.send(batch).await,
        }
    }
}

/// A short description of where a config ships, without credentials.
pub fn target_of(cfg: &LogShipConfig) -> String {
    match cfg.kind {
        LogSinkKind::Loki => cfg.url.clone().unwrap_or_default(),
        LogSinkKind::Syslog => format!(
            "{}://{}",
            match cfg.protocol {
                SyslogProtocol::Udp => "udp",
                SyslogProtocol::Tcp => "tcp",
                SyslogProtocol::Tls => "tls",
            },
            cfg.address.clone().unwrap_or_default()
        ),
    }
}

// ------------------------------------------------------------------- loki

pub struct Loki {
    client: reqwest::Client,
    url: String,
    tenant: Option<String>,
    auth: Option<String>,
    labels: BTreeMap<String, String>,
}

impl Loki {
    fn new(cfg: &LogShipConfig, auth: Option<String>) -> Result<Self, String> {
        let base = cfg.url.as_deref().ok_or("no loki url")?;
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            client,
            url: format!("{}/loki/api/v1/push", base.trim_end_matches('/')),
            tenant: cfg.tenant.clone(),
            auth,
            labels: cfg.labels.clone(),
        })
    }

    async fn send(&mut self, batch: &[Entry]) -> Result<(), SinkError> {
        let body = loki_body(batch, &self.labels);
        let mut req = self.client.post(&self.url).json(&body);
        if let Some(t) = &self.tenant {
            req = req.header("X-Scope-OrgID", t);
        }
        if let Some(a) = &self.auth {
            let mut value = reqwest::header::HeaderValue::from_str(a.trim()).map_err(|_| {
                SinkError::Fatal("the auth secret is not a valid header value".into())
            })?;
            value.set_sensitive(true);
            req = req.header(reqwest::header::AUTHORIZATION, value);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| SinkError::Retry(format!("loki: {}", e.without_url())))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        let text: String = text.chars().take(200).collect();
        let msg = format!("loki answered {status}: {}", text.trim());
        if status.as_u16() == 429 || status.is_server_error() || status.as_u16() == 408 {
            Err(SinkError::Retry(msg))
        } else {
            Err(SinkError::Fatal(msg))
        }
    }
}

/// The push payload: one stream per label set, lines in the order they arrived.
pub fn loki_body(batch: &[Entry], extra: &BTreeMap<String, String>) -> serde_json::Value {
    let mut index: HashMap<(usize, bool), usize> = HashMap::new();
    let mut streams: Vec<(serde_json::Value, Vec<serde_json::Value>)> = Vec::new();
    for e in batch {
        let key = (Arc::as_ptr(&e.meta) as usize, e.stderr);
        let i = *index.entry(key).or_insert_with(|| {
            let mut labels = serde_json::Map::new();
            for (k, v) in extra {
                labels.insert(k.clone(), v.clone().into());
            }
            labels.insert("stack".into(), e.meta.stack.clone().into());
            labels.insert("service".into(), e.meta.service.clone().into());
            labels.insert("instance".into(), e.meta.instance.clone().into());
            labels.insert("node".into(), e.meta.node.clone().into());
            labels.insert(
                "stream".into(),
                (if e.stderr { "stderr" } else { "stdout" }).into(),
            );
            streams.push((labels.into(), Vec::new()));
            streams.len() - 1
        });
        streams[i]
            .1
            .push(serde_json::json!([e.ts_ns.to_string(), e.text]));
    }
    serde_json::json!({
        "streams": streams
            .into_iter()
            .map(|(stream, values)| serde_json::json!({"stream": stream, "values": values}))
            .collect::<Vec<_>>()
    })
}

// ----------------------------------------------------------------- syslog

enum Conn {
    None,
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

pub struct Syslog {
    address: String,
    protocol: SyslogProtocol,
    facility: u8,
    labels: BTreeMap<String, String>,
    conn: Conn,
    udp: Option<UdpSocket>,
}

impl Syslog {
    fn new(cfg: &LogShipConfig) -> Result<Self, String> {
        Ok(Self {
            address: cfg.address.clone().ok_or("no syslog address")?,
            protocol: cfg.protocol,
            facility: cfg.facility.code(),
            labels: cfg.labels.clone(),
            conn: Conn::None,
            udp: None,
        })
    }

    async fn send(&mut self, batch: &[Entry]) -> Result<(), SinkError> {
        let max = match self.protocol {
            SyslogProtocol::Udp => UDP_MAX_MSG,
            _ => STREAM_MAX_MSG,
        };
        let messages: Vec<String> = batch
            .iter()
            .map(|e| format_message(e, self.facility, &self.labels, max))
            .collect();
        let retry = |what: &str, e: &dyn std::fmt::Display| {
            SinkError::Retry(format!("syslog {what} {}: {e}", self.address))
        };
        let target = tokio::time::timeout(REQUEST_TIMEOUT, tokio::net::lookup_host(&self.address))
            .await
            .map_err(|_| retry("resolving", &"timed out"))?
            .map_err(|e| retry("resolving", &e))?
            .next()
            .ok_or_else(|| retry("resolving", &"no address"))?;
        if self.protocol == SyslogProtocol::Udp {
            if self.udp.is_none() {
                let bind = if target.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                self.udp = Some(
                    UdpSocket::bind(bind)
                        .await
                        .map_err(|e| retry("binding for", &e))?,
                );
            }
            let socket = self.udp.as_ref().expect("socket was just bound");
            for m in &messages {
                socket
                    .send_to(m.as_bytes(), target)
                    .await
                    .map_err(|e| retry("sending to", &e))?;
            }
            return Ok(());
        }

        // Octet counting (RFC 6587 3.4.1): the length, a space, the message.
        let mut frames = Vec::new();
        for m in &messages {
            frames.extend_from_slice(format!("{} ", m.len()).as_bytes());
            frames.extend_from_slice(m.as_bytes());
        }
        if matches!(self.conn, Conn::None) {
            self.conn = self.connect(target).await?;
        }
        let write = async {
            match &mut self.conn {
                Conn::Tcp(s) => s.write_all(&frames).await,
                Conn::Tls(s) => s.write_all(&frames).await,
                Conn::None => Ok(()),
            }
        };
        let result = tokio::time::timeout(REQUEST_TIMEOUT, write).await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.conn = Conn::None;
                Err(retry("writing to", &e))
            }
            Err(_) => {
                self.conn = Conn::None;
                Err(retry("writing to", &"timed out"))
            }
        }
    }

    async fn connect(&self, target: std::net::SocketAddr) -> Result<Conn, SinkError> {
        let retry = |what: &str, e: &dyn std::fmt::Display| {
            SinkError::Retry(format!("syslog {what} {}: {e}", self.address))
        };
        let tcp = tokio::time::timeout(REQUEST_TIMEOUT, TcpStream::connect(target))
            .await
            .map_err(|_| retry("connecting to", &"timed out"))?
            .map_err(|e| retry("connecting to", &e))?;
        if self.protocol == SyslogProtocol::Tcp {
            return Ok(Conn::Tcp(tcp));
        }
        let host = self
            .address
            .rsplit_once(':')
            .map(|(h, _)| h.trim_start_matches('[').trim_end_matches(']'))
            .unwrap_or(&self.address)
            .to_string();
        let name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|e| SinkError::Fatal(format!("syslog address {}: {e}", self.address)))?;
        let tls = tokio::time::timeout(REQUEST_TIMEOUT, tls_connector().connect(name, tcp))
            .await
            .map_err(|_| retry("tls handshake with", &"timed out"))?
            .map_err(|e| retry("tls handshake with", &e))?;
        Ok(Conn::Tls(Box::new(tls)))
    }
}

fn tls_connector() -> tokio_rustls::TlsConnector {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("the default protocol versions are valid")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

/// A header field: printable ASCII without spaces, cut to `max`, `-` when empty.
fn field(s: &str, max: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '_' })
        .take(max)
        .collect();
    if cleaned.is_empty() {
        "-".into()
    } else {
        cleaned
    }
}

fn sd_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '"' | '\\' | ']') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// One RFC 5424 message: `<PRI>1 TIMESTAMP HOST APP PROCID - [SD] MSG`.
/// stderr goes out as `err` and stdout as `info`.
pub fn format_message(
    e: &Entry,
    facility: u8,
    extra: &BTreeMap<String, String>,
    max_msg: usize,
) -> String {
    let severity = if e.stderr { 3 } else { 6 };
    let mut sd = format!(
        "[clouduler@32473 stack=\"{}\" service=\"{}\" instance=\"{}\" node=\"{}\"",
        sd_value(&e.meta.stack),
        sd_value(&e.meta.service),
        sd_value(&e.meta.instance),
        sd_value(&e.meta.node)
    );
    for (k, v) in extra {
        let name: String = k.chars().take(32).collect();
        sd.push_str(&format!(" {name}=\"{}\"", sd_value(v)));
    }
    sd.push(']');
    let mut text = e.text.as_str();
    if text.len() > max_msg {
        let mut end = max_msg;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text = &text[..end];
    }
    format!(
        "<{}>1 {} {} {} {} - {sd} {text}",
        u16::from(facility) * 8 + severity,
        format_rfc3339_micros(e.ts_ns),
        field(&e.meta.node, 255),
        field(&format!("{}.{}", e.meta.stack, e.meta.service), 48),
        field(&e.meta.instance, 128),
    )
}
