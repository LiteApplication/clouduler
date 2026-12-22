use std::collections::BTreeMap;
use std::sync::Arc;

use cl_api::log_ship::LogShipStats;
use cl_config::{LogShipConfig, LogSinkKind, SyslogFacility, SyslogProtocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use super::sink::{format_message, loki_body, Sink};
use super::*;

fn meta() -> Arc<Meta> {
    Arc::new(Meta {
        stack: "blog".into(),
        service: "web".into(),
        instance: "blog.web.0".into(),
        node: "n1".into(),
    })
}

fn entry(meta: &Arc<Meta>, text: &str, stderr: bool) -> Entry {
    Entry {
        meta: meta.clone(),
        ts_ns: 1_704_207_845_123_456_789,
        stderr,
        text: text.into(),
        permit: None,
    }
}

fn cfg(kind: LogSinkKind) -> LogShipConfig {
    LogShipConfig {
        kind,
        enabled: true,
        url: None,
        tenant: None,
        address: None,
        protocol: SyslogProtocol::Udp,
        facility: SyslogFacility::User,
        auth_secret: None,
        labels: BTreeMap::new(),
    }
}

#[test]
fn a_queue_over_its_byte_budget_drops_and_counts() {
    let stats = LogShipStats::default();
    let m = meta();
    let big = "x".repeat(1000);
    // Room for two lines of this size, lots of room in lines.
    let (tx, mut rx) = queue(100, 2 * (1000 + LINE_OVERHEAD));
    for _ in 0..5 {
        assert!(offer(&tx, entry(&m, &big, false), &stats));
    }
    assert_eq!(stats.dropped(), 3);
    // Reading and dropping a line gives its bytes back.
    drop(rx.try_recv().unwrap());
    assert!(offer(&tx, entry(&m, &big, false), &stats));
    assert_eq!(stats.dropped(), 3);
}

#[test]
fn a_full_queue_drops_and_counts_without_waiting() {
    let stats = LogShipStats::default();
    let m = meta();
    let (tx, mut rx) = queue(2, 1 << 20);
    for i in 0..5 {
        assert!(offer(&tx, entry(&m, &format!("line {i}"), false), &stats));
    }
    assert_eq!(stats.dropped(), 3);
    assert_eq!(rx.try_recv().unwrap().text, "line 0");
    drop(rx);
    assert!(
        !offer(&tx, entry(&m, "late", false), &stats),
        "a closed queue stops the follower"
    );
}

#[test]
fn syslog_messages_follow_rfc_5424() {
    let m = meta();
    let mut extra = BTreeMap::new();
    extra.insert("env".to_string(), "pr\"od]".to_string());
    let msg = format_message(&entry(&m, "hello", true), 16, &extra, 100);
    assert_eq!(
        msg,
        "<131>1 2024-01-02T15:04:05.123456Z n1 blog.web blog.web.0 - [clouduler@32473 stack=\"blog\" service=\"web\" instance=\"blog.web.0\" node=\"n1\" env=\"pr\\\"od\\]\"] hello"
    );
    let info = format_message(&entry(&m, "ok", false), 1, &BTreeMap::new(), 100);
    assert!(info.starts_with("<14>1 "));
    let long = format_message(&entry(&m, &"é".repeat(100), false), 1, &BTreeMap::new(), 11);
    assert!(long.ends_with(&"é".repeat(5)));
}

#[test]
fn loki_groups_lines_by_label_set_in_order() {
    let m = meta();
    let batch = vec![
        entry(&m, "a", false),
        entry(&m, "oops", true),
        entry(&m, "b", false),
    ];
    let mut extra = BTreeMap::new();
    extra.insert("env".to_string(), "prod".to_string());
    let body = loki_body(&batch, &extra);
    let streams = body["streams"].as_array().unwrap();
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[0]["stream"]["stack"], "blog");
    assert_eq!(streams[0]["stream"]["env"], "prod");
    assert_eq!(streams[0]["stream"]["stream"], "stdout");
    assert_eq!(streams[0]["values"][1][1], "b");
    assert_eq!(streams[0]["values"][0][0], "1704207845123456789");
    assert_eq!(streams[1]["stream"]["stream"], "stderr");
}

#[tokio::test]
async fn syslog_over_udp_sends_one_datagram_per_line() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut c = cfg(LogSinkKind::Syslog);
    c.address = Some(server.local_addr().unwrap().to_string());
    let mut sink = Sink::new(&c, None).unwrap();
    let m = meta();
    sink.send(&[entry(&m, "one", false), entry(&m, "two", true)])
        .await
        .unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = server.recv_from(&mut buf).await.unwrap();
    assert!(std::str::from_utf8(&buf[..n]).unwrap().ends_with(" one"));
    let (n, _) = server.recv_from(&mut buf).await.unwrap();
    let text = std::str::from_utf8(&buf[..n]).unwrap();
    assert!(
        text.starts_with("<11>1 ") && text.ends_with(" two"),
        "{text}"
    );
}

#[tokio::test]
async fn syslog_over_tcp_uses_octet_counting_and_reconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = cfg(LogSinkKind::Syslog);
    c.protocol = SyslogProtocol::Tcp;
    c.address = Some(listener.local_addr().unwrap().to_string());
    let mut sink = Sink::new(&c, None).unwrap();
    let m = meta();
    sink.send(&[entry(&m, "first", false)]).await.unwrap();
    let (mut conn, _) = listener.accept().await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = conn.read(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf[..n]).to_string();
    let (len, rest) = text.split_once(' ').unwrap();
    assert_eq!(len.parse::<usize>().unwrap(), rest.len());
    assert!(rest.ends_with(" first"));
    drop(conn);
    // The broken connection is noticed by a failing write, then replaced.
    let mut ok = false;
    for _ in 0..20 {
        if sink.send(&[entry(&m, "again", false)]).await.is_ok() {
            if let Ok(Ok((mut c2, _))) =
                tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept()).await
            {
                let n = c2.read(&mut buf).await.unwrap();
                ok = String::from_utf8_lossy(&buf[..n]).contains(" again");
                if ok {
                    break;
                }
            }
        }
    }
    assert!(ok, "the sink should reconnect after the peer went away");
}

/// Serves one HTTP request with `status` and hands back what it received.
async fn one_shot_http(status: &'static str) -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; 8192];
        loop {
            let n = conn.read(&mut buf).await.unwrap();
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).to_string();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let want = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(|v| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if body.len() >= want {
                    break;
                }
            }
        }
        conn.write_all(
            format!("HTTP/1.1 {status}\r\ncontent-length: 4\r\nconnection: close\r\n\r\nnope")
                .as_bytes(),
        )
        .await
        .unwrap();
        String::from_utf8_lossy(&got).to_string()
    });
    (url, handle)
}

#[tokio::test]
async fn loki_push_carries_tenant_and_auth() {
    let (url, server) = one_shot_http("204 No Content").await;
    let mut c = cfg(LogSinkKind::Loki);
    c.url = Some(url);
    c.tenant = Some("t1".into());
    let mut sink = Sink::new(&c, Some("Bearer s3cret".into())).unwrap();
    sink.send(&[entry(&meta(), "hello", false)]).await.unwrap();
    let request = server.await.unwrap();
    let lower = request.to_ascii_lowercase();
    assert!(request.starts_with("POST /loki/api/v1/push "), "{request}");
    assert!(lower.contains("x-scope-orgid: t1"));
    assert!(lower.contains("authorization: bearer s3cret"));
    assert!(request.contains("\"hello\""));
}

#[tokio::test]
async fn loki_errors_are_retried_or_final_by_status() {
    let (url, _s) = one_shot_http("503 Service Unavailable").await;
    let mut c = cfg(LogSinkKind::Loki);
    c.url = Some(url);
    let mut sink = Sink::new(&c, None).unwrap();
    let err = sink.send(&[entry(&meta(), "x", false)]).await.unwrap_err();
    assert!(matches!(err, sink::SinkError::Retry(_)), "{err:?}");
    let (url, _s) = one_shot_http("401 Unauthorized").await;
    c.url = Some(url);
    let mut sink = Sink::new(&c, None).unwrap();
    let err = sink.send(&[entry(&meta(), "x", false)]).await.unwrap_err();
    assert!(matches!(err, sink::SinkError::Fatal(_)), "{err:?}");
}

#[tokio::test]
async fn the_sender_counts_shipped_and_dropped_lines() {
    let stats: &'static LogShipStats = Box::leak(Box::new(LogShipStats::default()));
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut c = cfg(LogSinkKind::Syslog);
    c.address = Some(server.local_addr().unwrap().to_string());
    let sink = Sink::new(&c, None).unwrap();
    let (tx, rx) = queue(16, 1 << 20);
    let task = tokio::spawn(sender(rx, sink, stats));
    let m = meta();
    for i in 0..3 {
        offer(&tx, entry(&m, &format!("l{i}"), false), stats);
    }
    drop(tx);
    task.await.unwrap();
    assert_eq!((stats.sent(), stats.dropped()), (3, 0));

    // A sink that cannot be reached: the batch is dropped after the retries, counted, and the error kept.
    let mut c = cfg(LogSinkKind::Loki);
    c.url = Some("http://127.0.0.1:1".into());
    let sink = Sink::new(&c, None).unwrap();
    let (tx, rx) = queue(16, 1 << 20);
    let task = tokio::spawn(sender(rx, sink, stats));
    offer(&tx, entry(&m, "lost", false), stats);
    drop(tx);
    task.await.unwrap();
    let st = stats.status("n1");
    assert_eq!(st.dropped, 1);
    assert!(st.last_error.unwrap().contains("loki"));
}
