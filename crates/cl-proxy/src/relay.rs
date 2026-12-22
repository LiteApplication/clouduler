//! Byte relay for upgraded connections (websockets), with an idle timeout.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

/// How long an upgraded connection may carry no bytes in either direction
/// before the proxy closes it. Without it a peer that vanished without a FIN
/// (a phone leaving wifi) holds the relay task and both sockets forever.
/// Clients and servers that keep a socket open on purpose send pings well
/// inside this.
pub(crate) const WEBSOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);

/// Copies both ways until both sides are done, or until neither direction has
/// moved a byte for `idle`.
pub(crate) async fn relay_idle<A, B>(a: A, b: B, idle: Duration) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let (x, y) = tokio::join!(
        copy_idle(ar, bw, idle, start, last.clone()),
        copy_idle(br, aw, idle, start, last.clone()),
    );
    x.and(y)
}

fn touch(start: Instant, last: &AtomicU64) {
    last.fetch_max(start.elapsed().as_millis() as u64, Ordering::Relaxed);
}

/// The time left before the shared activity mark goes stale; zero when it has.
fn remaining(start: Instant, last: &AtomicU64, idle: Duration) -> Duration {
    let since = (start.elapsed().as_millis() as u64).saturating_sub(last.load(Ordering::Relaxed));
    idle.saturating_sub(Duration::from_millis(since))
}

async fn copy_idle<R, W>(
    mut r: R,
    mut w: W,
    idle: Duration,
    start: Instant,
    last: Arc<AtomicU64>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let timed_out = || std::io::Error::new(std::io::ErrorKind::TimedOut, "idle timeout");
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        // Wait for data, but only give up once the *other* direction has been
        // quiet for the whole budget too.
        let n = loop {
            let wait = remaining(start, &last, idle);
            if wait.is_zero() {
                return Err(timed_out());
            }
            match tokio::time::timeout(wait, r.read(&mut buf)).await {
                Ok(res) => break res?,
                Err(_) => continue,
            }
        };
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        touch(start, &last);
        // A peer that stopped reading must not pin the relay either.
        match tokio::time::timeout(idle, w.write_all(&buf[..n])).await {
            Ok(res) => res?,
            Err(_) => return Err(timed_out()),
        }
        touch(start, &last);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bytes_flow_both_ways_and_eof_ends_the_relay() {
        let (mut c, c_end) = tokio::io::duplex(1024);
        let (b_end, mut b) = tokio::io::duplex(1024);
        let relay = tokio::spawn(relay_idle(c_end, b_end, Duration::from_secs(5)));
        c.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        b.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        b.write_all(b"pong").await.unwrap();
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong");
        drop(c);
        drop(b);
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_silent_connection_is_closed_after_the_idle_time() {
        let (mut c, c_end) = tokio::io::duplex(1024);
        let (b_end, _b) = tokio::io::duplex(1024);
        let relay = tokio::spawn(relay_idle(c_end, b_end, Duration::from_millis(200)));
        let err = tokio::time::timeout(Duration::from_secs(5), relay)
            .await
            .expect("relay never gave up")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        // The client side was dropped by the relay.
        let mut one = [0u8; 1];
        assert_eq!(c.read(&mut one).await.unwrap_or(0), 0);
    }

    #[tokio::test]
    async fn traffic_in_one_direction_keeps_the_other_alive() {
        let (mut c, c_end) = tokio::io::duplex(1024);
        let (b_end, mut b) = tokio::io::duplex(1024);
        let relay = tokio::spawn(relay_idle(c_end, b_end, Duration::from_millis(400)));
        // Backend streams for longer than the idle time; the client is silent.
        for _ in 0..8 {
            b.write_all(b"x").await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!relay.is_finished());
        let mut got = [0u8; 8];
        c.read_exact(&mut got).await.unwrap();
        relay.abort();
    }
}
