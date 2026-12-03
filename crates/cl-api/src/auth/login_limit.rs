//! Per-source-address brake on failed `/auth/login` attempts.
//!
//! Api keys are long random secrets, so this is not about guessing: it keeps an address from using the
//! endpoint as a free oracle or a CPU sink. Only failures count, and a success clears the address.

use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub const MAX_FAILURES: usize = 10;
pub const WINDOW: Duration = Duration::from_secs(5 * 60);
/// Bounds memory when many addresses fail once each.
const MAX_TRACKED: usize = 10_000;

#[derive(Default)]
pub struct LoginLimiter {
    failures: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl LoginLimiter {
    /// `false` when this address has used up its failures for the window.
    pub fn allowed(&self, ip: IpAddr) -> bool {
        self.allowed_at(ip, Instant::now())
    }

    pub fn record_failure(&self, ip: IpAddr) {
        self.record_failure_at(ip, Instant::now());
    }

    pub fn record_success(&self, ip: IpAddr) {
        self.failures.lock().remove(&ip);
    }

    fn allowed_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut map = self.failures.lock();
        let Some(q) = map.get_mut(&ip) else {
            return true;
        };
        while q.front().is_some_and(|t| now.duration_since(*t) > WINDOW) {
            q.pop_front();
        }
        if q.is_empty() {
            map.remove(&ip);
            return true;
        }
        q.len() < MAX_FAILURES
    }

    fn record_failure_at(&self, ip: IpAddr, now: Instant) {
        let mut map = self.failures.lock();
        if map.len() >= MAX_TRACKED && !map.contains_key(&ip) {
            map.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) <= WINDOW));
            if map.len() >= MAX_TRACKED {
                return;
            }
        }
        let q = map.entry(ip).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) > WINDOW) {
            q.pop_front();
        }
        q.push_back(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_too_many_failures_and_recovers() {
        let l = LoginLimiter::default();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let other: IpAddr = "10.0.0.2".parse().unwrap();
        let t0 = Instant::now();
        for _ in 0..MAX_FAILURES {
            assert!(l.allowed_at(ip, t0));
            l.record_failure_at(ip, t0);
        }
        assert!(!l.allowed_at(ip, t0));
        assert!(l.allowed_at(other, t0));
        assert!(l.allowed_at(ip, t0 + WINDOW + Duration::from_secs(1)));
        l.record_success(ip);
        assert!(l.allowed_at(ip, t0));
    }
}
