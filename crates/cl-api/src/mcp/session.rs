//! Per-session focus: which stack an AI client is working on. It limits what the MCP report and write tools touch, so it
//! outlives a call, but is not persisted: a client that loses its session focuses again. Held in memory on the node
//! serving `/mcp`, always the leader (followers relay), so a session never straddles nodes.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const IDLE_EXPIRY: Duration = Duration::from_secs(24 * 3600);
/// The session id is caller-supplied, so the map is bounded.
const MAX_SESSIONS: usize = 1000;

struct Entry {
    /// An `Mcp-Session-Id` is a bearer-ish handle, so focus is honoured only for the identity that created it.
    owner: String,
    stack: Option<String>,
    last_used: Instant,
}

#[derive(Default)]
pub struct Sessions {
    map: Mutex<HashMap<String, Entry>>,
}

impl Sessions {
    pub fn focus(&self, session: &str, owner: &str) -> Option<String> {
        let mut map = self.map.lock();
        prune(&mut map);
        let entry = map.get_mut(session)?;
        if entry.owner != owner {
            return None;
        }
        entry.last_used = Instant::now();
        entry.stack.clone()
    }

    /// Ignored (`false`) when the session id already belongs to another identity: it must not take over or reset
    /// someone else's focus.
    pub fn set_focus(&self, session: &str, owner: &str, stack: Option<String>) -> bool {
        let mut map = self.map.lock();
        prune(&mut map);
        if map.get(session).is_some_and(|e| e.owner != owner) {
            return false;
        }
        if !map.contains_key(session) && map.len() >= MAX_SESSIONS {
            // Least recently used goes first.
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(
            session.to_string(),
            Entry {
                owner: owner.to_string(),
                stack,
                last_used: Instant::now(),
            },
        );
        true
    }
}

fn prune(map: &mut HashMap<String, Entry>) {
    map.retain(|_, e| e.last_used.elapsed() < IDLE_EXPIRY);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn focus_is_per_session_and_per_owner() {
        let s = Sessions::default();
        assert_eq!(s.focus("a", "alice"), None);
        s.set_focus("a", "alice", Some("web".into()));
        assert_eq!(s.focus("a", "alice").as_deref(), Some("web"));
        assert_eq!(s.focus("b", "alice"), None);
        assert_eq!(s.focus("a", "mallory"), None);
        assert!(!s.set_focus("a", "mallory", Some("evil".into())));
        assert_eq!(s.focus("a", "alice").as_deref(), Some("web"));
        s.set_focus("a", "alice", None);
        assert_eq!(s.focus("a", "alice"), None);
    }

    #[test]
    fn the_map_is_capped_evicting_the_least_recently_used() {
        let s = Sessions::default();
        for i in 0..MAX_SESSIONS {
            s.set_focus(&format!("s{i}"), "alice", Some("web".into()));
        }
        s.set_focus("new", "alice", Some("web".into()));
        assert_eq!(s.map.lock().len(), MAX_SESSIONS);
        assert_eq!(s.focus("s0", "alice"), None);
        assert!(s.focus("new", "alice").is_some());
    }
}
