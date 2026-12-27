//! Whose turn it is to be down for a move: one instance per source node, most important first.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use cl_raft::InstanceId;
use tokio::sync::watch;

#[derive(Default)]
struct Turns {
    holder: Option<InstanceId>,
    /// Priority of each queued move, lower goes first.
    waiting: BTreeMap<InstanceId, i32>,
    /// Being started by the reconciler, which a turn has to wait out.
    starting: BTreeSet<InstanceId>,
}

impl Turns {
    fn next(&self) -> Option<&InstanceId> {
        self.waiting
            .iter()
            .min_by_key(|(id, priority)| (**priority, *id))
            .map(|(id, _)| id)
    }
}

/// Shared by every move off one node. The queue is ordered by stack priority, then by
/// instance id; a move that already holds the gate is not preempted.
#[derive(Default)]
pub struct TransferGate {
    turns: watch::Sender<Turns>,
}

impl TransferGate {
    /// Join the queue without waiting. Queue every new move before running any of them,
    /// so the first to ask does not overtake a more important one.
    pub fn enqueue(&self, instance: &InstanceId, priority: i32) {
        self.turns.send_modify(|turns| {
            turns.waiting.insert(instance.clone(), priority);
        });
    }

    /// Change the priority of a move that is still queued.
    pub fn reprioritize(&self, instance: &InstanceId, priority: i32) {
        self.turns.send_if_modified(|turns| {
            let Some(current) = turns.waiting.get_mut(instance) else {
                return false;
            };
            std::mem::replace(current, priority) != priority
        });
    }

    /// Give up a place in the queue.
    pub fn leave(&self, instance: &InstanceId) {
        self.turns
            .send_if_modified(|turns| turns.waiting.remove(instance).is_some());
    }

    /// Wait for this move's turn. A move that was never queued joins at priority 0.
    /// Dropping the future keeps the place in the queue: call `leave`.
    pub async fn acquire(self: &Arc<Self>, instance: &InstanceId) -> Permit {
        let mut changed = self.turns.subscribe();
        self.turns.send_if_modified(|turns| {
            turns.waiting.entry(instance.clone()).or_insert(0);
            false
        });
        loop {
            let granted = self.turns.send_if_modified(|turns| {
                if turns.holder.is_some()
                    || turns.next() != Some(instance)
                    || turns.starting.contains(instance)
                {
                    return false;
                }
                turns.waiting.remove(instance);
                turns.holder = Some(instance.clone());
                true
            });
            if granted {
                return Permit(self.clone());
            }
            // The sender lives in `self`, so the channel cannot close.
            let _ = changed.changed().await;
        }
    }

    /// Whether `instance` has the gate, i.e. it is being stopped or its data is in flight.
    pub fn holds(&self, instance: &InstanceId) -> bool {
        self.turns.borrow().holder.as_ref() == Some(instance)
    }

    /// Claim the right to start `instance`'s container: `None` while a move has it down. Its
    /// turn is not granted before the guard is dropped, so a start cannot land in the
    /// middle of a transfer.
    pub fn start_guard(self: &Arc<Self>, instance: &InstanceId) -> Option<StartGuard> {
        let claimed = self.turns.send_if_modified(|turns| {
            turns.holder.as_ref() != Some(instance) && turns.starting.insert(instance.clone())
        });
        claimed.then(|| StartGuard(self.clone(), instance.clone()))
    }
}

/// See [`TransferGate::start_guard`].
pub struct StartGuard(Arc<TransferGate>, InstanceId);

impl Drop for StartGuard {
    fn drop(&mut self) {
        self.0.turns.send_modify(|turns| {
            turns.starting.remove(&self.1);
        });
    }
}

/// The gate is free again once this is dropped.
pub struct Permit(Arc<TransferGate>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.turns.send_modify(|turns| turns.holder = None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(name: &str) -> InstanceId {
        name.parse().expect("instance id")
    }

    #[tokio::test]
    async fn turns_go_by_priority_not_by_who_asks_first() {
        let gate = Arc::new(TransferGate::default());
        let (low, high, mid) = (id("a.web.0"), id("b.web.0"), id("c.web.0"));
        gate.enqueue(&low, 5);
        gate.enqueue(&high, -1);
        gate.enqueue(&mid, 0);

        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let tasks: Vec<_> = [low.clone(), mid.clone(), high.clone()]
            .into_iter()
            .map(|instance| {
                let (gate, order) = (gate.clone(), order.clone());
                tokio::spawn(async move {
                    let _permit = gate.acquire(&instance).await;
                    assert!(gate.holds(&instance));
                    order.lock().unwrap().push(instance);
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }

        assert_eq!(*order.lock().unwrap(), vec![high, mid, low.clone()]);
        assert!(!gate.holds(&low));
    }

    #[tokio::test]
    async fn a_move_that_leaves_the_queue_does_not_block_it() {
        let gate = Arc::new(TransferGate::default());
        let (gone, next) = (id("a.web.0"), id("b.web.0"));
        gate.enqueue(&gone, -1);
        gate.enqueue(&next, 0);
        gate.leave(&gone);
        let _permit = gate.acquire(&next).await;
        assert!(gate.holds(&next));
    }

    #[tokio::test]
    async fn a_turn_waits_for_a_start_in_progress() {
        let gate = Arc::new(TransferGate::default());
        let moved = id("a.web.0");
        let starting = gate.start_guard(&moved).expect("nothing holds the gate");
        let waiter = {
            let (gate, moved) = (gate.clone(), moved.clone());
            tokio::spawn(async move { gate.acquire(&moved).await })
        };
        tokio::task::yield_now().await;
        assert!(!gate.holds(&moved));

        drop(starting);
        let _permit = waiter.await.unwrap();
        assert!(gate.holds(&moved));
        assert!(gate.start_guard(&moved).is_none());
    }
}
