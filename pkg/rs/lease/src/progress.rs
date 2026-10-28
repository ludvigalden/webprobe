//! Queue and lease progress: structured events a caller routes to its
//! output, emitted on every change and never on a timer, plus the
//! cadence a waiter re-enters the fence at.

use crate::admit::BudgetLine;
use crate::id::Ulid;
use crate::record::Class;

/// The delay between rounds while anything observable changes.
pub const HEAD_POLL_MS: u64 = 250;
/// The delay once [`STABLE_POLLS`] rounds in a row changed nothing.
pub const BACKOFF_POLL_MS: u64 = 2_000;
/// Unchanged rounds before the delay backs off.
pub const STABLE_POLLS: u32 = 8;
/// The delay between a holder's own rounds.
pub const HOLDER_POLL_MS: u64 = 1_000;

/// A waiter as the others in the queue see it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Waiter {
    pub label: String,
    pub purpose: String,
    pub class: Class,
}

/// A change in a request's place in the queue.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueueEvent {
    /// The position or the waiters ahead changed, or the budget became
    /// or stopped being the blocking cause. `position` is 1-based;
    /// `budget` is present exactly when the budget blocks.
    Position {
        position: u64,
        ahead_of: Vec<Waiter>,
        budget: Option<BudgetLine>,
    },
    /// A later request was granted ahead of this one, the head; `count`
    /// is how many times in a row that has now happened.
    Backfilled {
        by: String,
        count: u64,
    },
    Granted {
        id: Ulid,
        queued_ms: u64,
    },
    Refused {
        code: &'static str,
        message: String,
    },
    Timeout {
        waited_ms: u64,
    },
}

/// A change in a held grant.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeaseEvent {
    Granted {
        id: Ulid,
    },
    Released {
        id: Ulid,
    },
    /// The grant's record vanished while its holder still held it.
    Revoked {
        id: Ulid,
    },
}

/// One progress event.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Progress {
    Queue(QueueEvent),
    Lease(LeaseEvent),
}

/// The delay before a waiter's next round: [`HEAD_POLL_MS`] after a
/// change, [`BACKOFF_POLL_MS`] once [`STABLE_POLLS`] rounds in a row
/// changed nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cadence {
    stable: u32,
}

impl Cadence {
    pub fn new() -> Self {
        Self::default()
    }

    /// The delay in milliseconds after a round that did or did not
    /// change anything observable.
    pub fn delay_after(&mut self, changed: bool) -> u64 {
        if changed {
            self.stable = 0;
        } else {
            self.stable = self.stable.saturating_add(1);
        }
        if self.stable >= STABLE_POLLS {
            BACKOFF_POLL_MS
        } else {
            HEAD_POLL_MS
        }
    }
}
