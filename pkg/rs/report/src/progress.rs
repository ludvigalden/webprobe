//! Queue and lease progress: a structured payload beside the free-form
//! note, live only. The report crate owns the shape; the caller that
//! holds the lease translates into it.

/// One waiter ahead in the queue, as peers see it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ahead {
    pub label: String,
    pub purpose: String,
    pub class: String,
}

impl Ahead {
    pub fn new(
        label: impl Into<String>,
        purpose: impl Into<String>,
        class: impl Into<String>,
    ) -> Self {
        Self {
            label: label.into(),
            purpose: purpose.into(),
            class: class.into(),
        }
    }
}

/// A change in a request's place in the queue.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueueProgress {
    /// `position` is 1-based; `budget` is the budget line, present
    /// exactly when the budget is the blocking cause.
    Position {
        position: u64,
        ahead_of: Vec<Ahead>,
        budget: Option<String>,
    },
    /// A later request was granted ahead of this one; `count` in a row.
    Backfilled {
        by: String,
        count: u64,
    },
    Granted {
        id: String,
        queued_ms: u64,
    },
    Refused {
        code: String,
        message: String,
    },
    Timeout {
        waited_ms: u64,
    },
}

/// A change in a held grant.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeaseProgress {
    Granted { id: String },
    Released { id: String },
    Revoked { id: String },
}

/// One progress event.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Progress {
    Queue(QueueProgress),
    Lease(LeaseProgress),
}

impl Progress {
    /// The event kind the payload belongs to.
    pub fn kind(&self) -> crate::event::Kind {
        match self {
            Progress::Queue(_) => crate::event::Kind::Queue,
            Progress::Lease(_) => crate::event::Kind::Lease,
        }
    }

    /// The event name the structured encoders carry as `event`.
    pub fn event_name(&self) -> &'static str {
        match self {
            Progress::Queue(QueueProgress::Position { .. }) => "position",
            Progress::Queue(QueueProgress::Backfilled { .. }) => "backfilled",
            Progress::Queue(QueueProgress::Granted { .. })
            | Progress::Lease(LeaseProgress::Granted { .. }) => "granted",
            Progress::Queue(QueueProgress::Refused { .. }) => "refused",
            Progress::Queue(QueueProgress::Timeout { .. }) => "timeout",
            Progress::Lease(LeaseProgress::Released { .. }) => "released",
            Progress::Lease(LeaseProgress::Revoked { .. }) => "revoked",
        }
    }

    /// The one text line, after the kind word.
    pub(crate) fn text(&self) -> String {
        match self {
            Progress::Queue(QueueProgress::Position {
                position,
                ahead_of,
                budget,
            }) => {
                let mut line = format!("position {position}");
                if !ahead_of.is_empty() {
                    let ahead: Vec<String> = ahead_of
                        .iter()
                        .map(|waiter| {
                            if waiter.purpose.is_empty() {
                                format!("{} ({})", waiter.label, waiter.class)
                            } else {
                                format!("{} ({}, {})", waiter.label, waiter.purpose, waiter.class)
                            }
                        })
                        .collect();
                    line.push_str(&format!("; ahead: {}", ahead.join(", ")));
                }
                if let Some(budget) = budget {
                    line.push_str(&format!("; budget {budget}"));
                }
                line
            }
            Progress::Queue(QueueProgress::Backfilled { by, count }) => {
                format!("backfilled by {by}; {count} in a row")
            }
            Progress::Queue(QueueProgress::Granted { id, queued_ms }) => {
                format!("granted {id} after {queued_ms} ms")
            }
            Progress::Queue(QueueProgress::Refused { code, message }) => {
                format!("refused {code}: {message}")
            }
            Progress::Queue(QueueProgress::Timeout { waited_ms }) => {
                format!("timeout after {waited_ms} ms")
            }
            Progress::Lease(LeaseProgress::Granted { id }) => format!("granted {id}"),
            Progress::Lease(LeaseProgress::Released { id }) => format!("released {id}"),
            Progress::Lease(LeaseProgress::Revoked { id }) => format!("revoked {id}"),
        }
    }

    /// Every string the payload carries, for the redaction funnel.
    pub(crate) fn texts_mut(&mut self) -> Vec<&mut String> {
        match self {
            Progress::Queue(QueueProgress::Position {
                ahead_of, budget, ..
            }) => {
                let mut out: Vec<&mut String> = Vec::new();
                for waiter in ahead_of {
                    out.push(&mut waiter.label);
                    out.push(&mut waiter.purpose);
                    out.push(&mut waiter.class);
                }
                out.extend(budget.as_mut());
                out
            }
            Progress::Queue(QueueProgress::Backfilled { by, .. }) => vec![by],
            Progress::Queue(QueueProgress::Granted { id, .. })
            | Progress::Lease(
                LeaseProgress::Granted { id }
                | LeaseProgress::Released { id }
                | LeaseProgress::Revoked { id },
            ) => vec![id],
            Progress::Queue(QueueProgress::Refused { code, message }) => vec![code, message],
            Progress::Queue(QueueProgress::Timeout { .. }) => Vec::new(),
        }
    }
}

/// How the queue ended for a run: the summary's lease outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum QueueOutcome {
    Granted,
    Refused,
    Timeout,
}

impl QueueOutcome {
    pub const ALL: [QueueOutcome; 3] = [
        QueueOutcome::Granted,
        QueueOutcome::Refused,
        QueueOutcome::Timeout,
    ];

    pub fn spelling(self) -> &'static str {
        ["granted", "refused", "timeout"][self as usize]
    }
}
