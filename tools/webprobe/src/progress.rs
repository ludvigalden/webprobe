//! Routes the lease crate's progress callback into the report emitter.
//! It lives here because only the binary depends on both crates; the
//! lease crate stays free of output concerns.

use std::fmt;
use std::io::{self, Write};

use webprobe_lease::{LeaseEvent, Outcome, QueueEvent};
use webprobe_report::{
    Ahead, Emitter, Event, LeaseProgress, Progress, QueueOutcome, QueueProgress,
};

/// A lease event this build cannot translate. Dropping it would hide a
/// queue change, so the caller treats it as an infrastructure failure.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Unmapped {
    pub event: String,
}

impl fmt::Display for Unmapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a lease progress event has no report form: {}",
            self.event
        )
    }
}

impl std::error::Error for Unmapped {}

/// The report event for one lease progress event.
pub fn progress_event(progress: &webprobe_lease::Progress) -> Result<Event, Unmapped> {
    let unmapped = || Unmapped {
        event: format!("{progress:?}"),
    };
    let mapped = match progress {
        webprobe_lease::Progress::Queue(event) => Progress::Queue(match event {
            QueueEvent::Position {
                position,
                ahead_of,
                budget,
            } => QueueProgress::Position {
                position: *position,
                ahead_of: ahead_of
                    .iter()
                    .map(|waiter| {
                        Ahead::new(
                            waiter.label.clone(),
                            waiter.purpose.clone(),
                            waiter.class.spelling(),
                        )
                    })
                    .collect(),
                budget: budget.as_ref().map(ToString::to_string),
            },
            QueueEvent::Backfilled { by, count } => QueueProgress::Backfilled {
                by: by.clone(),
                count: *count,
            },
            QueueEvent::Granted { id, queued_ms } => QueueProgress::Granted {
                id: id.to_string(),
                queued_ms: *queued_ms,
            },
            QueueEvent::Refused { code, message } => QueueProgress::Refused {
                code: (*code).to_owned(),
                message: message.clone(),
            },
            QueueEvent::Timeout { waited_ms } => QueueProgress::Timeout {
                waited_ms: *waited_ms,
            },
            _ => return Err(unmapped()),
        }),
        webprobe_lease::Progress::Lease(event) => Progress::Lease(match event {
            LeaseEvent::Granted { id } => LeaseProgress::Granted { id: id.to_string() },
            LeaseEvent::Released { id } => LeaseProgress::Released { id: id.to_string() },
            LeaseEvent::Revoked { id } => LeaseProgress::Revoked { id: id.to_string() },
            _ => return Err(unmapped()),
        }),
        _ => return Err(unmapped()),
    };
    Ok(Event::progress(mapped))
}

/// The summary's queue outcome for a settled request; `None` while the
/// request is still queued.
pub fn queue_outcome(outcome: &Outcome<'_>) -> Option<QueueOutcome> {
    match outcome {
        Outcome::Granted(_) => Some(QueueOutcome::Granted),
        Outcome::Refused(_) => Some(QueueOutcome::Refused),
        Outcome::Timeout(_) => Some(QueueOutcome::Timeout),
        Outcome::Queued(_) => None,
    }
}

/// The lease callback's sink: each event goes through the emitter's
/// one funnel. The callback cannot return an error, so the first
/// failure is held and every later event is refused; `finish` reports
/// it, and a run that saw one never reports green.
pub struct ProgressRouter<'e, O: Write, E: Write> {
    emitter: &'e mut Emitter<O, E>,
    failed: Option<io::Error>,
}

impl<'e, O: Write, E: Write> ProgressRouter<'e, O, E> {
    pub fn new(emitter: &'e mut Emitter<O, E>) -> Self {
        Self {
            emitter,
            failed: None,
        }
    }

    /// Route one lease event; pass `|p| router.route(p)` as the callback.
    pub fn route(&mut self, progress: &webprobe_lease::Progress) {
        if self.failed.is_some() {
            return;
        }
        let result = progress_event(progress)
            .map_err(io::Error::other)
            .and_then(|event| self.emitter.emit(event));
        if let Err(error) = result {
            self.failed = Some(error);
        }
    }

    /// The first routing failure, if any.
    pub fn finish(self) -> io::Result<()> {
        self.failed.map_or(Ok(()), Err)
    }
}
