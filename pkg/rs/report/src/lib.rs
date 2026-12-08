//! Run outcomes, what they exit with, and how they are reported.
//!
//! The exit table, precedence order and code vocabulary are data; step
//! records and the run summary never feed the exit code.

mod agent;
mod code;
mod consistency;
mod emitter;
mod event;
mod exit;
mod json;
mod load;
mod outcome;
mod progress;
mod record;
mod secrets;
mod summary;
mod text;
mod tree;

pub use code::Code;
pub use emitter::{Emitter, Recorded};
pub use event::{Event, Format, Grade, Kind, Level, NoteKind, Refusal, Value, VerdictRecord};
pub use exit::{Exit, HELP_AND_VERSION, PRECEDENCE, Row, SUBSETS, Subset, TABLE};
pub use json::{bare_object, summary_object};
pub use load::{Captured, CapturedCounts, CapturedElisions, CapturedStep, LoadError, capture};
pub use outcome::{
    Cause, Check, Condition, Counts, Purpose, Run, Status, Step, Unclassifiable, Verdict,
};
pub use progress::{Ahead, LeaseProgress, Progress, QueueOutcome, QueueProgress};
pub use record::{
    Artifact, ArtifactKind, Capture, Cell, Detail, Elision, EvalSource, Expected, Limitation,
    NotRunCause, Show, SkipReason,
};
pub use secrets::{RedactionFailed, SECRET_FLOOR, SecretSource, SecretVault, Secrets, url_encode};
pub use summary::{
    CellReport, Declared, ElisionCounts, Grant, LeakScan, NotRunCounts, RunMeta, Summary, Tally,
};
pub use tree::{RunTree, SCHEMA_VERSION};
