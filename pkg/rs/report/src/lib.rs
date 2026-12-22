//! Run outcomes, what they exit with, and how they are reported.
//!
//! The exit table, precedence order and code vocabulary are data; step
//! records and the run summary never feed the exit code.

mod agent;
mod cache_key;
mod code;
mod consistency;
mod emitter;
mod event;
mod exit;
mod json;
mod load;
mod meters;
mod outcome;
mod progress;
mod record;
mod secrets;
mod spelling;
mod summary;
mod text;
// The run tree is a native host's: private directory and file modes on
// a filesystem. A host without one (a WASI vet) has no run tree.
#[cfg(unix)]
mod tree;

pub use cache_key::{BrowserPin, CacheKeyInput, cache_key};
pub use code::Code;
pub use emitter::{Emitter, Recorded};
pub use event::{Event, Format, Grade, Kind, Level, NoteKind, Refusal, Value, VerdictRecord};
pub use exit::{Exit, HELP_AND_VERSION, PRECEDENCE, Row, SUBSETS, Subset, TABLE};
pub use json::{bare_object, captures_array, meters_object, summary_object};
pub use load::{Captured, CapturedCounts, CapturedElisions, CapturedStep, LoadError, capture};
pub use meters::{
    BY_ORIGIN_CAP, HttpMeters, METERS_SCHEMA, MeterPeak, MeterReservation, Meters, NetCounted,
    NetMeters, OTHER_ORIGIN, OriginMeters, REDACTED_ORIGIN, ReservationOrigin,
};
pub use outcome::{
    Cause, Check, Condition, Counts, Purpose, Run, Status, Step, Unclassifiable, Verdict,
};
pub use progress::{Ahead, LeaseProgress, Progress, QueueOutcome, QueueProgress};
pub use record::{
    Artifact, ArtifactKind, CAPTURE_PREVIEW_BYTES, Capture, Cell, Detail, DownloadMeta, Elision,
    EvalSource, Expected, INLINE_CAPTURE_MAX_BYTES, INLINE_TOTAL_MAX_BYTES, Limitation,
    NotRunCause, Show, SkipReason, operand_head,
};
pub use secrets::{
    RedactionFailed, SECRET_FLOOR, SecretSource, SecretVault, Secrets, path_segment, url_encode,
};
pub use summary::{
    BrowserId, CaptureEntry, CellReport, Declared, ElisionCounts, Grant, LeakScan, NotRunCounts,
    RunMeta, Summary, Tally,
};
#[cfg(unix)]
pub use tree::RunTree;

/// The artifact-tree schema version. It is carried by `run.json`, by
/// every `events.ndjson` line and by the `result.json` document, and it
/// rises additively: fields are added, never renamed or removed.
pub const SCHEMA_VERSION: u8 = 1;
