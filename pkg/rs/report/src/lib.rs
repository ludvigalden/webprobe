//! Run outcomes, what they exit with, and how they are reported.
//!
//! The exit table, precedence order and code vocabulary are data; step
//! records and the run summary never feed the exit code.

mod code;
mod consistency;
mod exit;
mod outcome;
mod record;
mod summary;

pub use code::Code;
pub use exit::{Exit, HELP_AND_VERSION, PRECEDENCE, Row, SUBSETS, Subset, TABLE};
pub use outcome::{Cause, Check, Condition, Counts, Run, Status, Step, Unclassifiable, Verdict};
pub use record::{
    Artifact, ArtifactKind, Capture, Cell, Detail, Elision, EvalSource, Expected, Limitation,
    NotRunCause, Show, SkipReason,
};
pub use summary::{
    CellReport, Declared, ElisionCounts, Grant, LeakScan, NotRunCounts, RunMeta, Summary, Tally,
};
