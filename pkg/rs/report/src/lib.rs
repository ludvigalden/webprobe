//! Run outcomes and what they exit with.
//!
//! The exit table, its total precedence order and the runtime code
//! vocabulary are each written once, as data; a run's exit code is
//! derived from them and never from a parallel mapping.

mod code;
mod exit;
mod outcome;

pub use code::Code;
pub use exit::{Exit, HELP_AND_VERSION, PRECEDENCE, Row, SUBSETS, Subset, TABLE};
pub use outcome::{Cause, Check, Condition, Counts, Run, Status, Step, Unclassifiable, Verdict};
