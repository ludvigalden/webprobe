//! Every numeric limit webprobe enforces, in one table.

/// The largest stdin document, in bytes; more is an infrastructure
/// failure. Below kdlith's per-document limit, so this cap binds first.
pub const INPUT_MAX_BYTES: u64 = 1024 * 1024;
