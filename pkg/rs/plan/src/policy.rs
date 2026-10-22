//! Every numeric limit webprobe enforces, in one table.

/// The largest stdin document, in bytes; more is an infrastructure
/// failure. Below kdlith's per-document limit, so this cap binds first.
pub const INPUT_MAX_BYTES: u64 = 1024 * 1024;

/// The longest `wait-at-least` a document may write without raising the
/// cap with a `wait-cap` header.
pub const WAIT_CAP_DEFAULT_MS: u64 = 1000;

/// The highest value a `wait-cap` header may raise the cap to.
pub const WAIT_CAP_CEILING_MS: u64 = 5000;

/// The largest JSON value an `eval` may return, in bytes.
pub const EVAL_RETURN_MAX_BYTES: u64 = 64 * 1024;

/// The longest an `eval` may run.
pub const EVAL_TIMEOUT_MAX_MS: u64 = 5000;

/// The most `import`s one document may hold.
pub const IMPORT_MAX_COUNT: usize = 64;

/// The deepest chain of fragments including fragments.
pub const INCLUDE_MAX_DEPTH: usize = 16;
