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

/// The most iterations nested loops may multiply to along one nesting
/// path: the product of every `each limit=`, `repeat` count,
/// `retry-until max=` and matrix cell count from the document's top to
/// the innermost loop, across includes. Fixed; no header raises it.
pub const LOOP_ITERATIONS_MAX: u64 = 10_000;

/// The `capture-storage` threshold when `min-bytes` is not written: a
/// saveable capture of at least this many bytes is a file.
pub const CAPTURE_MIN_BYTES_DEFAULT: u64 = 4096;

/// The highest `min-bytes` a `capture-storage` header may name.
pub const CAPTURE_MIN_BYTES_MAX: u64 = 1_048_576;

/// The most bytes of the browser's own output (standard output and
/// error, one file) a run keeps as `logs/browser.log`. Past it the
/// oldest output goes and the tail stays, cut at a line start, since
/// the last lines are what explain a crash; `run.json` records the cut.
pub const BROWSER_LOG_MAX_BYTES: u64 = 256 * 1024;
