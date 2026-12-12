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

/// How many solves one process starts at most when the caller names no
/// ceiling (`--max-solves`). Small on purpose: at CapSolver's list
/// prices ($0.80 to $1.20 per thousand solves) five cost at most
/// six-tenths of a cent, and a site that needs more than this is not
/// being solved, it is asking again. `0` sends nothing, ever.
pub const SOLVER_MAX_SOLVES_DEFAULT: usize = 5;

/// The most solve attempts one host gets in a process, however they are
/// reached (a reload, a redirect, a later navigation, another page). A
/// third is never started.
pub const SOLVER_TARGET_ATTEMPTS: usize = 2;

/// How many times the same challenge may come back on a host after a
/// solve that reported success before solving stops. One: the second
/// attempt is the last a host gets.
pub const SOLVER_REPEATS_ALLOWED: usize = 1;

/// How often the solver's result is polled, in milliseconds: the
/// vendor's own samples poll every second, and a solve takes it one to
/// twenty seconds by its account.
pub const SOLVER_POLL_MS: u64 = 1000;

/// How long one request to the solver's vendor may take, in
/// milliseconds.
pub const SOLVER_REQUEST_TIMEOUT_MS: u64 = 30_000;

/// The longest reference a `secret` step may name, in bytes. A
/// reference is a path into a vault, an environment variable's name or
/// a command source's own key; none comes near this.
pub const SECRET_REFERENCE_MAX_BYTES: usize = 1024;

/// The most bytes a secret source may answer on its standard output.
/// Past it the source is judged broken, not read partially: a secret is
/// a token or a cookie value, never a document.
pub const SECRET_ANSWER_MAX_BYTES: usize = 64 * 1024;

/// How long a secret source may take when neither the step nor the
/// manifest names a bound, in milliseconds. The same default a provider
/// call has: a vault that needs longer is unreachable for a run's
/// purposes.
pub const SECRET_SOURCE_TIMEOUT_MS: u64 = 30_000;

/// The most bytes a `fetch` step's body may hold when the document names
/// no `max-bytes`: a round 128 MiB, several times the largest file the
/// callers store, so a document needs no ceiling for an honest file.
pub const FETCH_MAX_BYTES_DEFAULT: u64 = 128 * 1024 * 1024;

/// The highest `max-bytes` a document may raise the ceiling to: 1 GiB.
/// A body past that is not a file this run was meant to keep.
pub const FETCH_MAX_BYTES_CEILING: u64 = 1024 * 1024 * 1024;
