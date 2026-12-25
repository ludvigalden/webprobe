//! SIGINT, SIGTERM and SIGHUP: blocked in every thread, taken by one watcher
//! that cleans up, records the interrupt and exits 130 or 143. The run
//! changes shared state only under the run lock.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::time::Duration;

use webprobe_report::{
    Code, Emitter, Event, Exit, Format, Level, Limitation, RunTree, SecretVault, Value,
    VerdictRecord,
};

use crate::input;
use crate::lease::Slot;

/// Everything a signal can interrupt.
pub(crate) struct Run {
    /// The verb being run, as its verdict names it.
    pub(crate) verb: &'static str,
    /// The lease the run holds: a queued ticket or a grant. Whoever
    /// takes it releases it, so it is released exactly once.
    pub(crate) lease: Slot,
    /// Whether the run executed steps under its grant; only such a run
    /// teaches its peaks to the learned record.
    pub(crate) executed: bool,
    /// How long the run's lease sat in the queue before its grant.
    pub(crate) queued_ms: u64,
    /// A held-grant sample that failed; the run cannot be green.
    pub(crate) fault: Option<crate::Failure>,
    /// Lease events already recorded, still owed to the terminal.
    pub(crate) pending: Vec<Event>,
    /// The one-shot run's steps so far, as its walk records them: a run
    /// that ends without a verdict of its own still says what it did.
    pub(crate) walked: Vec<Event>,
    /// How the verb's output is encoded, once its flags are judged.
    pub(crate) output: Option<(Format, Level)>,
    pub(crate) tree: Option<RunTree>,
    /// The run tree's liveness lock, held by a vet for its lifetime so
    /// prune never mistakes it for a finished run.
    pub(crate) run_lock: Option<fs::File>,
    /// The lock on the run's browser tree, held while the run lives.
    pub(crate) profile_lock: Option<fs::File>,
    pub(crate) provenance: Option<input::Provenance>,
    pub(crate) limits: Vec<Limitation>,
    /// Temporary directories the run staged, removed by their owner or
    /// by the watcher.
    pub(crate) staged: Vec<PathBuf>,
    /// The run tree's record files are rendered from these events.
    pub(crate) recorder: Option<Emitter<Discard, Discard>>,
    /// The secrets the run binds as it executes, shared with every
    /// emitter and the leak scan.
    pub(crate) secrets: SecretVault,
    /// The decided verdict, or its latest amendment. Every condition
    /// the run observed is in it, so an interrupted record lists them.
    pub(crate) verdict: Option<VerdictRecord>,
    /// The command a session is executing now, for the reader thread's
    /// `cancel` handling; `None` outside a session or between commands.
    pub(crate) session_running: Option<String>,
    /// The command a session's client cancelled at the next step
    /// boundary, set by the reader thread, taken by the interpreter.
    pub(crate) session_cancel: Option<String>,
    /// Whether `session_cancel` was set by a protocol violation the
    /// reader refused, not by the client's `cancel`.
    pub(crate) session_cancel_violation: bool,
    /// The command whose own `deadline_ms` passed while it ran, set by
    /// its watchdog, taken by the interpreter at its next boundary.
    pub(crate) session_command_deadline: Option<String>,
    /// Commands the client cancelled before they started: the reader
    /// notes them, and the loop answers each with an interrupted result
    /// instead of running it.
    pub(crate) session_precancelled: Vec<String>,
    /// The provider call a session's interpreter blocks on, with the
    /// channel the reader thread routes the client's `provide` answer
    /// onto; set by the interpreter, taken back when the call ends.
    pub(crate) provider_answer: Option<(String, std::sync::mpsc::Sender<serde_json::Value>)>,
    /// The provider calls that ended with no answer: one that comes late
    /// crossed the end on its way, and answers nothing.
    pub(crate) provider_unanswered: std::collections::HashSet<String>,
    /// The session's input ended, so no answer will come any more.
    pub(crate) input_ended: bool,
    /// The session's wall-clock budget ran out; the running command
    /// aborts at its next step boundary.
    pub(crate) session_deadline: bool,
    /// The one-shot run's `timeout run-ms` whole-run budget ran out;
    /// armed at the lease grant, the walk aborts at its next step
    /// boundary and the outer boundary flips the verdict.
    pub(crate) run_deadline: bool,
    /// When `run_deadline` trips, so a step blocked on the network can
    /// shorten its own transport timeouts to end there; `None` when the
    /// document named no `run-ms`.
    pub(crate) run_deadline_at: Option<std::time::Instant>,
    /// A file a step is writing under a name no record holds yet, as
    /// `net/fetch-0001.body.partial`. A signal ends the run wherever its
    /// thread stands, so the watcher removes these before it records the
    /// interrupt; the step that wrote one unregisters it, and removes it,
    /// on every exit of its own.
    pub(crate) partials: Vec<PathBuf>,
    /// The cancellation cell every abort source trips beside its
    /// boundary flag: an armed driver wait returns within one poll
    /// slice of a trip instead of at the wait's own deadline. Reset
    /// before every command so a stale trip poisons nothing.
    pub(crate) cancel: webprobe_driver::Cancel,
    /// The tabs the run holds in a browser it attached to: whoever ends
    /// the run closes them, since that browser outlives it.
    pub(crate) attached: Option<webprobe_driver::attach::Owned>,
    /// The run returned its exit; a later signal changes nothing.
    pub(crate) finished: bool,
    /// What the lease and the teardown measured, for the meters.
    pub(crate) meters: crate::meters::State,
}

/// The run state the verb and the watcher share.
pub(crate) type Shared = Arc<Mutex<Run>>;

/// Lock the run state from any thread but the watcher. It never waits
/// on a lock the watcher holds: once a signal has arrived the caller
/// leaves the process to the watcher instead, so the watcher's kill
/// grace never has a run thread queued behind it. A poisoned lock is
/// still read: losing a signal to a panic elsewhere would leave the
/// run unrecorded.
pub(crate) fn lock(shared: &Shared) -> MutexGuard<'_, Run> {
    loop {
        match shared.try_lock() {
            Ok(run) => return run,
            Err(TryLockError::Poisoned(poisoned)) => return poisoned.into_inner(),
            Err(TryLockError::WouldBlock) if arrived() => yield_to_watcher(),
            Err(TryLockError::WouldBlock) => std::thread::sleep(LOCK_RETRY),
        }
    }
}

/// How long a thread waits before it tries a busy run lock again.
const LOCK_RETRY: Duration = Duration::from_millis(1);

/// The watcher's lock: it waits, since whoever holds the lock now either
/// finishes a bounded step or has already left the process to it.
fn watcher_lock(shared: &Shared) -> MutexGuard<'_, Run> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Block SIGINT, SIGTERM and SIGHUP and start the watcher. Runs before any
/// other thread exists, so every later thread inherits the mask.
pub(crate) fn install() -> Result<Shared, String> {
    let shared: Shared = Arc::new(Mutex::new(Run {
        verb: "vet",
        lease: Slot::None,
        executed: false,
        queued_ms: 0,
        fault: None,
        pending: Vec::new(),
        walked: Vec::new(),
        output: None,
        tree: None,
        run_lock: None,
        profile_lock: None,
        provenance: None,
        limits: Vec::new(),
        staged: Vec::new(),
        recorder: None,
        secrets: {
            let secrets = SecretVault::new();
            crate::said::redact_with(&secrets);
            secrets
        },
        verdict: None,
        session_running: None,
        session_cancel: None,
        session_cancel_violation: false,
        session_command_deadline: None,
        session_precancelled: Vec::new(),
        provider_answer: None,
        provider_unanswered: std::collections::HashSet::new(),
        input_ended: false,
        session_deadline: false,
        run_deadline: false,
        run_deadline_at: None,
        partials: Vec::new(),
        cancel: webprobe_driver::Cancel::new(),
        attached: None,
        finished: false,
        meters: crate::meters::State::default(),
    }));
    let mask = handled()?;
    // SAFETY: the set is initialised and the old-mask pointer is null,
    // so the call only reads.
    let result = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) };
    if result != 0 {
        return Err(format!("signals: pthread_sigmask failed with {result}"));
    }
    let watched = Arc::clone(&shared);
    std::thread::Builder::new()
        .name("webprobe-signal".to_owned())
        .spawn(move || watch(&watched, mask))
        .map_err(|error| format!("signals: the watcher thread: {error}"))?;
    // This process takes every orphan below it, so a step can end what
    // its program left behind. Before any child exists; a platform
    // without it answers with an error, and each step's record says so.
    let _ = webprobe_provider::orphans::adopt();
    Ok(shared)
}

/// The recording-only emitter for the run tree's record files: its
/// terminal is discarded, its trace-level record kept. It shares the
/// run's secret registry, so what the tree persists is redacted
/// against everything the run bound.
pub(crate) fn recorder(secrets: &SecretVault) -> Emitter<Discard, Discard> {
    Emitter::new(
        Format::Ndjson,
        Level::Quiet,
        Discard,
        Discard,
        secrets.clone(),
    )
    .recording()
}

/// A terminal that drops what it is given.
pub(crate) struct Discard;

impl Write for Discard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Signal {
    Sigint,
    Sigterm,
    /// A terminal that closes ends the run as a request to end does.
    Sighup,
}

impl Signal {
    fn of(raw: libc::c_int) -> Option<Self> {
        match raw {
            libc::SIGINT => Some(Self::Sigint),
            libc::SIGTERM => Some(Self::Sigterm),
            libc::SIGHUP => Some(Self::Sighup),
            _ => None,
        }
    }

    fn code(self) -> Code {
        match self {
            Self::Sigint => Code::Sigint,
            Self::Sigterm | Self::Sighup => Code::Sigterm,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Sigint => "SIGINT",
            Self::Sigterm => "SIGTERM",
            Self::Sighup => "SIGHUP",
        }
    }
}

fn handled() -> Result<libc::sigset_t, String> {
    // SAFETY: an all-zero sigset_t is a valid value to initialise.
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `mask` is a valid set for each call.
    let ok = unsafe {
        libc::sigemptyset(&mut mask) == 0
            && libc::sigaddset(&mut mask, libc::SIGINT) == 0
            && libc::sigaddset(&mut mask, libc::SIGTERM) == 0
            // `nohup` ignores the hangup for its command: a blocked one
            // would arrive all the same.
            && (ignored(libc::SIGHUP) || libc::sigaddset(&mut mask, libc::SIGHUP) == 0)
    };
    if ok {
        Ok(mask)
    } else {
        Err("signals: the signal set could not be built".to_owned())
    }
}

/// Whether the process was started with `signal` ignored.
fn ignored(signal: libc::c_int) -> bool {
    // SAFETY: an all-zero sigaction is a valid value to fill, and a null
    // new action only reads the one in place.
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut current) == 0
            && current.sa_sigaction == libc::SIG_IGN
    }
}

/// Set once the watcher has taken a signal.
static TAKEN: AtomicBool = AtomicBool::new(false);

/// Whether a handled signal reached the process: taken by the watcher,
/// or still pending for it.
pub(crate) fn arrived() -> bool {
    if TAKEN.load(Ordering::SeqCst) {
        return true;
    }
    // SAFETY: an all-zero sigset_t is a valid value to initialise.
    let mut pending: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `pending` is a valid set for each call.
    unsafe {
        libc::sigpending(&mut pending) == 0
            && (libc::sigismember(&pending, libc::SIGINT) == 1
                || libc::sigismember(&pending, libc::SIGTERM) == 1
                || libc::sigismember(&pending, libc::SIGHUP) == 1)
    }
}

/// Leave the process to the watcher, which records the interrupt and
/// ends it.
pub(crate) fn yield_to_watcher() -> ! {
    loop {
        std::thread::park();
    }
}

/// Take the first handled signal. A second stays blocked: the run
/// records only the first.
fn watch(shared: &Shared, mask: libc::sigset_t) {
    let mut raw: libc::c_int = 0;
    // SAFETY: both pointers are valid, and the set is blocked in every
    // thread, so no handler competes for it.
    if unsafe { libc::sigwait(&mask, &mut raw) } != 0 {
        return;
    }
    if let Some(signal) = Signal::of(raw) {
        TAKEN.store(true, Ordering::SeqCst);
        interrupt(shared, signal);
    }
}

fn interrupt(shared: &Shared, signal: Signal) {
    let mut run = watcher_lock(shared);
    if run.finished {
        return;
    }
    // A file still being written names no record: it goes before the
    // tree is recorded, so what the interrupt lists is what stands.
    for partial in std::mem::take(&mut run.partials) {
        let _ = fs::remove_file(partial);
    }
    let mut messages = release(&mut run);
    crate::lease::fold_fault(&mut run);
    // A verdict decided already is the run thread's to print, and may be
    // half written.
    let undecided = run.verdict.is_none();
    let mut verdict = interrupted(&run, signal);
    let walked = crate::take_walked(&mut run, &mut messages);
    messages.extend(crate::persist(&mut run, &mut verdict));
    messages.push(format!("interrupted by {}", signal.name()));
    for message in messages {
        say(&message);
    }
    if undecided {
        print(&mut run, walked, &verdict);
    }
    webprobe_lease::end_bounded();
    // SAFETY: the run tree is synced and nothing reads this process's
    // memory afterwards; skipping exit handlers keeps a caller's full
    // pipe from holding the exit back.
    unsafe { libc::_exit(i32::from(verdict.exit().code())) }
}

/// Release the lease, then remove what the run staged outside its run
/// tree: the staged directories. Returns what to tell the caller.
pub(crate) fn release(run: &mut Run) -> Vec<String> {
    if let Some(owned) = &run.attached {
        owned.release();
    }
    let messages = crate::lease::release_lease(run);
    for dir in std::mem::take(&mut run.staged) {
        // Staged directories hold copies only (the public schema text,
        // or an install's unpublished download); nothing live is lost.
        let _ = fs::remove_dir_all(dir);
    }
    messages
}

/// Where the first panic happened, once one has.
static PANICKED: OnceLock<String> = OnceLock::new();

/// Replace the default panic hook. The hook keeps the location and says
/// it; the payload is withheld, since it may carry document text that
/// never passed the redaction funnel. It takes no lock: the panicking
/// thread may hold the run lock.
pub(crate) fn guard_panics() {
    std::panic::set_hook(Box::new(|info| {
        let location = info.location().map_or_else(
            || "an unknown location".to_owned(),
            |at| format!("{}:{}:{}", at.file(), at.line(), at.column()),
        );
        say(&format!("internal panic at {location}"));
        let _ = PANICKED.set(location);
    }));
}

/// The first panic's location, if the process has panicked.
pub(crate) fn panicked() -> Option<&'static str> {
    PANICKED.get().map(String::as_str)
}

/// The verdict a signal leaves. Only a usage error or a refusal decided
/// before it outranks it; those keep their exit and name the signal.
/// Any other verdict decided before the signal is listed in the reason.
fn interrupted(run: &Run, signal: Signal) -> VerdictRecord {
    let exit = match signal {
        Signal::Sigint => Exit::Sigint,
        Signal::Sigterm | Signal::Sighup => Exit::Sigterm,
    };
    // A panic the boundary has not yet recorded is still observed.
    let unrecorded = panicked().filter(|_| run.verdict.is_none()).map(|at| {
        crate::Failure::infra(format!("internal panic at {at}")).verdict_record(run.verb)
    });
    let decided = run.verdict.as_ref().or(unrecorded.as_ref());
    if let Some(decided) = decided
        && decided.exit().rank() < exit.rank()
    {
        let reason = format!(
            "{}; interrupted by {} after the decision",
            decided.reason(),
            signal.name()
        );
        return crate::rebuilt(decided, decided.exit(), reason, None);
    }
    let mut reason = format!("interrupted by {}", signal.name());
    if let Some(decided) = decided {
        reason = format!(
            "{reason}; observed before the signal: {}: {}",
            decided.exit(),
            decided.reason()
        );
    }
    match decided {
        Some(decided) => crate::rebuilt(decided, exit, reason, Some(signal.code())),
        None => {
            let mut record = VerdictRecord::new(exit)
                .with_reason(reason)
                .with_field("verb", Value::str(run.verb));
            if let Some(tree) = &run.tree {
                record = record.with_field("runid", Value::str(tree.id()));
            }
            record.with_code(signal.code())
        }
    }
}

/// Print what the cut-short run still owes its caller, the finished
/// steps and the verdict, in the encoding it was asked for. The run tree
/// is the record already, so a reader that takes nothing loses this and
/// does not hold the exit back.
pub(crate) fn print(run: &mut Run, walked: Vec<Event>, verdict: &VerdictRecord) {
    let Some((format, level)) = run.output else {
        return;
    };
    let mut events = std::mem::take(&mut run.pending);
    events.extend(walked);
    // These two write one object at the end, so it carries every event,
    // the ones handed over before the signal too.
    if matches!(format, Format::Json | Format::Agent)
        && let Some(recorder) = &run.recorder
    {
        events = recorder.recorded().to_vec();
    }
    let mut bytes = Vec::new();
    let mut emitter = Emitter::new(format, level, &mut bytes, Discard, run.secrets.clone());
    for event in events {
        let _ = emitter.emit(event);
    }
    let closed = emitter.emit(Event::verdict(verdict.clone())).is_ok() && emitter.finish().is_ok();
    if closed {
        offer(&bytes);
    }
}

/// How long a caller that is not reading holds the exit back, and how
/// long one that reads slowly does.
const OFFER_STALL: Duration = Duration::from_millis(500);
const OFFER_CAP: Duration = Duration::from_secs(3);

/// Write to stdout without its lock, as [`say`] does, waiting out a full
/// pipe within the two bounds.
fn offer(bytes: &[u8]) {
    let until = std::time::Instant::now() + OFFER_CAP;
    let mut left = bytes;
    while !left.is_empty() {
        let mut ready = libc::pollfd {
            fd: libc::STDOUT_FILENO,
            events: libc::POLLOUT,
            revents: 0,
        };
        let wait = until
            .saturating_duration_since(std::time::Instant::now())
            .min(OFFER_STALL);
        // SAFETY: a one-element array and a bounded timeout.
        let polled = unsafe { libc::poll(&mut ready, 1, wait.as_millis() as libc::c_int) };
        if polled < 1 || ready.revents & libc::POLLOUT == 0 {
            return;
        }
        // A pipe that polls writable takes this much without blocking.
        let part = &left[..left.len().min(libc::PIPE_BUF)];
        // SAFETY: the buffer outlives the call.
        let wrote = unsafe { libc::write(libc::STDOUT_FILENO, part.as_ptr().cast(), part.len()) };
        match usize::try_from(wrote) {
            Ok(wrote) if wrote > 0 => left = &left[wrote..],
            _ => return,
        }
    }
}

/// Write one line to stderr without the stream's lock, which the run
/// may hold inside a blocked write, and without blocking on a full
/// pipe. Best effort: the run tree is the record, never this line.
fn say(message: &str) {
    let mut ready = libc::pollfd {
        fd: libc::STDERR_FILENO,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: a one-element array and a zero timeout.
    let polled = unsafe { libc::poll(&mut ready, 1, 0) };
    if polled < 1 || ready.revents & libc::POLLOUT == 0 {
        return;
    }
    let line = format!("webprobe: {message}\n");
    // SAFETY: the buffer outlives the call; a short write only shortens
    // a best-effort line.
    let _ = unsafe { libc::write(libc::STDERR_FILENO, line.as_ptr().cast(), line.len()) };
}
