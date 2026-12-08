//! The webprobe command line: argument parsing and verb dispatch.

mod browsers;
mod cache_key;
mod capabilities;
mod cores;
mod diff;
mod doctor;
mod document;
mod exec;
mod input;
mod interrupt;
mod launch;
mod lease;
pub mod manifest;
mod meters;
mod probe;
mod progress;
mod prune;
mod run;
mod serve;
mod session;
mod status;
mod warm;

use std::path::{Path, PathBuf};

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};
use webprobe_plan::{ClassSource, LowerError};
use webprobe_report::{
    Code, Emitter, Event, Exit, Format, HELP_AND_VERSION, Level, Limitation, NoteKind, Refusal,
    RunTree, SecretVault, Value, VerdictRecord,
};

use crate::interrupt::{Run, Shared};

pub use crate::progress::{ProgressRouter, Unmapped, progress_event, queue_outcome};

// The panic boundary below needs unwinding; an abort build would leave
// the read copy and exit outside the exit table.
#[cfg(panic = "abort")]
compile_error!("webprobe must be built with panic = \"unwind\"");

/// The environment default below `--level`. The command line adds no
/// other environment input, and this one can change only which events
/// print, never the verdict.
const LEVEL_ENV: &str = "WEBPROBE_LEVEL";

/// The files every run tree declares: each is present or the run is not
/// green.
const RUN_RECORDS: [&str; 4] = [
    "events.ndjson",
    "result.json",
    "captures.ndjson",
    "run.json",
];

/// How a session command ended outside its own records.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionAbort {
    Cancelled,
    Deadline,
    /// The command's own `deadline_ms` passed: the command fails with
    /// `command-timeout`, and the session carries on.
    CommandDeadline,
    No,
}

/// A verb that stopped short: the exit it maps to, the named code when
/// one exists, and what to tell the caller.
pub(crate) struct Failure {
    exit: Exit,
    code: Option<Code>,
    message: String,
}

impl Failure {
    pub(crate) fn infra(message: String) -> Self {
        Self {
            exit: Exit::Infra,
            code: None,
            message,
        }
    }

    /// An infrastructure failure with a name from the code table; the
    /// name rides the message and the verdict record.
    pub(crate) fn coded(code: Code, detail: String) -> Self {
        Self {
            exit: code.class(),
            code: Some(code),
            message: format!("{}: {detail}", code.spelling()),
        }
    }

    /// A usage error found after the arguments parsed.
    pub(crate) fn usage(message: String) -> Self {
        Self {
            exit: Exit::Usage,
            code: None,
            message,
        }
    }

    pub(crate) fn invalid(message: String) -> Self {
        Self {
            exit: Exit::Invalid,
            code: None,
            message,
        }
    }

    /// The session's wall-clock budget ran out under a running command.
    /// The session maps this to exit 3 itself, so the exit here only
    /// keeps the failure out of the pass class.
    pub(crate) fn session_timeout() -> Self {
        Self::coded(
            Code::SessionTimeout,
            "the session's wall-clock budget ran out".to_owned(),
        )
    }

    /// A session command's own `deadline_ms` passed while it ran.
    pub(crate) fn command_timeout(target: &str) -> Self {
        Self::coded(
            Code::CommandTimeout,
            format!("`{target}` ran past its deadline_ms"),
        )
    }

    /// The one-shot run's `timeout run-ms` whole-run budget ran out.
    pub(crate) fn run_timeout() -> Self {
        Self::coded(
            Code::RunTimeout,
            "the document's whole-run deadline ran out".to_owned(),
        )
    }

    /// The session's client cancelled the running command at a step
    /// boundary. The command's result is `interrupted`, not a session
    /// exit; the exit here only marks the class.
    pub(crate) fn session_cancelled(target: &str) -> Self {
        Self {
            exit: Exit::Sigint,
            code: None,
            message: format!("cancelled: the client cancelled `{target}`"),
        }
    }

    /// Classify a segment failure the session owns specially: a client
    /// cancellation or the session deadline abort one command without
    /// ending the session.
    pub(crate) fn session_abort(failure: &Failure) -> SessionAbort {
        if failure.message.starts_with("cancelled: ") {
            SessionAbort::Cancelled
        } else if failure.message.starts_with("session-timeout: ") {
            SessionAbort::Deadline
        } else if failure.code == Some(Code::CommandTimeout) {
            SessionAbort::CommandDeadline
        } else {
            SessionAbort::No
        }
    }

    /// Whether a re-run may end differently: the failure's code decides,
    /// else `default`, the status's.
    pub(crate) fn retryable(&self, default: bool) -> bool {
        self.code.map_or(default, Code::retryable)
    }

    /// The verdict record for this failure under `verb`.
    pub(crate) fn verdict_record(&self, verb: &str) -> VerdictRecord {
        let mut record = VerdictRecord::new(self.exit)
            .with_reason(self.message.clone())
            .with_field("verb", Value::str(verb));
        if let Some(code) = self.code {
            record = record.with_code(code);
        }
        record
    }
}

/// The version this build presents: relmap's for the webprobe binary
/// when the build could ask relmap, else the Cargo version.
pub(crate) const PRESENTED_VERSION: &str = match option_env!("WEBPROBE_PRESENTED_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Parser)]
#[command(
    name = "webprobe",
    version = PRESENTED_VERSION,
    about = "Run a KDL probe document against a leased browser"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the document on stdin without leasing a browser
    Vet(VetArgs),
    /// Validate the document on stdin, lease a browser and run it
    Run(run::RunArgs),
    /// Install and list webprobe's own browser builds
    Browsers(browsers::BrowsersArgs),
    /// Plan, and with --apply delete, old run directories; never a
    /// live, fresh, recently failed or unrecorded one
    Prune(prune::PruneArgs),
    /// Keep a finished run as evidence, outside what prune reclaims
    Runs(prune::RunsArgs),
    /// Check, read-only, the installs, overrides, policy state, ledger
    /// and runs root a run depends on; any failing check exits 4
    Doctor(doctor::DoctorArgs),
    /// Print, read-only and without a ledger, a browser or the network,
    /// the browser classes this host can offer, for a host that
    /// advertises them; `--format json` carries one stable object
    Capabilities(capabilities::CapabilitiesArgs),
    /// Have relmap install or serve the pinned build of a class and
    /// verify it, taking no lease and launching nothing; exit 4 when
    /// it cannot be had
    Warm(warm::WarmArgs),
    /// Report, read-only, the ledger, queue, budget and learn files a
    /// run would use; the answer is printed before any non-zero exit
    Status(status::StatusArgs),
    /// Probe, read-only, each grant's liveness three ways: alive, stale
    /// or gone
    Probe(probe::ProbeArgs),
    /// Run NDJSON commands against one leased browser for the session's
    /// life, releasing the grant on close, end of input or signal
    Session(session::SessionArgs),
    /// Compare two captured runs' step results, aligned by step path;
    /// read-only over the run trees
    Diff(diff::DiffArgs),
    /// Print the carried library webprobe passes relmap when it asks
    /// for a browser build: one tool per kind, one recipe per pin of
    /// the built-in manifest
    RelmapLibrary,
}

/// `vet`'s flags: the shared output flags and the manifest source.
#[derive(Args)]
struct VetArgs {
    #[command(flatten)]
    output: Output,
    /// The provider manifest to validate with the document, overriding
    /// `$WEBPROBE_PROVIDERS` and the document root's own
    /// `webprobe-providers.kdl`
    #[arg(long, value_name = "FILE")]
    providers: Option<PathBuf>,
}

/// The output flags `vet` and `run` share.
#[derive(Args)]
pub(crate) struct Output {
    /// The directory the document's imports and host paths resolve
    /// under; overrides the header's `root`
    #[arg(long, value_name = "DIR")]
    pub(crate) root: Option<PathBuf>,
    /// The engine `class full` runs beside the class: `chromium` (the
    /// default), `firefox` or `webkit`, never chosen automatically. A
    /// light document refuses an engine. Default `WEBPROBE_ENGINE`
    #[arg(long, value_name = "ENGINE", value_parser = crate::browsers::engine_of)]
    pub(crate) engine: Option<crate::browsers::Engine>,
    /// The output encoding
    #[arg(long, value_parser = format_of, default_value = Format::DEFAULT.spelling())]
    pub(crate) format: Format,
    /// The verbosity level; defaults to `WEBPROBE_LEVEL`, then `steps`
    #[arg(long, value_parser = level_of)]
    pub(crate) level: Option<Level>,
}

/// The engine, the `--engine` flag before the `WEBPROBE_ENGINE`
/// environment value; absent when neither is given. An unusable
/// environment value is usage, never ignored.
pub(crate) fn engine_flag_or_env(
    flag: Option<crate::browsers::Engine>,
) -> Result<crate::browsers::Engine, String> {
    if let Some(engine) = flag {
        return Ok(engine);
    }
    match std::env::var(crate::browsers::resolve::ENGINE_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(crate::browsers::Engine::Chromium),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{} is not valid Unicode: expected chromium, firefox or webkit",
            crate::browsers::resolve::ENGINE_ENV
        )),
        Ok(value) => crate::browsers::engine_of(&value)
            .map_err(|why| format!("{}: {why}", crate::browsers::resolve::ENGINE_ENV)),
    }
}

pub(crate) fn format_of(word: &str) -> Result<Format, String> {
    Format::from_spelling(word)
        .ok_or_else(|| format!("invalid value `{word}`: expected one of text, ndjson, json, agent"))
}

fn level_of(word: &str) -> Result<Level, String> {
    Level::from_spelling(word).ok_or_else(|| {
        format!("invalid value `{word}`: expected one of quiet, steps, trace, debug")
    })
}

/// Parse the process arguments and dispatch the verb. The serve child
/// the `serve` header runs dispatches first, outside the run boundary:
/// it holds no lease, installs no watcher, and dies when told to.
pub fn run() -> Exit {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|word| word == "__serve")
    {
        return serve::main();
    }
    guarded(|boundary| {
        let shared = boundary.shared;
        // A usage error names the verb it was given under, even when the
        // arguments never parse.
        let mut words = std::env::args_os().skip(1);
        match words.next() {
            Some(verb) if verb == "run" => interrupt::lock(shared).verb = "run",
            Some(verb) if verb == "prune" => interrupt::lock(shared).verb = "prune",
            Some(verb) if verb == "runs" => interrupt::lock(shared).verb = "runs pin",
            Some(verb) if verb == "doctor" => interrupt::lock(shared).verb = "doctor",
            Some(verb) if verb == "status" => interrupt::lock(shared).verb = "status",
            Some(verb) if verb == "capabilities" => {
                interrupt::lock(shared).verb = "capabilities";
            }
            Some(verb) if verb == "warm" => interrupt::lock(shared).verb = "warm",
            Some(verb) if verb == "probe" => interrupt::lock(shared).verb = "probe",
            Some(verb) if verb == "session" => interrupt::lock(shared).verb = "session",
            Some(verb) if verb == "diff" => interrupt::lock(shared).verb = "diff",
            Some(verb) if verb == "browsers" => {
                interrupt::lock(shared).verb = browsers::verb_label(words.next().as_deref());
            }
            _ => {}
        }
        match Cli::try_parse() {
            Ok(cli) => match cli.command {
                Command::Vet(args) => vet(args, shared),
                Command::Run(args) => run::run(args, shared),
                Command::Browsers(args) => browsers::browsers(args, shared),
                Command::Prune(args) => prune::prune(args, shared),
                Command::Runs(args) => prune::runs(args, shared),
                Command::Doctor(args) => doctor::doctor(args, shared),
                Command::Status(args) => status::status(args, shared),
                Command::Capabilities(args) => capabilities::capabilities(args, shared),
                Command::Warm(args) => warm::warm(args, shared),
                Command::Probe(args) => probe::probe(args, shared),
                Command::Session(args) => session::session(args, shared),
                Command::Diff(args) => diff::diff(args, shared),
                Command::RelmapLibrary => browsers::relmap_library(),
            },
            Err(error) => usage(&error, shared),
        }
    })
}

/// The process boundary a verb runs inside: SIGINT and SIGTERM are
/// taken by the watcher, a panic is caught and recorded as infra, and a
/// lease handed to it is released on every way out, including a body
/// that returns without releasing it.
pub struct Boundary<'a> {
    shared: &'a Shared,
}

impl Boundary<'_> {
    /// Hand a held grant to the boundary and start its held-grant
    /// sampler. From here on a signal, a panic and the body's return
    /// each release it, through the release the `run` verb uses.
    pub fn hold(
        &self,
        grant: webprobe_lease::Grant<'static>,
        learn: webprobe_lease::LearnKey,
    ) -> Result<(), String> {
        {
            let mut run = interrupt::lock(self.shared);
            run.lease = lease::Slot::Granted(Box::new(lease::Holding::new(grant, learn)));
        }
        // Left running: it ends at its first round after the release.
        drop(lease::Sampler::start(self.shared).map_err(|failure| failure.message)?);
        Ok(())
    }

    /// One held-grant round under the run lock, as the sampler runs it:
    /// `false` once no grant is held or a round failed.
    pub fn checkpoint(&self) -> bool {
        lease::sample(&mut interrupt::lock(self.shared))
    }
}

/// Run `body` inside the process boundary and return the process exit.
/// Call it once per process, before any other thread starts: it blocks
/// the signals every later thread inherits.
pub fn guarded(body: impl FnOnce(&Boundary<'_>) -> Exit) -> Exit {
    // The signals are blocked before anything else runs, so no later
    // thread can take one the watcher should see.
    interrupt::guard_panics();
    let shared = match interrupt::install() {
        Ok(shared) => shared,
        Err(message) => {
            eprintln!("webprobe: {message}");
            return Exit::Infra;
        }
    };
    let boundary = Boundary { shared: &shared };
    let dispatched = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&boundary)));
    // A second panic while recording the first still exits infra.
    let exit = dispatched
        .unwrap_or_else(|_| std::panic::catch_unwind(|| unwound(&shared)).unwrap_or(Exit::Infra));
    let exit = released(&shared, exit);
    finish(&shared, exit)
}

/// A lease still held when the body returned is released here; a
/// failed release turns any lower exit into infra.
fn released(shared: &Shared, exit: Exit) -> Exit {
    let mut run = interrupt::lock(shared);
    if matches!(run.lease, lease::Slot::None) {
        return exit;
    }
    let mut said = lease::release_lease(&mut run);
    // A held-grant round's fault was never said; a release fault was.
    let fault = run.fault.take();
    let failed = fault.is_some();
    if let Some(fault) = fault
        && !said.contains(&fault.message)
    {
        said.push(fault.message);
    }
    drop(run);
    for message in said {
        eprintln!("webprobe: {message}");
    }
    if failed {
        worse(exit, Exit::Infra)
    } else {
        exit
    }
}

/// After a panic in the verb: release what the run holds and record an
/// internal panic, in one locked step, as a signal would. The panic hook
/// already said where it happened.
fn unwound(shared: &Shared) -> Exit {
    let location = interrupt::panicked().unwrap_or("an unknown location");
    let said = {
        let mut run = interrupt::lock(shared);
        let mut said = interrupt::release(&mut run);
        lease::fold_fault(&mut run);
        let mut verdict = match run.verdict.take() {
            Some(decided) => amended(&decided, "internal panic", None, location),
            None => {
                Failure::infra(format!("internal panic at {location}")).verdict_record(run.verb)
            }
        };
        said.extend(persist(&mut run, &mut verdict));
        run.verdict = Some(verdict);
        said
    };
    for message in said {
        eprintln!("webprobe: {message}");
    }
    verdict_exit(shared)
}

/// Close the run under its lock. A signal after this changes nothing:
/// every record already names the exit the process returns. One that
/// arrived before it belongs to the watcher, which ends the process.
fn finish(shared: &Shared, exit: Exit) -> Exit {
    let mut run = interrupt::lock(shared);
    if interrupt::arrived() {
        drop(run);
        interrupt::yield_to_watcher();
    }
    run.finished = true;
    exit
}

/// Help and version requests print to stdout and succeed; every other
/// parse error is a usage error.
fn usage(error: &clap::Error, shared: &Shared) -> Exit {
    let requested = matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    );
    if !requested {
        decide_usage(shared, &error.kind().to_string());
    }
    // A closed stdout or stderr leaves nothing to report the failure to.
    let _ = error.print();
    if requested {
        HELP_AND_VERSION
    } else {
        Exit::Usage
    }
}

/// Decide usage before saying so: the message may block on a full
/// stream, and a signal meanwhile never outranks the decided code.
pub(crate) fn decide_usage(shared: &Shared, reason: &str) {
    let mut run = interrupt::lock(shared);
    let verdict = VerdictRecord::new(Exit::Usage)
        .with_reason(reason.to_owned())
        .with_field("verb", Value::str(run.verb));
    run.verdict = Some(verdict);
}

/// The level a verb reports at: the flag, else the environment
/// default, else `steps`. An unusable environment value is usage,
/// never a silent fallback. When the flag is given the environment is
/// not read at all.
fn level_flag_or_env(flag: Option<Level>) -> Result<Level, String> {
    if let Some(level) = flag {
        return Ok(level);
    }
    match std::env::var(LEVEL_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(Level::DEFAULT),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{LEVEL_ENV} is not valid Unicode: expected one of quiet, steps, trace, debug"
        )),
        Ok(value) => level_of(&value).map_err(|why| format!("{LEVEL_ENV}: {why}")),
    }
}

/// One verb's outcome: the verdict to emit and the events before it.
pub(crate) struct Vetted {
    events: Vec<Event>,
    verdict: VerdictRecord,
}

/// What an accepted document asks the lease for.
pub(crate) struct Accepted {
    pub(crate) class: webprobe_lease::Class,
    /// How the class became the run's: declared or default.
    pub(crate) class_source: Option<&'static str>,
    pub(crate) declared: webprobe_lease::Declared,
    pub(crate) digest: String,
    pub(crate) tree: RunTree,
    /// The run presents a client certificate, so its browser needs a
    /// per-run managed policy.
    pub(crate) client_cert: bool,
    /// What the document declared it is for.
    pub(crate) purpose: webprobe_report::Purpose,
    /// The document root host paths resolve under.
    pub(crate) root: PathBuf,
    /// The host reads vet resolved and read before the lease.
    pub(crate) hosts: webprobe_vet::host::HostReads,
    /// The `timeout run-ms` whole-run deadline, when the document
    /// declared one.
    pub(crate) run_timeout_ms: Option<u64>,
    /// The executable program.
    pub(crate) program: webprobe_plan::Program,
    /// Each imported fragment's path under the root and the digest of
    /// its bytes; `None` where one could not be read again.
    pub(crate) imports: Option<Vec<(String, String)>>,
    /// The validated provider manifest the run's provider steps serve,
    /// when one was discovered.
    pub(crate) manifest: Option<webprobe_provider::manifest::Manifest>,
}

/// Run one vet. The level shapes only the terminal; the run tree gets
/// every event at trace level. The verdict is recorded before the
/// terminal is written, so a blocked terminal never hides it.
fn vet(args: VetArgs, shared: &Shared) -> Exit {
    let VetArgs { output, providers } = args;
    let Some((root, level)) = output_usage("vet", &output, shared) else {
        return Exit::Usage;
    };
    let vault = interrupt::lock(shared).secrets.clone();
    let outcome = match engine_flag_or_env(output.engine) {
        Ok(engine) => {
            vet_document(root, shared, None, providers, engine, &[]).map(|(vetted, _)| vetted)
        }
        Err(message) => {
            decide_usage(shared, &message);
            eprintln!("webprobe: {message}");
            return Exit::Usage;
        }
    };
    let (events, mut said) = decide(outcome, shared);
    for message in said.drain(..) {
        eprintln!("webprobe: {message}");
    }
    deliver(terminal(&output, level, &vault), events, said, shared)
}

/// Judge the output flags. Usage is judged before stdin is read and
/// emits no event: the output flags themselves may be what is wrong.
/// `None` once usage is decided and said.
pub(crate) fn output_usage(
    verb: &str,
    output: &Output,
    shared: &Shared,
) -> Option<(Option<PathBuf>, Level)> {
    let root = match &output.root {
        Some(dir) => match dir.canonicalize() {
            Ok(dir) if dir.is_dir() => Some(dir),
            _ => {
                let message = format!("{verb}: --root {} is not a directory", dir.display());
                decide_usage(shared, &message);
                eprintln!("webprobe: {message}");
                return None;
            }
        },
        None => None,
    };
    match level_flag_or_env(output.level) {
        Ok(level) => Some((root, level)),
        Err(message) => {
            decide_usage(shared, &message);
            eprintln!("webprobe: {message}");
            None
        }
    }
}

/// The terminal emitter. It shares the run's secret registry, so what
/// it prints is redacted against everything the run bound.
pub(crate) type Terminal = Emitter<std::io::Stdout, std::io::Stderr>;

pub(crate) fn terminal(output: &Output, level: Level, secrets: &SecretVault) -> Terminal {
    Emitter::new(
        output.format,
        level,
        std::io::stdout(),
        std::io::stderr(),
        secrets.clone(),
    )
}

/// Write the decided run to the terminal: its last events, then the
/// recorded verdict. An output failure amends the record.
pub(crate) fn deliver(
    mut emitter: Terminal,
    events: Vec<Event>,
    mut said: Vec<String>,
    shared: &Shared,
) -> Exit {
    let mut failed = Vec::new();
    // A failed terminal write never shortens the record: every event
    // already reached the tree.
    let mut delivered = true;
    for event in events {
        delivered &= emitter.emit(event).is_ok();
    }
    if !delivered {
        failed.push("an event never reached the terminal");
    }
    let verdict = interrupt::lock(shared).verdict.clone();
    if let Some(verdict) = verdict
        && emitter.emit(Event::verdict(verdict)).is_err()
    {
        failed.push("the stream failed to write");
    }
    if emitter.finish().is_err() {
        failed.push("the stream failed to close");
    }
    if failed.is_empty() {
        return verdict_exit(shared);
    }
    // The record follows the terminal: an output failure amends it
    // before it is announced, so a signal while the announcement
    // blocks finds the condition recorded.
    let detail = failed.join("; ");
    {
        let mut run = interrupt::lock(shared);
        if let Some(verdict) = run.verdict.take() {
            let mut verdict = amended(&verdict, "output", None, &detail);
            said.extend(persist(&mut run, &mut verdict));
            run.verdict = Some(verdict);
        }
    }
    eprintln!("webprobe: output: {detail}");
    for message in said {
        eprintln!("webprobe: {message}");
    }
    verdict_exit(shared)
}

/// Decide the run in one locked step, so a signal finds either nothing
/// decided or everything recorded. Returns the terminal's events and
/// the messages for stderr.
pub(crate) fn decide(
    outcome: Result<Vetted, Failure>,
    shared: &Shared,
) -> (Vec<Event>, Vec<String>) {
    let mut run = interrupt::lock(shared);
    // The lease goes first: it ends the scope before the record names
    // the exit.
    let mut said = lease::release_lease(&mut run);
    if let Some(copy) = run.read_copy.take()
        && let Err(error) = input::remove_read_copy(&copy)
    {
        said.push(error.message);
    }
    let (mut verdict, events) = match outcome {
        Ok(vetted) => (vetted.verdict, vetted.events),
        Err(failure) => {
            said.push(failure.message.clone());
            (failure.verdict_record(run.verb), Vec::new())
        }
    };
    if let Some(fault) = run.fault.take() {
        verdict = amended(&verdict, "lease", fault.code, &fault.message);
    }
    if let Some(recorder) = run.recorder.as_mut() {
        for event in &events {
            // The recorder's terminal discards; only redaction can fail,
            // and vet binds no secret.
            let _ = recorder.emit(event.clone());
        }
    }
    let key = run
        .provenance
        .as_ref()
        .and_then(|provenance| provenance.cache_key().map(str::to_owned));
    verdict.set_cache_key(key);
    let meters = run_meters(&run);
    if let (Some(meters), Some(provenance)) = (&meters, run.provenance.as_mut()) {
        provenance.set_meters(meters);
    }
    verdict.set_meters(meters);
    said.extend(persist(&mut run, &mut verdict));
    run.verdict = Some(verdict);
    (events, said)
}

/// The run's meters, once its lease is released. A verb that never
/// queued has none.
pub(crate) fn run_meters(run: &Run) -> Option<webprobe_report::Meters> {
    matches!(run.verb, "run" | "session").then(|| meters::of_run(run))
}

/// The decided verdict's exit; a run that decided none is infra.
fn verdict_exit(shared: &Shared) -> Exit {
    interrupt::lock(shared)
        .verdict
        .as_ref()
        .map_or(Exit::Infra, VerdictRecord::exit)
}

/// Write the run tree's record files against the verdict. A failed
/// write removes every record file (none may claim an exit the run did
/// not return), amends the verdict and retries once, naming in
/// `run.json` what did not land. Returns what to tell the caller; it
/// writes nothing to the terminal, so the run lock is never held
/// across a write that can block.
pub(crate) fn persist(run: &mut Run, verdict: &mut VerdictRecord) -> Vec<String> {
    let Run {
        tree: Some(tree),
        provenance: Some(provenance),
        recorder: Some(recorder),
        limits,
        ..
    } = run
    else {
        return Vec::new();
    };
    // Set when the records could not be rendered clean: the one failure
    // kind that is a redaction failure, decided here and not from text.
    let redaction = std::cell::Cell::new(false);
    let mut write_all = |verdict: &VerdictRecord, keep_going: bool| -> Result<(), String> {
        let rendered = match recorder.records(Event::verdict(verdict.clone())) {
            Ok(rendered) => rendered,
            Err(error) => {
                // The records could not be rendered cleanly: none lands,
                // and `run.json` still says why, with no record list.
                redaction.set(true);
                let reason = format!("redaction-failed: {error}");
                let record = provenance.final_record(
                    worse(verdict.exit(), Exit::Infra),
                    false,
                    &reason,
                    limits,
                    &RUN_RECORDS[..3]
                        .iter()
                        .map(|name| (*name).to_owned())
                        .collect::<Vec<_>>(),
                    None,
                );
                if let Ok(mut bytes) = serde_json::to_vec_pretty(&record) {
                    bytes.push(b'\n');
                    let _ = tree.write("run.json", &bytes);
                }
                return Err(reason);
            }
        };
        let mut first = None;
        for (name, bytes) in [
            ("events.ndjson", &rendered.events),
            ("result.json", &rendered.result),
            ("captures.ndjson", &rendered.captures),
        ] {
            if let Err(error) = tree.write(name, bytes) {
                first.get_or_insert(error.to_string());
                if !keep_going {
                    return Err(first.unwrap_or_default());
                }
            }
        }
        let absent = tree.absent(&RUN_RECORDS[..3]);
        let record = provenance.final_record(
            verdict.exit(),
            verdict.retryable(),
            verdict.reason(),
            limits,
            &absent,
            verdict.summary().map(|summary| summary.captures_executed),
        );
        let mut bytes = serde_json::to_vec_pretty(&record).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        if let Err(error) = tree.write("run.json", &bytes) {
            first.get_or_insert(error.to_string());
        }
        first.map_or(Ok(()), Err)
    };
    let Err(detail) = write_all(verdict, false) else {
        return Vec::new();
    };
    if redaction.get() {
        // The records cannot render: `run.json` already says so, and the
        // verdict is amended to the same infrastructure condition, so
        // the process never exits below it.
        *verdict = amended(
            verdict,
            "redaction-failed",
            Some(Code::RedactionFailed),
            &detail,
        );
        return vec![detail];
    }
    for name in RUN_RECORDS {
        // A file that cannot be removed is reported by the absent list
        // of the retry or by the exit, never silently kept.
        let _ = tree.remove(name);
    }
    let mut said = vec![format!("persistence-failed: {detail}")];
    *verdict = amended(
        verdict,
        "persistence-failed",
        Some(Code::PersistenceFailed),
        &detail,
    );
    if let Err(detail) = write_all(verdict, true) {
        said.push(format!("persistence-failed: {detail}"));
    }
    said
}

/// The verdict an infrastructure condition leaves: infra outranks
/// everything below it, and a higher-ranked verdict keeps its exit but
/// names the condition.
pub(crate) fn amended(
    verdict: &VerdictRecord,
    label: &str,
    code: Option<Code>,
    detail: &str,
) -> VerdictRecord {
    let exit = worse(verdict.exit(), Exit::Infra);
    let reason = if exit != verdict.exit() {
        format!("{label}: {detail}")
    } else if exit == Exit::Infra {
        format!("{}; also {label}: {detail}", verdict.reason())
    } else {
        format!("{}; infra {label} outranked", verdict.reason())
    };
    rebuilt(verdict, exit, reason, code)
}

/// `from` with another exit and reason, keeping its fields and lines. A
/// changed exit drops the old `code` field; `code` names the new one.
pub(crate) fn rebuilt(
    from: &VerdictRecord,
    exit: Exit,
    reason: String,
    code: Option<Code>,
) -> VerdictRecord {
    let recoded = exit != from.exit();
    let mut record = VerdictRecord::new(exit).with_reason(reason);
    if !recoded {
        record = record.with_retryable(from.retryable());
    }
    for (name, value) in from.fields() {
        if !(recoded && name == "code") {
            record = record.with_field(name.clone(), value.clone());
        }
    }
    if recoded && let Some(code) = code {
        record = record.with_code(code);
    }
    for line in from.lines() {
        record = record.with_line(line.clone());
    }
    record
}

/// The code that outranks, by precedence position.
pub(crate) fn worse(left: Exit, right: Exit) -> Exit {
    if left.rank() <= right.rank() {
        left
    } else {
        right
    }
}

/// Record a failure as the run's verdict while the lock is held: a
/// failing locked step records itself before the lock is released.
/// Failures outside a locked step are recorded by [`decide`].
pub(crate) fn observed(run: &mut Run, failure: Failure) -> Failure {
    if run.verdict.is_none() {
        run.verdict = Some(failure.verdict_record(run.verb));
    }
    failure
}

/// Take the document in and read it. Nothing reads the document before
/// `input.kdl` is persisted and verified. Every change a signal must
/// see happens under the run lock; the reading itself does not hold
/// it. An accepted document also yields what its lease asks for.
pub(crate) fn vet_document(
    root: Option<PathBuf>,
    shared: &Shared,
    class: Option<webprobe_plan::Class>,
    providers_flag: Option<PathBuf>,
    engine: crate::browsers::Engine,
    sets: &[(String, String)],
) -> Result<(Vetted, Option<Accepted>), Failure> {
    let verb = interrupt::lock(shared).verb;
    let bytes = input::read_stdin()?;
    // Minted outside the run lock: a run's fence wait is bounded but
    // must never delay the signal watcher.
    let id = input::mint_id(verb)?;
    let (tree, digest) = {
        let mut run = interrupt::lock(shared);
        let tree = input::create_tree(&id).map_err(|f| observed(&mut run, f))?;
        // The record exists from the moment the tree does, so a failure
        // persisting the input still leaves a run.json naming it.
        run.tree = Some(tree.clone());
        // A vet holds its run tree's liveness lock for its lifetime, so
        // prune can prove a finished vet dead; `run` leases instead, and
        // its grant lock is its liveness proof.
        if verb == "vet" {
            let held = input::hold_run_lock(&tree).map_err(|f| observed(&mut run, f))?;
            run.run_lock = Some(held);
        }
        run.provenance = Some(input::Provenance::open(&tree, verb));
        let vault = run.secrets.clone();
        run.recorder = Some(interrupt::recorder(&vault));
        let staged = input::persist_input(&tree, &bytes).and_then(|digest| {
            if let Some(provenance) = run.provenance.as_mut() {
                provenance.set_input(&tree, bytes.len(), &digest);
                write_record(&tree, provenance)?;
            }
            Ok(digest)
        });
        let digest = staged.map_err(|f| observed(&mut run, f))?;
        (tree, digest)
    };
    let runid = tree.id().to_owned();

    // Invalid UTF-8 has no header to scan; the reader reports it.
    let text = std::str::from_utf8(&bytes).unwrap_or_default();
    let (root, source) = input::document_root(root, text)?;
    let copy = {
        let mut run = interrupt::lock(shared);
        let staged = input::read_copy(&root, &tree, &bytes, &mut run.read_copy).and_then(|copy| {
            if let Some(provenance) = run.provenance.as_mut() {
                provenance.set_root(&root, source.name(), &copy, &digest);
                write_record(&tree, provenance)?;
            }
            Ok(copy)
        });
        staged.map_err(|f| observed(&mut run, f))?
    };

    let read = document::read(&copy, runid.as_str(), shared);
    // The reading holds its documents' text, so the copy is not needed
    // to lower it.
    {
        let mut run = interrupt::lock(shared);
        if let Some(path) = run.read_copy.take() {
            input::remove_read_copy(&path).map_err(|f| observed(&mut run, f))?;
        }
    }
    let reading = read?;
    let shown = copy;
    let display = |path: &str| {
        if Path::new(path) == shown {
            "<stdin>".to_owned()
        } else {
            path.to_owned()
        }
    };
    if reading.failed() {
        let mut events = Vec::new();
        for diagnostic in reading.diagnostics() {
            let source = diagnostic
                .source_path
                .as_deref()
                .map_or_else(|| "<stdin>".to_owned(), display);
            events.push(Event::refusal(Refusal::new(
                source,
                diagnostic.line.unwrap_or(0),
                diagnostic.col.unwrap_or(0),
                diagnostic.code.as_str(),
                diagnostic
                    .message
                    .as_deref()
                    .unwrap_or("")
                    .replace(&*shown.to_string_lossy(), "<stdin>"),
            )));
        }
        let count = events.len();
        let verdict = refused(verb, count, runid, &interrupt::lock(shared).limits);
        return Ok((Vetted { events, verdict }, None));
    }
    match webprobe_plan::lower(
        &reading,
        &root,
        &webprobe_vet::StdFs,
        &webprobe_driver::LIGHT,
        class,
        engine.declaration(),
    ) {
        Ok(plan) => {
            let reserve_events = vet_reservation(&plan, &shown)?;
            let (provider_events, manifest) = vet_providers(
                plan.program(),
                &root,
                providers_flag.as_deref(),
                &[],
                &shown,
                shared,
                runid.as_str(),
            )?;
            let mut refusals = reserve_events;
            refusals.extend(provider_events);
            // Every host read is resolved and read here, before the
            // lease: what it cannot read refuses the document.
            let hosts =
                match webprobe_vet::host::read(plan.program(), &root, sets, &webprobe_vet::StdFs) {
                    Ok(hosts) => hosts,
                    Err(host_refusals) => {
                        for refusal in host_refusals {
                            refusals.push(Event::refusal(Refusal::new(
                                display(&refusal.site.path),
                                refusal.site.line,
                                refusal.site.column,
                                refusal.code.spelling(),
                                refusal
                                    .message
                                    .replace(&*shown.to_string_lossy(), "<stdin>"),
                            )));
                        }
                        webprobe_vet::host::HostReads::default()
                    }
                };
            if !refusals.is_empty() {
                let count = refusals.len();
                let verdict = refused(verb, count, runid, &interrupt::lock(shared).limits);
                let events = refusals;
                return Ok((Vetted { events, verdict }, None));
            }
            let (source, class) = match plan.class_source() {
                ClassSource::Declared => ("declared", plan.class().name().to_owned()),
                ClassSource::CommandLine => ("command line", plan.class().name().to_owned()),
                _ => ("default", plan.class().name().to_owned()),
            };
            if let Some(provenance) = interrupt::lock(shared).provenance.as_mut() {
                provenance.set_class(&class, source);
                provenance.set_purpose(plan.purpose().spelling());
                provenance.set_loop_iterations(plan.loop_iterations());
                provenance.add_host_files(host_files(&hosts, &display));
            }
            let events = vec![Event::note(NoteKind::Class, format!("{class} ({source})"))];
            let mut verdict = VerdictRecord::new(Exit::Pass)
                .with_reason(format!(
                    "accepted: {} check sites, {} imports, wait cap {} ms",
                    plan.check_sites(),
                    plan.imports(),
                    plan.wait_cap_ms()
                ))
                .with_field("verb", Value::str(verb))
                .with_field("runid", Value::str(runid.clone()))
                .with_field("class", Value::str(class))
                .with_field("class_source", Value::str(source))
                .with_field("purpose", Value::str(plan.purpose().spelling()))
                .with_field("check_sites", Value::int(plan.check_sites() as i64))
                .with_field("capture_sites", Value::int(plan.capture_sites() as i64))
                .with_field("imports", Value::int(plan.imports() as i64))
                .with_field("wait_cap_ms", Value::int(plan.wait_cap_ms() as i64));
            if engine != crate::browsers::Engine::Chromium {
                verdict = verdict.with_field("engine", Value::str(engine.spelling()));
            }
            let accepted = Accepted {
                class: lease_class(plan.class()),
                class_source: match plan.class_source() {
                    ClassSource::Declared => Some("declared"),
                    ClassSource::CommandLine => Some("command line"),
                    _ => Some("default"),
                },
                declared: declared(&plan)?,
                digest,
                tree,
                client_cert: plan.client_cert(),
                purpose: match plan.purpose() {
                    webprobe_plan::Purpose::Check => webprobe_report::Purpose::Check,
                    webprobe_plan::Purpose::Extract => webprobe_report::Purpose::Extract,
                },
                run_timeout_ms: plan.run_timeout_ms(),
                root: root.clone(),
                hosts,
                program: plan.program().clone(),
                imports: cache_key::import_digests(plan.imported(), &root),
                manifest,
            };
            Ok((Vetted { events, verdict }, Some(accepted)))
        }
        Err(LowerError::Refused(refusals)) => {
            let mut events = Vec::new();
            if refusals
                .iter()
                .any(|refusal| refusal.code.spelling() == "secret-literal")
            {
                // The input persists the literal verbatim by design; say
                // so beside the refusals, once per run.
                interrupt::lock(shared)
                    .limits
                    .push(Limitation::SecretLiteralRefused);
            }
            for refusal in &refusals {
                let site = &refusal.site;
                events.push(Event::refusal(Refusal::new(
                    display(&site.path),
                    site.line,
                    site.column,
                    refusal.code.spelling(),
                    refusal
                        .message
                        .replace(&*shown.to_string_lossy(), "<stdin>"),
                )));
            }
            let count = events.len();
            let verdict = refused(verb, count, runid, &interrupt::lock(shared).limits);
            Ok((Vetted { events, verdict }, None))
        }
        Err(LowerError::Inconsistent(why)) => Err(Failure::infra(format!("vet: {why}"))),
        Err(_) => Err(Failure::infra("vet: lowering failed".to_owned())),
    }
}

/// The run record's entries for the files the host reads took in: the
/// read's verb and site, each file's path under the root and digest.
pub(crate) fn host_files(
    hosts: &webprobe_vet::host::HostReads,
    display: &dyn Fn(&str) -> String,
) -> Vec<serde_json::Value> {
    let mut files = Vec::new();
    for read in hosts.reads() {
        for file in &read.files {
            files.push(serde_json::json!({
                "verb": read.verb,
                "site": format!("{}:{}:{}", display(&read.site.path), read.site.line, read.site.column),
                "path": file.path,
                "sha256": file.sha256,
            }));
        }
    }
    files
}

/// The interim run record, written as far as the run got.
pub(crate) fn write_record(tree: &RunTree, provenance: &input::Provenance) -> Result<(), Failure> {
    let bytes = match serde_json::to_vec_pretty(provenance.record()) {
        Ok(mut bytes) => {
            bytes.push(b'\n');
            bytes
        }
        Err(error) => return Err(Failure::infra(format!("run record: {error}"))),
    };
    tree.write("run.json", &bytes)
        .map_err(|error| Failure::coded(Code::PersistenceFailed, error.to_string()))
}

/// The verdict for a refused document: the count is the reason. A
/// refused document with secret literals declares that the input
/// persists them verbatim.
fn refused(verb: &str, count: usize, runid: String, limits: &[Limitation]) -> VerdictRecord {
    let plural = if count == 1 { "refusal" } else { "refusals" };
    let mut record = VerdictRecord::new(Exit::Invalid)
        .with_reason(format!("{count} {plural}"))
        .with_field("verb", Value::str(verb))
        .with_field("runid", Value::str(runid))
        .with_field("refusals", Value::int(count as i64));
    for limit in limits {
        record = record.with_line(limit.to_string());
    }
    record
}

/// A `reserve` header's violations, one refusal per field below its
/// class default or above the budget. Vet decides nothing in the ledger,
/// so its probe takes no fence; `run` re-checks under the fence.
fn vet_reservation(plan: &webprobe_plan::Plan, shown: &Path) -> Result<Vec<Event>, Failure> {
    let Some(reserve) = plan.reservation() else {
        return Ok(Vec::new());
    };
    let name = plan.class().name();
    let class = lease_class(plan.class());
    let cores = match reserve.cores.as_deref() {
        Some(spelling) => Some(cores::millicores(spelling).ok_or_else(|| {
            Failure::infra(format!(
                "vet: `cores {spelling}` does not parse as a decimal"
            ))
        })?),
        None => None,
    };
    let budget = webprobe_lease::probe_host(&webprobe_lease::Source::host())
        .map(|probe| probe.admission.budget)
        .map_err(lease::lease_failure)?;
    let mut events = Vec::new();
    let site = &reserve.site;
    let mut push = |code: webprobe_plan::Code, message: String| {
        events.push(Event::refusal(Refusal::new(
            if Path::new(&site.path) == shown {
                "<stdin>".to_owned()
            } else {
                site.path.clone()
            },
            site.line,
            site.column,
            code.spelling(),
            message.replace(&*shown.to_string_lossy(), "<stdin>"),
        )));
    };
    if let Some(v) = reserve.memory_mib.filter(|v| *v < class.default_mem_mib()) {
        push(
            webprobe_plan::Code::UnderReserve,
            format!(
                "`reserve memory-mib={v}` is below the {name} class default of {} MiB",
                class.default_mem_mib()
            ),
        );
    }
    if let Some(v) = reserve.memory_mib
        && u128::from(v) << 20 > u128::from(budget.memory_bytes)
    {
        push(
            webprobe_plan::Code::ReserveExceedsBudget,
            format!(
                "`reserve memory-mib={v}` is above the effective budget of {} bytes",
                budget.memory_bytes
            ),
        );
    }
    if let Some(cores) = cores {
        if cores < i128::from(class.default_millicores()) {
            push(
                webprobe_plan::Code::UnderReserve,
                format!(
                    "`reserve cores={}` is below the {name} class default of {} millicores",
                    reserve.cores.as_deref().unwrap_or(""),
                    class.default_millicores()
                ),
            );
        }
        if cores > i128::from(budget.millicores) {
            push(
                webprobe_plan::Code::ReserveExceedsBudget,
                format!(
                    "`reserve cores={}` is above the effective budget of {} millicores",
                    reserve.cores.as_deref().unwrap_or(""),
                    budget.millicores
                ),
            );
        }
    }
    Ok(events)
}

/// The document's provider steps against what serves them: the
/// session claims (empty for a one-shot) and the discovered
/// manifest. An undeclared name and an unusable manifest are
/// refusals before the lease.
#[allow(clippy::too_many_arguments)]
fn vet_providers(
    program: &webprobe_plan::Program,
    root: &Path,
    flag: Option<&Path>,
    claims: &[String],
    shown: &Path,
    shared: &Shared,
    runid: &str,
) -> Result<(Vec<Event>, Option<webprobe_provider::manifest::Manifest>), Failure> {
    use webprobe_provider::manifest::Source;
    let calls = exec::provider_calls(&program.body);
    let source = webprobe_provider::manifest::discover(flag, root);
    let mut events = Vec::new();
    let mut manifest_failed = false;
    let manifest = match &source {
        None => None,
        Some(source) => {
            let explicit = !matches!(source, Source::Root(_));
            if calls.is_empty() && !explicit {
                None
            } else {
                match load_manifest(source, root, shared, runid) {
                    Ok(manifest) => Some(manifest),
                    Err(why) => {
                        manifest_failed = true;
                        events.push(Event::refusal(Refusal::new(
                            source.path().to_string_lossy(),
                            0,
                            0,
                            webprobe_plan::Code::ProviderManifestInvalid.spelling(),
                            why,
                        )));
                        None
                    }
                }
            }
        }
    };
    // A failed manifest already refused the run; piling undeclared
    // names under it would name a second cause for one fault.
    if manifest_failed {
        return Ok((events, None));
    }
    let mut declared: Vec<String> = claims.to_vec();
    if let Some(manifest) = &manifest {
        declared.extend(manifest.names());
    }
    for (name, site) in &calls {
        if !declared.iter().any(|declared| declared == name) {
            let message = if source.is_some() {
                format!(
                    "`provider {name}` names a provider no session claim or manifest entry \
                     declares"
                )
            } else {
                format!(
                    "`provider {name}` names a provider no session claim declares and no \
                     manifest was found to declare: pass --providers, set \
                     WEBPROBE_PROVIDERS, or write webprobe-providers.kdl under the root"
                )
            };
            events.push(Event::refusal(Refusal::new(
                if Path::new(&site.path) == shown {
                    "<stdin>".to_owned()
                } else {
                    site.path.clone()
                },
                site.line,
                site.column,
                webprobe_plan::Code::ProviderUndeclared.spelling(),
                message.replace(&*shown.to_string_lossy(), "<stdin>"),
            )));
        }
    }
    Ok((events, manifest))
}

/// Read and validate one manifest: its document through the generated
/// reader, its declarations against the containment rules. Every
/// failure is one message the refusal carries.
pub(crate) fn load_manifest(
    source: &webprobe_provider::manifest::Source,
    root: &Path,
    shared: &Shared,
    runid: &str,
) -> Result<webprobe_provider::manifest::Manifest, String> {
    let path = source.path();
    let where_ = path.to_string_lossy();
    let (decls, problems) = crate::document::read_manifest(path, runid, shared)
        .map_err(|failure| format!("{where_}: the manifest reader failed: {}", failure.message))?;
    if !problems.is_empty() {
        return Err(format!("{where_}: {}", problems.join("; ")));
    }
    if decls.is_empty() {
        return Err(format!("{where_}: the manifest declares no provider"));
    }
    webprobe_provider::manifest::validate(source, root, &decls)
        .map_err(|problems| format!("{where_}: {}", problems.join("; ")))
}

/// The lease's class for the plan's.
fn lease_class(class: webprobe_plan::Class) -> webprobe_lease::Class {
    match class {
        webprobe_plan::Class::Light => webprobe_lease::Class::Light,
        _ => webprobe_lease::Class::Full,
    }
}

/// An accepted document's `reserve` header in lease units. Vet has
/// already refused every value below its class default, so a value
/// that does not convert is an inconsistency, never a default.
fn declared(plan: &webprobe_plan::Plan) -> Result<webprobe_lease::Declared, Failure> {
    let Some(reserve) = plan.reservation() else {
        return Ok(webprobe_lease::Declared::default());
    };
    let millicores = match reserve.cores.as_deref() {
        Some(spelling) => Some(
            cores::millicores(spelling)
                .and_then(|value| u64::try_from(value).ok())
                .ok_or_else(|| {
                    Failure::infra(format!("run: `cores {spelling}` is not a reservation"))
                })?,
        ),
        None => None,
    };
    Ok(webprobe_lease::Declared {
        mem_mib: reserve.memory_mib,
        millicores,
    })
}
