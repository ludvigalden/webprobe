//! The webprobe command line: argument parsing and verb dispatch.

/// Shadows the standard one, so that no line can skip redaction.
macro_rules! eprintln {
    ($($arg:tt)*) => {
        $crate::said::line(format!($($arg)*))
    };
}

mod attach;
mod browser_log;
mod browsers;
mod cache_key;
mod capabilities;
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
mod said;
mod schema;
mod serve;
mod session;
mod solver;
mod status;
mod warm;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Args, Parser, Subcommand};
use webprobe_report::{
    Code, Emitter, Event, Exit, Format, HELP_AND_VERSION, Level, Limitation, NoteKind, Refusal,
    RunTree, SecretVault, Value, VerdictRecord,
};

use crate::interrupt::{Run, Shared};

pub use crate::progress::{ProgressRouter, Unmapped, progress_event, queue_outcome};

// The panic boundary below needs unwinding; an abort build would leave
// staged files and exit outside the exit table.
#[cfg(panic = "abort")]
compile_error!("webprobe must be built with panic = \"unwind\"");

/// The environment default below `--level`: it changes only which
/// events print, never the verdict. The one environment input that
/// changes what a run does is the solving step's key (`solver`).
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
    /// boundary, or the session ended on a protocol violation while it
    /// ran (`violation`). The command's result is `interrupted`, not a
    /// session exit; the exit here only marks the class.
    pub(crate) fn session_cancelled(target: &str, violation: bool) -> Self {
        let message = if violation {
            format!("cancelled: the session ended on a protocol violation while `{target}` ran")
        } else {
            format!("cancelled: the client cancelled `{target}`")
        };
        Self {
            exit: Exit::Sigint,
            code: None,
            message,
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

/// What `--version` prints: the presented version, and when the build
/// could name the commit it was made from, that commit as build metadata.
/// Cache keys and the JSON forms use the presented version alone.
pub(crate) const BUILD_VERSION: &str = match option_env!("WEBPROBE_BUILD_VERSION") {
    Some(version) => version,
    None => PRESENTED_VERSION,
};

#[derive(Parser)]
#[command(
    name = "webprobe",
    version = BUILD_VERSION,
    about = "Run a KDL probe document against a leased browser"
)]
struct Cli {
    /// The directory the run tree lives in, an absolute path; applies
    /// to every verb reading or writing runs. Overrides
    /// `WEBPROBE_RUNS_DIR`; the default is `$XDG_STATE_HOME/webprobe/runs`
    #[arg(long, global = true, value_name = "DIR")]
    runs_dir: Option<PathBuf>,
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
    /// Print or write the document schema this build carries: its file
    /// names, version and tree digest, or the files themselves; one
    /// mode is required
    Schema(schema::SchemaArgs),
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
        if version_json_requested() {
            return version_json();
        }
        // A usage error names the verb it was given under, even when the
        // arguments never parse.
        let mut given = std::env::args_os().skip(1);
        // Without the one global flag, which may stand before the verb
        // and between a verb and its own.
        let mut words = std::iter::from_fn(move || {
            loop {
                let word = given.next()?;
                if word == "--runs-dir" {
                    given.next();
                } else if !word.as_encoded_bytes().starts_with(b"--runs-dir=") {
                    return Some(word);
                }
            }
        });
        match words.next() {
            Some(verb) if verb == "run" => interrupt::lock(shared).verb = "run",
            Some(verb) if verb == "prune" => interrupt::lock(shared).verb = "prune",
            Some(verb) if verb == "runs" => {
                interrupt::lock(shared).verb = match words.next() {
                    Some(sub) if sub == "rm" => "runs rm",
                    _ => "runs pin",
                };
            }
            Some(verb) if verb == "doctor" => interrupt::lock(shared).verb = "doctor",
            Some(verb) if verb == "status" => interrupt::lock(shared).verb = "status",
            Some(verb) if verb == "capabilities" => {
                interrupt::lock(shared).verb = "capabilities";
            }
            Some(verb) if verb == "warm" => interrupt::lock(shared).verb = "warm",
            Some(verb) if verb == "schema" => interrupt::lock(shared).verb = "schema",
            Some(verb) if verb == "probe" => interrupt::lock(shared).verb = "probe",
            Some(verb) if verb == "session" => interrupt::lock(shared).verb = "session",
            Some(verb) if verb == "diff" => interrupt::lock(shared).verb = "diff",
            Some(verb) if verb == "browsers" => {
                interrupt::lock(shared).verb = browsers::verb_label(words.next().as_deref());
            }
            _ => {}
        }
        match Cli::try_parse() {
            Ok(cli) => match input::choose_runs_dir(cli.runs_dir).map(|()| cli.command) {
                Err(message) => {
                    decide_usage(shared, &message);
                    eprintln!("webprobe: {message}");
                    Exit::Usage
                }
                Ok(command) => match command {
                    Command::Vet(args) => vet(args, shared),
                    Command::Run(args) => run::run(args, shared),
                    Command::Browsers(args) => browsers::browsers(args, shared),
                    Command::Prune(args) => prune::prune(args, shared),
                    Command::Runs(args) => prune::runs(args, shared),
                    Command::Doctor(args) => doctor::doctor(args, shared),
                    Command::Status(args) => status::status(args, shared),
                    Command::Capabilities(args) => capabilities::capabilities(args, shared),
                    Command::Schema(args) => schema::schema(args),
                    Command::Warm(args) => warm::warm(args, shared),
                    Command::Probe(args) => probe::probe(args, shared),
                    Command::Session(args) => session::session(args, shared),
                    Command::Diff(args) => diff::diff(args, shared),
                    Command::RelmapLibrary => browsers::relmap_library(),
                },
            },
            Err(error) => usage(&error, shared),
        }
    })
}

/// Whether the arguments are exactly `--version --json`, in either
/// order (`-V` for `--version`): the one form that prints the version
/// as an object. Any other mix of the two flags is left to the parser.
fn version_json_requested() -> bool {
    let words: Vec<_> = std::env::args_os().skip(1).collect();
    let [one, two] = words.as_slice() else {
        return false;
    };
    let version = |word: &std::ffi::OsString| word == "--version" || word == "-V";
    (version(one) && two == "--json") || (one == "--json" && version(two))
}

/// `webprobe --version --json`: one object with the version this build
/// presents and the schema it carries, the version a consumer may rely
/// on and the digest of its documents. Fields are only ever added.
fn version_json() -> Exit {
    let object = serde_json::json!({
        "webprobe": PRESENTED_VERSION,
        "schema_version": webprobe_vet::schema::VERSION,
        "schema_digest": webprobe_vet::schema::digest(),
    });
    let mut stdout = std::io::stdout().lock();
    match std::io::Write::write_all(&mut stdout, format!("{object}\n").as_bytes())
        .and_then(|()| std::io::Write::flush(&mut stdout))
    {
        Ok(()) => HELP_AND_VERSION,
        Err(error) => {
            eprintln!("webprobe: --version --json: {error}");
            Exit::Infra
        }
    }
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
        let undecided = run.verdict.is_none();
        let walked = take_walked(&mut run, &mut said);
        let mut verdict = match run.verdict.take() {
            Some(decided) => amended(&decided, "internal panic", None, location),
            None => {
                Failure::infra(format!("internal panic at {location}")).verdict_record(run.verb)
            }
        };
        said.extend(persist(&mut run, &mut verdict));
        if undecided {
            let _ = std::io::Write::flush(&mut std::io::stdout());
            interrupt::print(&mut run, walked, &verdict);
        }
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
    // The parser quotes the word it refuses, and on a command line that
    // binds values it may be one: a secret whose name was left out.
    let binds = std::env::args_os().any(|word| word.to_string_lossy().starts_with("--set"));
    if binds && !requested {
        eprintln!(
            "error: {}; the command line holds --set, so no word of it is repeated: a value is \
             one word, `--set NAME=VALUE`",
            error.kind()
        );
    } else {
        // A closed stdout or stderr leaves nothing to report the failure to.
        let _ = error.print();
    }
    let verb = interrupt::lock(shared).verb;
    if error.kind() == ErrorKind::UnknownArgument
        && matches!(verb, "vet" | "run")
        && let Some(ContextValue::String(file)) = error.get(ContextKind::InvalidArg)
        && file.ends_with(".kdl")
    {
        eprintln!(
            "\nThe document is read from standard input: webprobe {verb} < '{}'",
            file.replace('\'', "'\\''")
        );
    }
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
        Ok(level) => {
            interrupt::lock(shared).output = Some((output.format, level));
            Some((root, level))
        }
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

/// How a stdin document is named in its sites and in the run record.
pub(crate) const STDIN: &str = "<stdin>";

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
    let (mut verdict, events) = match outcome {
        Ok(vetted) => {
            run.walked.clear();
            if let Some(recorder) = run.recorder.as_mut() {
                for event in &vetted.events {
                    // The recorder's terminal discards; only redaction can
                    // fail, and vet binds no secret.
                    let _ = recorder.emit(event.clone());
                }
            }
            (vetted.verdict, vetted.events)
        }
        // The walk ended without a verdict of its own: what it did up
        // to there is said and recorded all the same.
        Err(failure) => {
            said.push(failure.message.clone());
            let verdict = failure.verdict_record(run.verb);
            (verdict, take_walked(&mut run, &mut said))
        }
    };
    if let Some(fault) = run.fault.take() {
        verdict = amended(&verdict, "lease", fault.code, &fault.message);
    }
    let key = run
        .provenance
        .as_ref()
        .and_then(|provenance| provenance.cache_key().map(str::to_owned));
    verdict.set_cache_key(key);
    verdict.set_browser(
        run.provenance
            .as_ref()
            .and_then(input::Provenance::browser_id),
    );
    let meters = run_meters(&run);
    if let (Some(meters), Some(provenance)) = (&meters, run.provenance.as_mut()) {
        provenance.set_meters(meters);
    }
    verdict.set_meters(meters);
    if run.verb == "run"
        && let Some(tree) = &run.tree
    {
        // What `shots/…` is relative to, and what `diff` and `runs pin`
        // take by its last part.
        verdict = verdict.with_line(format!("run: {}", tree.path().display()));
        verdict.set_artifact_dir(tree.path());
    }
    said.extend(persist(&mut run, &mut verdict));
    run.verdict = Some(verdict);
    (events, said)
}

/// The steps of a walk that ended without a verdict of its own, moved to
/// the record. The files it saved are read back first, as at a verdict:
/// one that holds a secret goes, and so does what a step shows of it.
/// Where that fails the steps are not said.
pub(crate) fn take_walked(run: &mut Run, said: &mut Vec<String>) -> Vec<Event> {
    let mut walked = std::mem::take(&mut run.walked);
    let vault = run.secrets.clone();
    if !vault.is_empty()
        && let Some(dir) = run.tree.as_ref().map(|tree| tree.path().join("captures"))
    {
        match exec::read_back(&dir, &vault) {
            Ok(withheld) => {
                for rel in &withheld {
                    for event in &mut walked {
                        if let Event::Step(step) = event {
                            step.withhold(rel);
                        }
                    }
                    if let Some(recorder) = run.recorder.as_mut() {
                        recorder.withhold(rel);
                    }
                }
            }
            Err((path, error)) => {
                said.push(format!("{}: {error}", path.display()));
                walked.clear();
            }
        }
    }
    if let Some(recorder) = run.recorder.as_mut() {
        for event in &walked {
            // The recorder's terminal discards; only redaction can fail.
            let _ = recorder.emit(event.clone());
        }
    }
    walked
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
                if let Ok(bytes) = provenance.bytes(&record) {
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
        let bytes = match provenance.bytes(&record) {
            Ok(bytes) => bytes,
            Err(error) => {
                // The record cannot be sealed: no record file may claim
                // an exit, and the failure is a redaction failure.
                redaction.set(true);
                for name in &RUN_RECORDS[..3] {
                    let _ = tree.remove(name);
                }
                let reason = format!("redaction-failed: {error}");
                // Best effort: a run.json that names the reason, so the
                // run is not taken for an unrecorded one. It is sealed
                // like any record and left alone when it cannot be.
                let minimal = provenance.final_record(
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
                if let Ok(bytes) = provenance.bytes(&minimal) {
                    let _ = tree.write("run.json", &bytes);
                }
                return Err(reason);
            }
        };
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
        // A run holds its run tree's liveness lock for its lifetime, so
        // prune can prove a finished one dead: a vet has no other proof,
        // and a leased run's grant lock is gone with the ledger's
        // directory, which a restart of the host clears.
        let held = input::hold_run_lock(&tree).map_err(|f| observed(&mut run, f))?;
        run.run_lock = Some(held);
        run.provenance = Some(input::Provenance::open(&tree, verb, &run.secrets));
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

    // Invalid UTF-8 has no header to scan and no text to read; it is
    // refused below, where the reader's own code names it.
    let utf8 = std::str::from_utf8(&bytes);
    let (root, source) = input::document_root(root, utf8.unwrap_or_default())?;
    {
        let mut run = interrupt::lock(shared);
        let staged = match run.provenance.as_mut() {
            Some(provenance) => {
                provenance.set_root(&root, source.name());
                write_record(&tree, provenance)
            }
            None => Ok(()),
        };
        staged.map_err(|f| observed(&mut run, f))?;
    }
    let text = match utf8 {
        Ok(text) => text,
        Err(error) => {
            let message = format!("{STDIN} is not valid UTF-8 at byte {}", error.valid_up_to());
            let events = vec![Event::refusal(webprobe_vet::Refusal::new(
                STDIN,
                0,
                0,
                "KDLITH-SRC002",
                message,
            ))];
            let verdict = refused(verb, 1, runid, &interrupt::lock(shared).limits);
            return Ok((Vetted { events, verdict }, None));
        }
    };

    let hooks = Hooks {
        text,
        root: &root,
        providers: providers_flag.as_deref(),
        manifest: RefCell::new(None),
        manifest_failed: std::cell::Cell::new(false),
        failure: RefCell::new(None),
    };
    let request = webprobe_vet::VetRequest::new(text, &hooks, &root, &webprobe_vet::StdFs)
        .with_origin(webprobe_vet::SiteOrigin::file(STDIN))
        .with_params(sets)
        .with_class(class)
        .with_engine(engine.vet())
        .with_policy(webprobe_vet::VetPolicy::ALLOW_ALL)
        .with_budget(&hooks)
        .with_providers(&hooks);
    let report = match webprobe_vet::vet(&request) {
        Ok(report) => report,
        Err(webprobe_vet::Fault::Host) => {
            return Err(hooks.failure.take().unwrap_or_else(|| {
                Failure::infra("vet: a host hook failed without an account".to_owned())
            }));
        }
        Err(webprobe_vet::Fault::Infra(message)) => return Err(Failure::infra(message)),
        Err(fault) => return Err(Failure::infra(format!("vet: {fault:?}"))),
    };
    let Some(webprobe_vet::Accepted {
        plan,
        hosts,
        loop_iterations,
        ..
    }) = report.accepted
    else {
        if report
            .refusals
            .iter()
            .any(|refusal| refusal.code == "secret-literal")
        {
            // The input persists the literal verbatim by design; say
            // so beside the refusals, once per run.
            interrupt::lock(shared)
                .limits
                .push(Limitation::SecretLiteralRefused);
        }
        let events: Vec<Event> = report.refusals.into_iter().map(Event::refusal).collect();
        let count = events.len();
        let verdict = refused(verb, count, runid, &interrupt::lock(shared).limits);
        return Ok((Vetted { events, verdict }, None));
    };
    let manifest = hooks.manifest.take();
    let source = webprobe_vet::class_source_spelling(plan.class_source());
    let class = plan.class().name().to_owned();
    if let Some(provenance) = interrupt::lock(shared).provenance.as_mut() {
        provenance.set_class(&class, source);
        provenance.set_purpose(plan.purpose().spelling());
        provenance.set_loop_iterations(loop_iterations);
        provenance.add_host_files(host_files(&hosts));
    }
    let events = vec![Event::note(NoteKind::Class, format!("{class} ({source})"))];
    let mut verdict = VerdictRecord::new(Exit::Pass)
        .with_reason(format!(
            "accepted: {} check sites, {} imports, wait cap {} ms, {} loop iterations at most",
            plan.check_sites(),
            plan.imports(),
            plan.wait_cap_ms(),
            loop_iterations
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
        class_source: Some(source),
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

/// What the binary answers vet's hooks with: the document's text, held
/// in memory, the lease's budget probe and the provider manifest. A
/// hook that fails keeps its failure here, since vet reports only that
/// one did.
struct Hooks<'a> {
    text: &'a str,
    root: &'a Path,
    providers: Option<&'a Path>,
    /// The manifest the provider check loaded, for the run.
    manifest: RefCell<Option<webprobe_provider::manifest::Manifest>>,
    /// The provider check already refused the run for an unusable
    /// manifest: a command source check adds no second cause.
    manifest_failed: std::cell::Cell<bool>,
    failure: RefCell<Option<Failure>>,
}

impl Hooks<'_> {
    fn fail(&self, failure: Failure) {
        *self.failure.borrow_mut() = Some(failure);
    }
}

impl webprobe_vet::Reader for Hooks<'_> {
    /// Read the stdin document from memory, anchored in the document
    /// root as if it were a file there, so its imports resolve from the
    /// root and never outside it. Nothing is written.
    fn read(&self, _source: &str) -> Option<webprobe_vet::Read> {
        match document::read_text(self.text, STDIN, self.root) {
            Ok(reading) => Some(webprobe_vet::Read {
                reading,
                entry: STDIN.to_owned(),
            }),
            Err(failure) => {
                self.fail(failure);
                None
            }
        }
    }
}

impl webprobe_vet::BudgetSource for Hooks<'_> {
    /// The host's effective budget through the lease's probe. Vet
    /// decides nothing in the ledger, so the probe takes no fence;
    /// `run` re-checks under the fence.
    fn budget(&self) -> Option<webprobe_vet::Budget> {
        match webprobe_lease::probe_host(&webprobe_lease::Source::host()) {
            Ok(probe) => Some(webprobe_vet::Budget {
                memory_bytes: probe.admission.budget.memory_bytes,
                millicores: probe.admission.budget.millicores,
            }),
            Err(error) => {
                self.fail(lease::lease_failure(error));
                None
            }
        }
    }
}

impl webprobe_vet::ProviderCheck for Hooks<'_> {
    fn check(&self, calls: &[(String, webprobe_plan::Site)]) -> Option<Vec<Refusal>> {
        let (refusals, manifest, failed) = vet_providers(calls, &[], self.root, self.providers);
        *self.manifest.borrow_mut() = manifest;
        self.manifest_failed.set(failed);
        Some(refusals)
    }

    fn sources(&self, sources: &[(String, String, webprobe_plan::Site)]) -> Option<Vec<Refusal>> {
        if sources.is_empty() || self.manifest_failed.get() {
            return Some(Vec::new());
        }
        if self.manifest.borrow().is_none() {
            // A document that calls no provider did not load the
            // manifest yet: one that names a command source does.
            let (refusals, manifest, failed) =
                vet_providers(&[], sources, self.root, self.providers);
            *self.manifest.borrow_mut() = manifest;
            self.manifest_failed.set(failed);
            return Some(refusals);
        }
        let stored = self.manifest.borrow();
        let found = webprobe_provider::manifest::discover(self.providers, self.root).is_some();
        Some(undeclared_sources(sources, stored.as_ref(), found))
    }
}

/// The run record's entries for the files the host reads took in: the
/// read's verb and site, each file's path under the root and digest.
pub(crate) fn host_files(hosts: &webprobe_vet::host::HostReads) -> Vec<serde_json::Value> {
    let mut files = Vec::new();
    for read in hosts.reads() {
        for file in &read.files {
            files.push(serde_json::json!({
                "verb": read.verb,
                "site": format!("{}:{}:{}", read.site.path, read.site.line, read.site.column),
                "path": file.path,
                "sha256": file.sha256,
            }));
        }
    }
    files
}

/// The interim run record, written as far as the run got.
pub(crate) fn write_record(tree: &RunTree, provenance: &input::Provenance) -> Result<(), Failure> {
    let bytes = provenance
        .interim_bytes()
        .map_err(|error| Failure::infra(format!("run record: {error}")))?;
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

/// The document's `provider` steps and its `secret` steps that name a
/// command source, placed in the file, against what serves them: the
/// discovered manifest (a one-shot has no session claims). An
/// undeclared name and an unusable manifest are refusals before the
/// lease.
fn vet_providers(
    calls: &[(String, webprobe_plan::Site)],
    sources: &[(String, String, webprobe_plan::Site)],
    root: &Path,
    flag: Option<&Path>,
) -> (
    Vec<Refusal>,
    Option<webprobe_provider::manifest::Manifest>,
    bool,
) {
    use webprobe_provider::manifest::Source;
    let source = webprobe_provider::manifest::discover(flag, root);
    let mut refusals = Vec::new();
    let mut manifest_failed = false;
    let manifest = match &source {
        None => None,
        Some(source) => {
            let explicit = !matches!(source, Source::Root(_));
            if calls.is_empty() && sources.is_empty() && !explicit {
                None
            } else {
                match load_manifest(source, root) {
                    Ok(manifest) => Some(manifest),
                    Err(why) => {
                        manifest_failed = true;
                        refusals.push(Refusal::new(
                            source.path().to_string_lossy(),
                            0,
                            0,
                            webprobe_plan::Code::ProviderManifestInvalid.spelling(),
                            why,
                        ));
                        None
                    }
                }
            }
        }
    };
    // A failed manifest already refused the run; piling undeclared
    // names under it would name a second cause for one fault.
    if manifest_failed {
        return (refusals, None, true);
    }
    let declared: Vec<String> = manifest
        .as_ref()
        .map(webprobe_provider::manifest::Manifest::names)
        .unwrap_or_default();
    for (name, site) in calls {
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
            refusals.push(Refusal::new(
                site.path.clone(),
                site.line,
                site.column,
                webprobe_plan::Code::ProviderUndeclared.spelling(),
                message,
            ));
        }
    }
    refusals.extend(undeclared_sources(
        sources,
        manifest.as_ref(),
        source.is_some(),
    ));
    (refusals, manifest, false)
}

/// The refusals for `secret` steps naming a command source no manifest
/// declares: each names the reference and the source, never anything a
/// source would answer.
fn undeclared_sources(
    sources: &[(String, String, webprobe_plan::Site)],
    manifest: Option<&webprobe_provider::manifest::Manifest>,
    found: bool,
) -> Vec<Refusal> {
    let declared: Vec<String> = manifest
        .map(webprobe_provider::manifest::Manifest::sources)
        .unwrap_or_default();
    sources
        .iter()
        .filter(|(name, _, _)| !declared.iter().any(|declared| declared == name))
        .map(|(name, reference, site)| {
            let message = if found {
                format!(
                    "`secret {reference:?}` names the command source `{name}`, which no manifest \
                     entry declares"
                )
            } else {
                format!(
                    "`secret {reference:?}` names the command source `{name}` and no manifest was \
                     found to declare it: pass --providers, set WEBPROBE_PROVIDERS, or write \
                     webprobe-providers.kdl under the root"
                )
            };
            Refusal::new(
                site.path.clone(),
                site.line,
                site.column,
                webprobe_plan::Code::SecretSourceUndeclared.spelling(),
                message,
            )
        })
        .collect()
}

/// Read and validate one manifest: its document through the generated
/// reader, its declarations against the containment rules. Every
/// failure is one message the refusal carries.
pub(crate) fn load_manifest(
    source: &webprobe_provider::manifest::Source,
    root: &Path,
) -> Result<webprobe_provider::manifest::Manifest, String> {
    let path = source.path();
    let where_ = path.to_string_lossy();
    let read = crate::document::read_manifest(path)
        .map_err(|failure| format!("{where_}: the manifest reader failed: {}", failure.message))?;
    if !read.problems.is_empty() {
        return Err(format!("{where_}: {}", read.problems.join("; ")));
    }
    if read.decls.is_empty() && read.sources.is_empty() {
        return Err(format!(
            "{where_}: the manifest declares neither a provider nor a secret source"
        ));
    }
    webprobe_provider::manifest::validate(source, root, &read.decls, &read.sources)
        .map_err(|problems| format!("{where_}: {}", problems.join("; ")))
}

// Vet refuses a `reserve` below the plan's class defaults; the lease
// reserves its own. They are one figure.
const _: () = assert!(
    webprobe_plan::Class::Light.default_mem_mib() == webprobe_lease::Class::Light.default_mem_mib()
        && webprobe_plan::Class::Full.default_mem_mib()
            == webprobe_lease::Class::Full.default_mem_mib()
        && webprobe_plan::Class::Light.default_millicores()
            == webprobe_lease::Class::Light.default_millicores()
        && webprobe_plan::Class::Full.default_millicores()
            == webprobe_lease::Class::Full.default_millicores(),
    "the plan's class defaults must match the lease's"
);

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
            webprobe_vet::cores::millicores(spelling)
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
