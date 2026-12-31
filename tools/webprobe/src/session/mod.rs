//! The `session` verb: NDJSON commands in, events out, one lease
//! and one browser for the session's life, released on close, end
//! of input, a broken pipe, a signal or a crash.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use clap::Args;
use serde_json::json;
use webprobe_driver::{BrowserDriver as _, CdpPage, LaunchConfig};
use webprobe_kdl::types::GuardMode;
use webprobe_lease::Class;
use webprobe_report::{Code, Event, Exit, Level, RunMeta, RunTree, Value, VerdictRecord};

use crate::browsers::resolve::{self, Overrides};
use crate::interrupt::{self, Shared};
use crate::lease::Sampler;
use crate::run::{LEASE_TIMEOUT_MAX_MS, LeaseStart};
use crate::session::commands::{Abort, Runner, Status, session_exit};
use crate::session::events::Wire;
use crate::session::protocol::{In, LINE_CAP, MS_MAX, Msg};
use crate::{Failure, input};

mod commands;
mod events;
mod lower;
mod protocol;

/// The session's wall-clock default: half an hour.
const TIMEOUT_DEFAULT_MS: u64 = 30 * 60 * 1000;

/// The protocol a host matches before it sends `init`: the wire's
/// name and major version. A host that speaks another refuses the
/// session at `hello`.
pub(crate) const PROTOCOL: &str = "webprobe-session/1";

/// What this build's wire offers, for a host to check at `hello`.
/// `net.counters` names the build's counter; whether the launched
/// engine declares it is `ready.browser.net_counters`.
const CAPABILITIES: [&str; 15] = [
    "kdl",
    "ops",
    "providers.callback",
    "meters",
    "captures.artifacts",
    "reset",
    "purpose.extract",
    "net.counters",
    "cancel.queued",
    "deadline",
    "idle_timeout",
    "cookies.inline",
    "run.output",
    "run.headers",
    "run.reset",
];

/// How long the command loop waits on the reader between checks of the
/// deadline and the wire.
const POLL: Duration = Duration::from_millis(200);

#[derive(Args)]
pub(crate) struct SessionArgs {
    /// How long to wait in the queue for a lease: a positive whole
    /// number with a unit, `ms`, `s` or `m`
    #[arg(long, value_name = "DURATION", value_parser = timeout_of, default_value = "10m")]
    lease_timeout: u64,
    /// Launch this chromium for `class full` instead of the managed
    /// install; an absolute path, never inside a shared browser cache.
    /// Defaults to `WEBPROBE_BROWSER_PATH`
    #[arg(long, value_name = "PATH")]
    browser_path: Option<PathBuf>,
    /// Launch this lightpanda for `class light` instead of the managed
    /// install; an absolute path. Defaults to `WEBPROBE_LIGHT_BINARY`
    #[arg(long, value_name = "PATH")]
    light_binary: Option<PathBuf>,
    /// Which chromium build `class full` runs: `full` (the default) or
    /// `headless-shell`, never chosen automatically. Default
    /// `WEBPROBE_VARIANT`
    #[arg(long, value_name = "VARIANT", value_parser = crate::browsers::variant_of)]
    variant: Option<crate::browsers::Variant>,
    /// Work in the chromium already running at this loopback debugging
    /// address, for example `127.0.0.1:9222`, instead of starting one:
    /// in tabs of its own, with that browser's sign-ins, closing only
    /// what it opened. Never a hostname, never a default, and only with
    /// `WEBPROBE_ALLOW_ATTACH=1` in the environment
    #[arg(long, value_name = "ADDRESS:PORT", value_parser = crate::attach::endpoint_of)]
    attach: Option<webprobe_driver::attach::Endpoint>,
    #[command(flatten)]
    solver: crate::solver::SolverArgs,
}

/// One lease-timeout spelling in milliseconds.
fn timeout_of(word: &str) -> Result<u64, String> {
    let split = word
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(word.len());
    let (digits, unit) = word.split_at(split);
    let scale = match unit {
        "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        _ => {
            return Err(format!(
                "invalid value `{word}`: expected a number and ms, s or m"
            ));
        }
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .filter(|ms| (1..=LEASE_TIMEOUT_MAX_MS).contains(ms))
        .ok_or_else(|| format!("invalid value `{word}`: expected more than zero and at most 24h"))
}

/// Run one session. The wire's `hello` precedes any read of stdin; the
/// first command must be `init`; the loop ends on `close`, end of
/// input, a violation or the deadline, each of which releases the
/// grant and exits by the session's own table.
pub(crate) fn session(args: SessionArgs, shared: &Shared) -> Exit {
    // Judged before `hello`: a command line that may not attach opens
    // no wire.
    if args.attach.is_some()
        && let Err(message) = crate::attach::beside(&[
            ("--browser-path", args.browser_path.is_some()),
            ("--light-binary", args.light_binary.is_some()),
            ("--variant", args.variant.is_some()),
        ])
        .and_then(|()| crate::attach::permitted())
    {
        crate::decide_usage(shared, &message);
        eprintln!("webprobe: {message}");
        return Exit::Usage;
    }
    let started = Instant::now();
    let mut wire = Wire::new();
    let vault = interrupt::lock(shared).secrets.clone();
    // hello, before stdin is read.
    let _ = wire.event(
        "hello",
        None,
        json!({
            "protocol": PROTOCOL,
            "versions": [1],
            "webprobe": env!("CARGO_PKG_VERSION"),
            "schema": schema_digest(),
            "schema_version": webprobe_vet::schema::VERSION,
            "capabilities": CAPABILITIES,
            "max_inline_capture_bytes": webprobe_report::INLINE_CAPTURE_MAX_BYTES,
            "max_line_bytes": LINE_CAP,
            "max_document_bytes": webprobe_plan::policy::INPUT_MAX_BYTES,
            "max_session_ms": MS_MAX,
            "default_session_ms": TIMEOUT_DEFAULT_MS,
        }),
        &vault,
    );
    // The reader runs for the session's life; commands are serial, so
    // lines queue behind the running command.
    let (send, recv) = std::sync::mpsc::channel::<Msg>();
    let watched = std::sync::Arc::clone(shared);
    let reader = thread::Builder::new()
        .name("webprobe-session".to_owned())
        .spawn(move || protocol::read(&watched, send))
        .map_err(|error| Failure::infra(format!("session: the reader: {error}")));
    if let Err(failure) = reader {
        eprintln!("webprobe: {}", failure.message);
        return decide(shared, Exit::Infra, &failure.message, None, None);
    }
    // The first line must be init.
    let init = match recv.recv() {
        Ok(Msg::Command(command)) => match *command {
            In::Init {
                id,
                version,
                class,
                reserve,
                root,
                label,
                purpose,
                providers,
                level,
                timeout_ms,
                idle_timeout_ms,
                ignore_https_errors,
                guards,
                serve,
                capture_storage,
            } => Init {
                id,
                version,
                class,
                reserve,
                root,
                label,
                purpose,
                providers,
                level,
                timeout_ms,
                idle_timeout_ms,
                ignore_https_errors,
                guards,
                serve,
                capture_storage,
            },
            other => {
                let reason = format!(
                    "the first command is {}, not init",
                    kind_of(&Msg::Command(Box::new(other)))
                );
                return protocol_end(shared, &mut wire, &reason, 1);
            }
        },
        Ok(Msg::Eof) => return protocol_end(shared, &mut wire, "end of input before init", 0),
        Ok(Msg::Answered) => {
            return protocol_end(
                shared,
                &mut wire,
                "a provide answer arrived before init, naming no call",
                0,
            );
        }
        Ok(Msg::Violation { reason, line }) => {
            return protocol_end(shared, &mut wire, &reason, line);
        }
        Ok(Msg::Overflow { line }) => {
            // A line past the cap is `input-too-large`: infra, never
            // truncation and never a plain usage error.
            let vault = interrupt::lock(shared).secrets.clone();
            let _ = wire.event(
                "protocol-error",
                None,
                json!({
                    "reason": "input-too-large: a line exceeded the cap",
                    "line": line,
                    "code": "input-too-large"
                }),
                &vault,
            );
            return decide(
                shared,
                Exit::Infra,
                "input-too-large: a line exceeded the cap",
                None,
                None,
            );
        }
        Err(_) => {
            return protocol_end(
                shared,
                &mut wire,
                "the session's reader ended before init",
                0,
            );
        }
    };
    run_session(shared, &mut wire, init, args, recv, started)
}

/// One `init`, its framing checked by the reader.
struct Init {
    id: String,
    version: u64,
    class: Option<String>,
    reserve: Option<(Option<u64>, Option<u64>)>,
    root: Option<String>,
    label: Option<String>,
    /// What the session is for: `check` unless `init` says `extract`.
    purpose: webprobe_report::Purpose,
    /// Where a saveable capture lands, for every command.
    capture_storage: webprobe_plan::CaptureStorage,
    providers: Vec<String>,
    level: Option<String>,
    timeout_ms: Option<u64>,
    /// How long the session waits for a command between commands
    /// before it ends itself and releases the lease; `None` waits for
    /// the session's own deadline.
    idle_timeout_ms: Option<u64>,
    /// The certificate stance of the session's default context, and so
    /// of its one browser process: every later context must match it.
    ignore_https_errors: bool,
    /// The background tripwires every segment runs under, as a run's
    /// header `guard` sets them for its whole walk.
    guards: webprobe_plan::Guards,
    /// The static roots the session serves for its life, name to dir,
    /// resolved under the root once it is known.
    serve: Vec<(String, String)>,
}

/// The session past `init`: validate the rest, take the lease, launch
/// the browser once, then serve commands until one of the ends.
fn run_session(
    shared: &Shared,
    wire: &mut Wire,
    init: Init,
    args: SessionArgs,
    recv: Receiver<Msg>,
    started: Instant,
) -> Exit {
    let vault = interrupt::lock(shared).secrets.clone();
    if init.version != 1 {
        let reason = format!("init version {} is not among [1]", init.version);
        return protocol_end(shared, wire, &reason, 1);
    }
    let lease_class = match init.class.as_deref() {
        None | Some("full") => Class::Full,
        Some("light") => Class::Light,
        Some(other) => {
            let reason = format!("init class {other:?} is neither light nor full");
            return protocol_end(shared, wire, &reason, 1);
        }
    };
    let level = match init.level.as_deref() {
        None => Level::DEFAULT,
        Some(word) => match Level::from_spelling(word) {
            Some(level) => level,
            None => {
                let reason = format!("init level {word:?} is none of quiet, steps, trace, debug");
                return protocol_end(shared, wire, &reason, 1);
            }
        },
    };
    let root = match &init.root {
        Some(spelled) => match std::path::Path::new(spelled).canonicalize() {
            Ok(root) if root.is_dir() => root,
            _ => {
                let reason = format!("init root {spelled:?} does not name a directory");
                return protocol_end(shared, wire, &reason, 1);
            }
        },
        None => match std::env::current_dir() {
            Ok(cwd) => cwd,
            Err(error) => {
                let reason = format!("session: the working directory: {error}");
                eprintln!("webprobe: {reason}");
                return decide(shared, Exit::Infra, &reason, None, None);
            }
        },
    };
    // The serve dirs, resolved under the canonical root with the same
    // refusal a run's header `serve` meets at vet.
    let mut serve_dirs = Vec::new();
    for (name, dir) in &init.serve {
        // The name is written into each segment's probe header.
        if !webprobe_plan::is_name(name) {
            return refused(shared, wire, &init.id, &no_name("init serve", name));
        }
        let real = root
            .join(dir)
            .canonicalize()
            .ok()
            .filter(|real| real.is_dir() && real.starts_with(&root));
        match real {
            Some(real) => serve_dirs.push((name.clone(), real)),
            None => {
                return refused(
                    shared,
                    wire,
                    &init.id,
                    &format!(
                        "`serve {dir}` does not resolve to a directory under the document root {}",
                        root.display()
                    ),
                );
            }
        }
    }
    // The reservation: raise-only, within the budget.
    let declared = match init.reserve {
        None => webprobe_lease::Declared::default(),
        Some((memory_mib, cores)) => {
            let budget = match webprobe_lease::probe_host(&webprobe_lease::Source::host()) {
                Ok(probe) => probe.admission.budget,
                Err(error) => {
                    let failure = crate::lease::lease_failure(error);
                    eprintln!("webprobe: {}", failure.message);
                    return decide(shared, Exit::Infra, &failure.message, None, None);
                }
            };
            let millicores = cores.map(|cores| cores.saturating_mul(1000));
            if let Some(memory) = memory_mib
                && (memory < lease_class.default_mem_mib()
                    || u128::from(memory) << 20 > u128::from(budget.memory_bytes))
            {
                return refused(
                    shared,
                    wire,
                    &init.id,
                    "init reserve memory_mib is below the class default or above the budget",
                );
            }
            if let Some(cores) = millicores
                && (cores < lease_class.default_millicores() || cores > budget.millicores)
            {
                return refused(
                    shared,
                    wire,
                    &init.id,
                    "init reserve cores is below the class default or above the budget",
                );
            }
            webprobe_lease::Declared {
                mem_mib: memory_mib,
                millicores,
            }
        }
    };
    // A failing CSP guard claims what the light class cannot observe:
    // refused at init, as a run's header `guard` is refused at vet.
    if matches!(lease_class, Class::Light)
        && matches!(init.guards.csp_violation, GuardMode::Fail)
        && !matches!(
            webprobe_driver::LIGHT.support(webprobe_plan::Capability::CspEvents),
            webprobe_plan::Support::Yes
        )
    {
        return refused(
            shared,
            wire,
            &init.id,
            "init guard csp_violation fail needs csp-events, which the light class does not have",
        );
    }
    if args.attach.is_some() {
        if matches!(lease_class, Class::Light) {
            return refused(
                shared,
                wire,
                &init.id,
                "--attach works in a running chromium, and init asks for class light",
            );
        }
        if init.ignore_https_errors {
            return refused(
                shared,
                wire,
                &init.id,
                "init ignore_https_errors is refused under --attach: the browser's own \
                 certificate checks stand",
            );
        }
    }
    let timeout_ms = init.timeout_ms.unwrap_or(TIMEOUT_DEFAULT_MS);

    // The run tree the session's records live in.
    let id = match input::mint_id("session") {
        Ok(id) => id,
        Err(failure) => return infra(shared, &failure),
    };
    let tree = match input::create_tree(&id) {
        Ok(tree) => tree,
        Err(failure) => return infra(shared, &failure),
    };
    match input::hold_run_lock(&tree) {
        Ok(held) => interrupt::lock(shared).run_lock = Some(held),
        Err(failure) => return infra(shared, &failure),
    }
    // The wire's transcript starts with the lines already written.
    if let Err(error) = wire.attach(tree.path().join("session").join("wire.ndjson")) {
        return infra(
            shared,
            &Failure::coded(
                Code::PersistenceFailed,
                format!("session/wire.ndjson: {error}"),
            ),
        );
    }
    {
        let mut run = interrupt::lock(shared);
        run.tree = Some(tree.clone());
        run.provenance = Some(input::Provenance::open(&tree, "session", &run.secrets));
        let secrets = run.secrets.clone();
        run.recorder = Some(interrupt::recorder(&secrets));
        if let Some(provenance) = run.provenance.as_mut() {
            provenance.set_class(lease_class.spelling(), "session");
            provenance.set_purpose(init.purpose.spelling());
        }
        if let (Some(provenance), Some(held)) = (run.provenance.as_ref(), run.tree.as_ref()) {
            if let Err(failure) = crate::write_record(held, provenance) {
                return infra(shared, &failure);
            }
        }
    }
    // Resolve the class's binary before the queue, like a run.
    let variant = match variant_or_usage(args.variant) {
        Ok(variant) => variant,
        Err(reason) => {
            crate::decide_usage(shared, &reason);
            eprintln!("webprobe: {reason}");
            return Exit::Usage;
        }
    };
    // The key, read once and bound as a secret of the
    // session, as a run reads it.
    let key = match args.solver.key(shared) {
        Ok(key) => key,
        Err(reason) => {
            crate::decide_usage(shared, &reason);
            eprintln!("webprobe: {reason}");
            return Exit::Usage;
        }
    };
    let solver = args.solver.step(key).filter(|_| args.attach.is_none());
    let overrides = Overrides {
        browser_path: args.browser_path,
        light_binary: args.light_binary,
        variant,
        engine: crate::browsers::Engine::Chromium,
    };
    // The managed install's in-use lock, or a served build's hold,
    // outlives the grant: it drops only after the deciding release
    // below, when this function returns.
    let (resolved, _inuse) = if args.attach.is_some() {
        (resolve::Resolved::attached(), None)
    } else {
        match crate::browsers::resolve_installing(lease_class, &overrides, shared) {
            Ok(resolved) => resolved,
            Err(failure) => return infra(shared, &failure),
        }
    };
    if let Err(failure) = crate::run::record(shared, |provenance| {
        provenance.set_browser(resolved.record());
    }) {
        return infra(shared, &failure);
    }
    // The lease: the queue and lease events ride the wire.
    let start = LeaseStart {
        class: lease_class,
        declared,
        // A learn key needs a digest-shaped digest; the session has no
        // one document, so its key covers its label and its tree.
        digest: input::sha256(
            format!(
                "session\0{}\0{}",
                tree.id(),
                init.label.as_deref().unwrap_or("")
            )
            .as_bytes(),
        ),
        tree: tree.clone(),
        verb: "session",
        purpose: init.label.clone().unwrap_or_else(|| tree.id().to_owned()),
    };
    {
        let mut drain = |events: Vec<Event>| {
            // The recorder already holds these: lease recording emits to
            // both the tree and the pending list this drains.
            for event in events {
                wire.note(&event, &vault);
            }
        };
        if let Err(failure) = crate::run::leased(&start, args.lease_timeout, shared, &mut drain) {
            return infra(shared, &failure);
        }
    }
    // The serves, placed under the grant before the browser launches —
    // the order a run's serves take — so none outlives the grant.
    let serves = match start_serves(shared, &serve_dirs) {
        Ok(serves) => serves,
        Err(failure) => return infra(shared, &failure),
    };
    // The browser, launched once for the session's life.
    let launched = match args.attach {
        Some(endpoint) => attach(endpoint, shared),
        None => launch(&resolved, &tree, shared, solver.as_ref()),
    };
    let (mut page, sampler) = match launched {
        Ok(launched) => launched,
        Err(failure) => return infra(shared, &failure),
    };
    // An init stance opens the default context now, so it freezes the
    // process stance before any segment: a bare segment's page runs
    // under it, and a context asking otherwise is refused.
    if init.ignore_https_errors {
        page.set_context_policy(webprobe_driver::ContextPolicy {
            ignore_https_errors: true,
            service_workers: None,
            identity: None,
        });
        if let Err(error) = page.open_named_context(None) {
            let failure = Failure::infra(format!("session: the default context: {error}"));
            let _ = page.into_driver().close();
            clear_staged(shared);
            let _ = sampler.and_then(Sampler::stop);
            return infra(shared, &failure);
        }
    }
    // ready: the grant is held and the browser is up.
    let grant = {
        let run = interrupt::lock(shared);
        match &run.lease {
            crate::lease::Slot::Granted(holding) => json!({
                "id": holding.grant.id().to_string(),
                "class": lease_class.spelling(),
                "reservation": {
                    "memory_mib": holding.grant.record().reservation_mem_mib,
                    "millicores": holding.grant.record().reservation_millicores,
                },
            }),
            _ => json!(null),
        }
    };
    // The launch scope, `G..ready`; the next scope starts here.
    let (launch_reading, launch_meters) = {
        let run = interrupt::lock(shared);
        let reading = crate::meters::live_reading(&run, page.net_counts());
        let meters = reading.as_ref().map(|now| {
            crate::meters::between(
                &run,
                &crate::meters::Reading::start(),
                now,
                crate::meters::live_peak(&run),
                (run.queued_ms, run.meters.queue_bypassed),
                None,
            )
        });
        (reading, meters)
    };
    // The browser the session launched, as resolved and as it
    // answered, and the reservation the grant holds with its origin.
    let browser = {
        let pin = resolved.pin();
        let identity = page.identity();
        json!({
            "class": lease_class.spelling(),
            "engine": pin.map_or(
                match lease_class {
                    Class::Full => "chromium",
                    Class::Light => "lightpanda",
                },
                |(engine, _, _)| engine,
            ),
            "version": pin.map_or(identity.version.as_str(), |(_, version, _)| version),
            "variant": pin.and_then(|(_, _, variant)| variant),
            "source": resolved.source.spelling(),
            "verified": identity.verified,
            "net_counters": page.net_counts().is_some(),
        })
    };
    let reservation =
        interrupt::lock(shared)
            .meters
            .reservation
            .map_or(json!(null), |reservation| {
                json!({
                    "mem_mib": reservation.mem_mib,
                    "millicores": reservation.millicores,
                    "origin": reservation.origin.spelling(),
                    "cpu_origin": reservation.cpu_origin.spelling(),
                })
            });
    let mut ready = json!({
        "grant": grant,
        "browser": browser,
        "reservation": reservation,
        "timeout_ms": timeout_ms,
        "idle_timeout_ms": init.idle_timeout_ms,
        "artifacts": tree.path().to_string_lossy(),
        "run_dir": tree.path().to_string_lossy(),
    });
    if let Some(meters) = &launch_meters
        && let Ok(value) = serde_json::from_str(&webprobe_report::meters_object(meters))
    {
        ready["meters"] = value;
    }
    let _ = wire.event("ready", Some(&init.id), ready, &vault);
    // The deadline watchdog: it only flags; the interpreter and the
    // loop read the flag.
    {
        let watched = std::sync::Arc::clone(shared);
        let _ = thread::Builder::new()
            .name("webprobe-deadline".to_owned())
            .spawn(move || {
                thread::sleep(Duration::from_millis(timeout_ms));
                let mut run = interrupt::lock(&watched);
                run.session_deadline = true;
                run.cancel.trip(webprobe_driver::CancelState::Deadline);
            });
    }
    // The command loop.
    let (class_word, plan_class) = match lease_class {
        Class::Light => ("light", webprobe_plan::Class::Light),
        Class::Full => ("full", webprobe_plan::Class::Full),
    };
    let queued_ms = interrupt::lock(shared).queued_ms;
    let digest_of_init = init_digest(&init, lease_class);
    let mut runner = Runner {
        shared,
        wire,
        tree: tree.clone(),
        root,
        class_word,
        plan_class,
        browser: resolved.path.clone(),
        level,
        page: Some(page),
        table: lower::table(),
        scope: crate::exec::SessionScope::new(),
        guards: init.guards,
        ordinal: 0,
        records: Vec::new(),
        report: {
            let mut report = webprobe_report::Run::new();
            report.set_purpose(init.purpose);
            report
        },
        events: Vec::new(),
        checks_executed: 0,
        purpose: init.purpose,
        capture_storage: init.capture_storage,
        solver,
        capture_manifest: Vec::new(),
        command_captures: Vec::new(),
        captures_executed: 0,
        claims: init.providers,
        manifest: None,
        manifest_tried: false,
        subprocess: None,
        provider_seq: 0,
        vault_mark: 0,
        scrub_failed: false,
        meter_cursor: None,
        command_started: None,
        command_wall_ms: 0,
        cache_browser: resolved.pin().map(|(engine, version, variant)| {
            (
                lease_class.spelling().to_owned(),
                engine.to_owned(),
                version.to_owned(),
                variant.map(str::to_owned),
            )
        }),
        browser_overridden: matches!(
            resolved.source,
            resolve::Source::Override | resolve::Source::Attached
        ),
        attached: args.attach.is_some(),
        served: !serves.is_empty(),
        init_digest: digest_of_init,
        clean: true,
        command_secret: false,
        command_sets: Vec::new(),
        command_key: None,
        command_output: None,
        command_headers: Vec::new(),
        command_reset: false,
        wrapped: webprobe_plan::Wrapped::default(),
        segment: String::new(),
        hosts: None,
        is_run: false,
        deadline_ms: None,
        cancelled: std::collections::HashSet::new(),
        ignore_https_errors: init.ignore_https_errors,
        serve_bindings: serves
            .iter()
            .map(|handle| (handle.name.clone(), handle.origin.clone()))
            .collect(),
    };
    // Each serve's origin is a persisted session name: a segment
    // reaches it as `${name}`, and `vars` reads it back.
    runner.meter_cursor = launch_reading;
    for (name, origin) in runner.serve_bindings.clone() {
        runner.scope.bind(&name, &origin, false);
    }
    let mut abort = Abort::None;
    // How the session ended, as the summary names it.
    let mut end = "close";
    // When the last command ended (or `ready`): the idle clock.
    let mut idle_since = Instant::now();
    loop {
        if interrupt::arrived() {
            // The watcher records and ends the process; this thread
            // leaves it to.
            interrupt::yield_to_watcher();
        }
        if runner.wire.broken().is_some() {
            if runner.wire.redaction_failed() {
                abort = Abort::Redaction;
                end = "infra";
            } else {
                abort = Abort::BrokenPipe;
                end = "broken-pipe";
            }
            break;
        }
        if interrupt::lock(shared).session_deadline {
            abort = Abort::Deadline;
            end = "session-timeout";
            break;
        }
        match recv.recv_timeout(POLL) {
            Ok(Msg::Command(command)) => {
                // A command the client cancelled while it queued is
                // answered without running.
                if let Some(id) = queued_id(&command)
                    && let Some(status) = runner.take_precancelled(id)
                {
                    idle_since = Instant::now();
                    if status == Status::Infra {
                        end = "infra";
                        break;
                    }
                    continue;
                }
                let status = match *command {
                    In::Init { .. } => {
                        abort = Abort::Protocol("init arrives twice".to_owned(), 0);
                        end = "protocol-error";
                        break;
                    }
                    In::Run { id, run } => runner.run(&id, &run),
                    In::Op {
                        id,
                        op,
                        args,
                        children,
                        deadline_ms,
                    } => runner.op(&id, &op, &args, &children, deadline_ms),
                    In::Vars { id, names } => runner.vars(&id, &names),
                    In::Reset { id, keep_jar } => runner.reset(&id, keep_jar),
                    In::Cancel { id, target } => runner.cancel_ack(&id, &target),
                    In::Close => break,
                };
                // The idle clock starts again when the command ends.
                idle_since = Instant::now();
                if status == Status::Infra {
                    // Session-fatal: the summary and release still run,
                    // and the records carry the infra.
                    end = "infra";
                    break;
                }
            }
            Ok(Msg::Eof) => {
                abort = Abort::SignalLike;
                end = "end-of-input";
                break;
            }
            Ok(Msg::Answered) => continue,
            Err(RecvTimeoutError::Timeout)
                if init
                    .idle_timeout_ms
                    .is_some_and(|ms| idle_since.elapsed() >= Duration::from_millis(ms)) =>
            {
                abort = Abort::Idle;
                end = "idle-timeout";
                break;
            }
            Ok(Msg::Violation { reason, line }) => {
                abort = Abort::Protocol(reason, line);
                end = "protocol-error";
                break;
            }
            Ok(Msg::Overflow { line }) => {
                abort = Abort::InputTooLarge(line);
                end = "input-too-large";
                break;
            }
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => {
                // The reader ended without a word: treat its silence
                // as end of input, never as a free continuation.
                abort = Abort::SignalLike;
                end = "end-of-input";
                break;
            }
        }
    }
    finish(runner, abort, end, serves, sampler, queued_ms, started)
}

/// One session end: emit what the end owes (a protocol error when the
/// channel desynchronised), the summary, the teardown, the release and
/// the records, and return the session's exit.
fn finish(
    mut runner: Runner<'_>,
    abort: Abort,
    end: &str,
    serves: Vec<webprobe_ext::serve::Handle>,
    sampler: Result<Sampler, Failure>,
    queued_ms: u64,
    started: Instant,
) -> Exit {
    // One that lost its browser, or its time, has no page to wait for.
    if matches!(end, "close" | "end-of-input" | "idle-timeout") {
        runner.leave_pages();
    }
    runner.late_guards();
    let shared = runner.shared;
    let class_word = runner.class_word;
    let vault = interrupt::lock(shared).secrets.clone();
    if let Abort::Protocol(reason, line) = &abort {
        let _ = runner.wire.event(
            "protocol-error",
            None,
            json!({ "reason": reason, "line": line }),
            &vault,
        );
    }
    if let Abort::InputTooLarge(line) = &abort {
        let _ = runner.wire.event(
            "protocol-error",
            None,
            json!({
                "reason": "input-too-large: a line exceeded the cap",
                "line": line,
                "code": "input-too-large"
            }),
            &vault,
        );
    }
    // The providers stop before the browser tears down: each process's
    // stdin closes and its captured stderr passes the scrubber while
    // the run tree still stands to hold the redacted log.
    runner.end_providers();
    let captured = runner.captures_executed;
    let _ = crate::run::record(shared, |provenance| {
        provenance.set_captures_executed(captured)
    });
    // The browser tears down whole, while the grant is still held.
    // The teardown's report rides the run tree, like a run's does.
    let net_final = runner.page.as_ref().and_then(CdpPage::net_counts);
    if let Some(page) = runner.page.take() {
        let _ = page.into_driver().close();
    }
    // The session's closing reading: the browser is reaped, the grant
    // not yet released. Its summary and its `run.json` both read it.
    {
        let mut run = interrupt::lock(shared);
        if let Some(reading) = crate::meters::live_reading(&run, net_final) {
            let peak = crate::meters::live_peak(&run);
            run.meters.session_end = Some(crate::meters::SessionEnd {
                reading,
                peak,
                command_wall_ms: runner.command_wall_ms,
            });
        }
    }
    clear_staged(shared);
    // The serves stop after the browser tears down and before the
    // release; a stop failure when the session otherwise passed is the
    // failure that names it, as a run's is.
    let serve_stop = crate::launch::stop_placed(serves);
    let stopped = sampler.and_then(Sampler::stop);
    // A browser killed for its memory shows first as a lost connection:
    // the last round names what ended it.
    if runner
        .records
        .iter()
        .any(|record| record.reason.contains("backend-crashed"))
    {
        crate::lease::sample(&mut interrupt::lock(shared));
    }
    // The session's exit over every command and the end condition.
    let (exit, reason, code) = session_exit(
        &runner.records,
        runner.checks_executed,
        runner.purpose,
        runner.captures_executed,
        &abort,
    );
    let mut meta = RunMeta::session(
        runner.tree.id().to_owned(),
        Some(class_word.to_owned()),
        Some("session".to_owned()),
        started.elapsed().as_millis() as u64,
        queued_ms,
        Some(webprobe_report::QueueOutcome::Granted),
        Some(runner.tree.path().to_path_buf()),
    );
    meta.browser = interrupt::lock(shared)
        .provenance
        .as_ref()
        .and_then(input::Provenance::browser_id);
    let whole = crate::meters::of_run(&interrupt::lock(shared));
    // The transcript stays in the run tree as the session's wire record:
    // read back against the final vault before it is trusted. A
    // transcript or summary that cannot be trusted ends the session as
    // infrastructure, never as stderr alone, and the summary still says
    // so.
    let amend = |(exit, reason, code): (Exit, String, Option<Code>), why: String| {
        eprintln!("webprobe: {why}");
        let named = if why.starts_with("persistence-failed") {
            Code::PersistenceFailed
        } else {
            Code::RedactionFailed
        };
        let worse = crate::worse(exit, Exit::Infra);
        if worse == exit {
            (exit, format!("{reason}; also {why}"), code)
        } else {
            (worse, why, Some(named))
        }
    };
    let mut ended = (exit, reason, code);
    // Every persisted command document is read back against the final
    // vault, as the transcript is: a secret bound after a document was
    // written leaves no copy in it.
    if let Err(why) = runner.scrub_documents() {
        ended = amend(ended, why);
    }
    let sealed = runner
        .wire
        .seal(&vault)
        .err()
        .or_else(|| runner.wire.take_failure());
    if let Some(why) = sealed {
        ended = amend(ended, why);
    }
    match runner.summary_body(ended.0, &ended.1, meta, whole) {
        Ok(mut body) => {
            body["end"] = json!(end);
            let _ = runner.wire.event("summary", None, body, &vault);
        }
        Err(why) => ended = amend(ended, why),
    }
    let (exit, reason, code) = ended;
    let exit = match stopped {
        Ok(()) => exit,
        Err(failure) => {
            eprintln!("webprobe: {}", failure.message);
            // A failed teardown is infrastructure: it outranks every
            // lower exit by the table's own order.
            if exit.rank() > Exit::Infra.rank() {
                Exit::Infra
            } else {
                exit
            }
        }
    };
    let exit = match serve_stop {
        None => exit,
        Some(failure) => {
            eprintln!("webprobe: {}", failure.message);
            if exit == Exit::Pass {
                Exit::Infra
            } else {
                exit
            }
        }
    };
    decide(shared, exit, &reason, Some(&mut runner), code)
}

/// Place and gate every init `serve` under the held grant, before the
/// browser launches, and record what the serves hold in the run tree.
/// A failure stops what was placed.
fn start_serves(
    shared: &Shared,
    dirs: &[(String, std::path::PathBuf)],
) -> Result<Vec<webprobe_ext::serve::Handle>, Failure> {
    if dirs.is_empty() {
        return Ok(Vec::new());
    }
    let exe = std::env::current_exe()
        .map_err(|error| Failure::infra(format!("session: the serve binary: {error}")))?;
    let mut placed = Vec::new();
    for (name, dir) in dirs {
        let spec = webprobe_ext::serve::Spec {
            dir: dir.clone(),
            command: None,
            health: None,
            name: name.clone(),
            csp: None,
        };
        // The spawn runs under the run lock, like the browser's; the
        // readiness gate runs outside it.
        let pending = {
            let run = interrupt::lock(shared);
            let crate::lease::Slot::Granted(holding) = &run.lease else {
                return Err(crate::launch::without_grant());
            };
            webprobe_ext::serve::place(&holding.grant, &exe, &spec)
        };
        let pending = match pending {
            Ok(pending) => pending,
            Err(error) => {
                let failure = crate::launch::serve_failure(error);
                stop_placed(placed);
                return Err(failure);
            }
        };
        match pending.ready(crate::launch::SERVE_READINESS) {
            Ok(handle) => placed.push(handle),
            Err(error) => {
                let failure = crate::launch::serve_failure(error);
                stop_placed(placed);
                return Err(failure);
            }
        }
    }
    let records: Vec<serde_json::Value> = placed
        .iter()
        .map(|handle| {
            json!({
                "dir": handle.dir.to_string_lossy(),
                "origin": handle.origin,
                "port": handle.port,
                "pid": handle.pid,
                "cgroup": handle.cgroup,
            })
        })
        .collect();
    if let Err(failure) = crate::run::record(shared, |provenance| {
        provenance.set_serves(records);
    }) {
        stop_placed(placed);
        return Err(failure);
    }
    Ok(placed)
}

/// Stop serves placed so far, on a failed way out: the placement
/// failure still names itself; a stop failure after it is reported on
/// stderr.
fn stop_placed(placed: Vec<webprobe_ext::serve::Handle>) {
    if let Some(failure) = crate::launch::stop_placed(placed) {
        eprintln!("webprobe: {}", failure.message);
    }
}

/// Launch the session's browser once: one private home and profile,
/// under the held grant, proven over CDP. `step` is the solving step
/// the session's commands give the browser, `None` when automation is
/// declared; how the browser presents automation follows from it by
/// the solver crate's one predicate, as a run's does.
fn launch(
    resolved: &resolve::Resolved,
    tree: &RunTree,
    shared: &Shared,
    step: Option<&webprobe_driver::SolverLaunch>,
) -> Result<(CdpPage, Result<Sampler, Failure>), Failure> {
    let root = crate::launch::profile_root(tree.id(), shared)?;
    let cfg = LaunchConfig {
        binary: &resolved.path,
        class: resolved.class,
        home: &root.join("home"),
        user_data_dir: &root.join("profile"),
        extension: None,
        version: resolved.version(),
        mounts: &[],
        host_map: &[],
        tls: None,
        proxy: None,
        output: None,
        automation_reported: webprobe_solver::automation_reported(step),
    };
    let outcome = launch_within(resolved, &cfg, shared);
    // A browser that started writes to the tree until it ends, and
    // [`clear_staged`] removes it then.
    if outcome.is_err() {
        clear_staged(shared);
    }
    outcome
}

/// Remove the session's own browser tree, once its browser is gone; an
/// attached session has none. What cannot be removed is said, and never
/// changes what the session answered.
fn clear_staged(shared: &Shared) {
    let staged = std::mem::take(&mut interrupt::lock(shared).staged);
    for dir in staged {
        if let Err(error) = crate::launch::remove_tree(&dir) {
            eprintln!("webprobe: {}: {error}", dir.display());
        }
    }
}

/// Attach the session to a running browser.
fn attach(
    endpoint: webprobe_driver::attach::Endpoint,
    shared: &Shared,
) -> Result<(CdpPage, Result<Sampler, Failure>), Failure> {
    let (driver, sampler) = crate::launch::attached(endpoint, shared)?;
    let observed = crate::launch::launch_observed(&driver, Class::Full);
    crate::run::record_launch(shared, observed)?;
    crate::launch::declare_limits(shared, &driver);
    let mut page = CdpPage::new(driver);
    page.enable_shared_profile();
    Ok((page, sampler))
}

/// The spawn, proof and connect, mirroring the run's launch without
/// the serve and profile machinery a session's header never names.
fn launch_within(
    resolved: &resolve::Resolved,
    cfg: &LaunchConfig<'_>,
    shared: &Shared,
) -> Result<(CdpPage, Result<Sampler, Failure>), Failure> {
    let (driver, sampler) = crate::launch::started(resolved, shared, cfg)?;
    let observed = crate::launch::launch_observed(&driver, resolved.class);
    crate::run::record_launch(shared, observed)?;
    crate::launch::declare_limits(shared, &driver);
    Ok((CdpPage::new(driver), sampler))
}

/// The schema digest the hello event, `capabilities` and `--version
/// --json` carry: kdlith's canonical tree digest of the schema
/// documents, the value `webprobe schema --digest` prints.
pub(crate) fn schema_digest() -> String {
    webprobe_vet::schema::digest()
}

fn variant_or_usage(
    flag: Option<crate::browsers::Variant>,
) -> Result<Option<crate::browsers::Variant>, String> {
    if let Some(variant) = flag {
        return Ok(Some(variant));
    }
    match std::env::var(resolve::VARIANT_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{} is not valid Unicode: expected full or headless-shell",
            resolve::VARIANT_ENV
        )),
        Ok(value) => crate::browsers::variant_of(&value)
            .map(Some)
            .map_err(|why| format!("{}: {why}", resolve::VARIANT_ENV)),
    }
}

/// A protocol violation before anything is held: the wire says it, the
/// verdict records it, the process exits 6.
fn protocol_end(shared: &Shared, wire: &mut Wire, reason: &str, line: u64) -> Exit {
    let vault = interrupt::lock(shared).secrets.clone();
    let _ = wire.event(
        "protocol-error",
        None,
        json!({ "reason": reason, "line": line }),
        &vault,
    );
    decide(shared, Exit::Usage, reason, None, None)
}

/// A refused `init` reservation: the client sees a refused result and
/// the session exits 2.
fn refused(shared: &Shared, wire: &mut Wire, id: &str, reason: &str) -> Exit {
    let vault = interrupt::lock(shared).secrets.clone();
    let _ = wire.event(
        "result",
        Some(id),
        json!({
            "status": "invalid",
            "code": 2,
            "reason": reason,
            "leaked_earlier": 0,
        }),
        &vault,
    );
    decide(shared, Exit::Invalid, reason, None, None)
}

/// An infrastructure end before the loop.
fn infra(shared: &Shared, failure: &Failure) -> Exit {
    eprintln!("webprobe: {}", failure.message);
    decide(shared, Exit::Infra, &failure.message, None, None)
}

/// Decide the session's verdict, release the lease and persist the
/// records. `runner` is present when the run tree holds a session
/// worth recording; `code` names the winning condition's cause, when
/// one exists.
fn decide(
    shared: &Shared,
    exit: Exit,
    reason: &str,
    runner: Option<&mut Runner<'_>>,
    code: Option<Code>,
) -> Exit {
    let mut verdict = VerdictRecord::new(exit)
        .with_reason(reason.to_owned())
        .with_field("verb", Value::str("session"));
    if let Some(code) = code {
        verdict = verdict.with_code(code);
    }
    if let Some(tree) = interrupt::lock(shared).tree.as_ref() {
        verdict = verdict.with_field("runid", Value::str(tree.id()));
    }
    let mut manifest = None;
    if let Some(runner) = runner {
        verdict = verdict.with_field("commands", Value::int(runner.records.len() as i64));
        manifest = Some(runner.capture_manifest.clone());
    }
    let mut run = interrupt::lock(shared);
    if let (Some(entries), Some(recorder)) = (manifest, run.recorder.as_mut()) {
        recorder.set_manifest(entries);
    }
    let mut said = crate::lease::release_lease(&mut run);
    let meters = crate::run_meters(&run);
    if let (Some(meters), Some(provenance)) = (&meters, run.provenance.as_mut()) {
        provenance.set_meters(meters);
    }
    verdict.set_meters(meters);
    said.extend(crate::persist(&mut run, &mut verdict));
    // The exit is the verdict's after persistence: a session whose
    // records failed redaction or landing never exits below infra.
    let exit = verdict.exit();
    run.verdict = Some(verdict);
    for message in said {
        eprintln!("webprobe: {message}");
    }
    exit
}

/// The id of a command that may sit in the queue behind another, and so
/// be cancelled before it starts.
fn queued_id(command: &In) -> Option<&str> {
    match command {
        In::Run { id, .. } | In::Op { id, .. } | In::Vars { id, .. } | In::Reset { id, .. } => {
            Some(id)
        }
        In::Init { .. } | In::Cancel { .. } | In::Close => None,
    }
}

/// The wire's name for one message's command type.
fn kind_of(message: &Msg) -> &'static str {
    match message {
        Msg::Command(command) => match **command {
            In::Init { .. } => "init",
            In::Run { .. } => "run",
            In::Op { .. } => "op",
            In::Vars { .. } => "vars",
            In::Reset { .. } => "reset",
            In::Cancel { .. } => "cancel",
            In::Close => "close",
        },
        Msg::Eof => "end of input",
        Msg::Answered => "a provide answer",
        Msg::Violation { .. } => "a violation",
        Msg::Overflow { .. } => "an oversized line",
    }
}

/// The digest of the `init` fields that decide what a command's result
/// says, as canonical JSON (keys sorted, no whitespace): the session's
/// purpose, class, level and wall-clock budget, its default context's
/// certificate stance, its guards, where saveable captures land and
/// its served roots. The label, root, reservation and provider claims
/// are not in it: none changes what a segment observes.
fn init_digest(init: &Init, class: Class) -> String {
    let mode = |mode: &dyn std::fmt::Debug| format!("{mode:?}").to_lowercase();
    let mut serve: Vec<(&String, &String)> = init.serve.iter().map(|(n, d)| (n, d)).collect();
    serve.sort();
    let value = json!({
        "capture_storage": {
            "artifacts": init.capture_storage.artifacts,
            "min_bytes": init.capture_storage.min_bytes,
        },
        "class": class.spelling(),
        "guards": {
            "console": mode(&init.guards.console),
            "csp_violation": mode(&init.guards.csp_violation),
            "external": mode(&init.guards.external),
            "page_error": mode(&init.guards.page_error),
        },
        "ignore_https_errors": init.ignore_https_errors,
        "level": init.level.clone().unwrap_or_else(|| "steps".to_owned()),
        "purpose": init.purpose.spelling(),
        "serve": serve,
        "timeout_ms": init.timeout_ms.unwrap_or(TIMEOUT_DEFAULT_MS),
    });
    crate::input::sha256(value.to_string().as_bytes())
}

/// The refusal of a name no document could bind.
fn no_name(what: &str, name: &str) -> String {
    format!(
        "{what} {name:?} is no name: words of lowercase letters and digits joined by `-`, the first \
         starting with a letter"
    )
}
