//! The session's commands: one segment's way from the wire to a
//! per-command result, the session scope it binds into, and the whole
//! session's records the exit and summary come from.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use kdlith_diagnostic::DiagnosticRecord;
use serde_json::{Value, json};
use webprobe_driver::{BrowserDriver as _, CdpPage};
use webprobe_plan::{FORBIDDEN, PROBE_LEVEL, Wrapped};
use webprobe_report::{Code, Event, Exit, Level, RunMeta, RunTree, SecretVault};

use crate::exec;
use crate::interrupt::{self, Shared};
use crate::session::events::{self, Wire};
use crate::session::lower::{self, OpTable};
use crate::{Failure, Vetted};

/// One command's decided outcome, as the wire reports it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Status {
    Pass,
    Fail,
    Invalid,
    Error,
    Infra,
    Vacuous,
    Interrupted,
}

impl Status {
    fn spelling(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::Invalid => "invalid",
            Status::Error => "error",
            Status::Infra => "infra",
            Status::Vacuous => "vacuous",
            Status::Interrupted => "interrupted",
        }
    }

    fn code(self) -> i64 {
        match self {
            Status::Pass => 0,
            Status::Fail => 1,
            Status::Invalid => 2,
            Status::Error => 3,
            Status::Infra => 4,
            Status::Vacuous => 5,
            Status::Interrupted => 130,
        }
    }

    /// The exit this status reports as, by the exit table's own name.
    fn exit(self) -> Exit {
        match self {
            Status::Pass => Exit::Pass,
            Status::Fail => Exit::Fail,
            Status::Invalid => Exit::Invalid,
            Status::Error => Exit::Error,
            Status::Infra => Exit::Infra,
            Status::Vacuous => Exit::Vacuous,
            Status::Interrupted => Exit::Sigint,
        }
    }

    /// What the session's own exit takes from this command: an invalid
    /// segment counts as an error (it never ran what it intended), a
    /// client-canceled one as nothing.
    fn weighs(self) -> Option<Exit> {
        match self {
            Status::Infra => Some(Exit::Infra),
            Status::Error | Status::Invalid => Some(Exit::Error),
            Status::Fail => Some(Exit::Fail),
            Status::Pass | Status::Vacuous | Status::Interrupted => None,
        }
    }
}

/// One command's record, for the session's summary and exit.
pub(super) struct CommandRecord {
    pub(super) id: String,
    pub(super) status: Status,
    pub(super) reason: String,
}

/// Everything a command runs against: the live page, the session
/// scope, the run tree and the whole-session records.
pub(super) struct Runner<'a> {
    pub(super) shared: &'a Shared,
    pub(super) wire: &'a mut Wire,
    pub(super) tree: RunTree,
    pub(super) root: PathBuf,
    /// The session's class as the interpreter spells it.
    pub(super) class_word: &'static str,
    pub(super) plan_class: webprobe_plan::Class,
    /// The binary the session's browser launched from: an external
    /// tool's engine, the same way a run's own binary serves one.
    pub(super) browser: PathBuf,
    pub(super) level: Level,
    /// The session's page, `None` once the browser has torn down.
    pub(super) page: Option<CdpPage>,
    pub(super) table: OpTable,
    pub(super) scope: exec::SessionScope,
    /// The init `guard` tripwires, armed for every segment.
    pub(super) guards: webprobe_plan::Guards,
    /// The `allow-hosts` entries the session's first command since the
    /// init or the last `reset` ran under (empty: none); `None` before
    /// that command. A later command that names none runs under them,
    /// and one that names others is refused until a `reset`.
    pub(super) hosts: Option<Vec<String>>,
    pub(super) ordinal: u64,
    pub(super) records: Vec<CommandRecord>,
    /// Every step record the session ran, for its own summary.
    pub(super) report: webprobe_report::Run,
    /// Every event the session recorded, scrubbed when it was kept, for
    /// the end-of-session leak scan.
    pub(super) events: Vec<Event>,
    /// Checks that reached evaluation across the whole session.
    pub(super) checks_executed: usize,
    /// What the session declared it is for at `init`.
    pub(super) purpose: webprobe_report::Purpose,
    /// Every command's capture manifest elements, in wire order, their
    /// step paths prefixed with the command that ran them.
    pub(super) capture_manifest: Vec<webprobe_report::CaptureEntry>,
    /// The latest command's own manifest elements, as its `result`
    /// carries them: `seq` is the wire's own for the step event.
    pub(super) command_captures: Vec<webprobe_report::CaptureEntry>,
    /// Where a saveable capture lands: the session's `init` choice.
    pub(super) capture_storage: webprobe_plan::CaptureStorage,
    /// What the session's browser solves challenges with, for every
    /// command alike: one browser, so one ledger. `None` when automation
    /// is declared.
    pub(super) solver: Option<webprobe_driver::SolverLaunch>,
    /// Required captures that executed across the whole session.
    pub(super) captures_executed: usize,
    /// The provider names the client claimed at init; a claim wins over
    /// any manifest entry.
    pub(super) claims: Vec<String>,
    /// The discovered, validated manifest, loaded on the first segment
    /// that calls a provider.
    pub(super) manifest: Option<webprobe_provider::manifest::Manifest>,
    /// Whether discovery already ran; a root with no manifest stays
    /// that way, and every provider call is then undeclared.
    pub(super) manifest_tried: bool,
    /// The manifest-served subprocess host, built when a manifest
    /// loads; one process per provider for the session's life.
    pub(super) subprocess: Option<webprobe_provider::subprocess::Subprocess<'a>>,
    /// The provider call ids minted so far, `p1`, `p2`, ….
    pub(super) provider_seq: u64,
    /// The vault's generation when the command in hand began:
    /// the wire transcript is scanned at its end only if more are held.
    pub(super) vault_mark: u64,
    /// A recorded event the vault could not clean: the command ends as
    /// infrastructure, by name, instead of storing it.
    pub(super) scrub_failed: bool,
    /// The reading at the end of the previous meter scope (`ready`, or
    /// the previous `result`); `None` once no grant is held.
    pub(super) meter_cursor: Option<crate::meters::Reading>,
    /// When the command in hand was accepted.
    pub(super) command_started: Option<Instant>,
    /// What the commands spent between `accepted` and `result`, summed.
    pub(super) command_wall_ms: u64,
    /// The browser the session launched, for a command's `cache_key`:
    /// class, engine, version, variant; `None` where unknown.
    pub(super) cache_browser: Option<(String, String, String, Option<String>)>,
    pub(super) browser_overridden: bool,
    /// The session works in a browser it attached to.
    pub(super) attached: bool,
    /// The session serves directories.
    pub(super) served: bool,
    /// The digest of the session's result-affecting `init` fields.
    pub(super) init_digest: String,
    /// No command has ended yet: the browser is in clean state.
    pub(super) clean: bool,
    /// The command in hand: its secret `set`, its plain `set`
    /// pairs, and the key its segment derived.
    pub(super) command_secret: bool,
    pub(super) command_sets: Vec<(String, String)>,
    pub(super) command_key: Option<String>,
    /// The `as=` name of the capture the command in hand named as its
    /// output (`run.output`); its manifest elements carry `output`.
    pub(super) command_output: Option<String>,
    /// The request headers the command in hand gave its pages
    /// (`run.headers`), ended with it.
    pub(super) command_headers: Vec<(String, String)>,
    /// The command in hand starts from clean state (`run.reset`): the
    /// browser is reset once its segment is accepted.
    pub(super) command_reset: bool,
    /// The segment in hand inside the wrapper, whose lines and columns a
    /// step's place counts and a host's segment does not.
    pub(super) wrapped: Wrapped,
    /// The name the running command's own document goes by.
    pub(super) segment: String,
    pub(super) is_run: bool,
    /// The command in hand's own `deadline_ms`, when it set one.
    pub(super) deadline_ms: Option<u64>,
    /// The commands whose result said they were cancelled, so a
    /// `cancel`'s own result can say whether it applied.
    pub(super) cancelled: HashSet<String>,
    /// The init certificate stance a `reset` re-opens the default
    /// context under.
    pub(super) ignore_https_errors: bool,
    /// The session names a `reset` keeps: each init `serve` origin.
    pub(super) serve_bindings: Vec<(String, String)>,
}

/// What a `run` command carries besides its id.
#[derive(Clone, Debug)]
pub(super) struct RunCommand {
    pub(super) kdl: String,
    pub(super) set: Vec<(String, String, bool)>,
    pub(super) deadline_ms: Option<u64>,
    /// The `as=` name of the capture the host takes as the command's
    /// output; the result marks its manifest elements.
    pub(super) output: Option<String>,
    /// Request headers every page of the command sends, each with
    /// whether its value is a secret.
    pub(super) headers: Vec<(String, String, bool)>,
    /// Start from clean state, as after a `reset`.
    pub(super) reset: bool,
}

/// Why a `run` header is refused before anything runs, if it is.
fn header_refusal((name, value, secret): &(String, String, bool)) -> Option<String> {
    let token = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    if name.is_empty() || !name.bytes().all(token) {
        return Some(format!("headers {name:?} is no header name"));
    }
    if value
        .bytes()
        .any(|byte| byte != b'\t' && byte.is_ascii_control())
    {
        return Some(format!(
            "headers {name:?} holds a control character, which no header value may"
        ));
    }
    // What the browser owns on every request: it refuses these, or sends
    // a request no server can place.
    const OWNED: [&str; 4] = ["host", "content-length", "connection", "transfer-encoding"];
    if OWNED.iter().any(|owned| name.eq_ignore_ascii_case(owned)) {
        return Some(format!("headers {name:?} is the browser's own to set"));
    }
    // A site receives another text than the one given here, trimmed or
    // re-encoded, so a secret it echoes would not be recognised.
    if !value.is_ascii() || value.trim_matches([' ', '\t']) != value {
        return Some(format!(
            "headers {name:?} holds a value that arrives changed: only ASCII, with no space \
             or tab at either end"
        ));
    }
    (*secret && value.len() < webprobe_report::SECRET_FLOOR).then(|| {
        format!(
            "headers {name:?} binds a secret of {} bytes; a secret needs at least {}",
            value.len(),
            webprobe_report::SECRET_FLOOR
        )
    })
}

/// How often a provider callback's wait looks for a cancel or a
/// deadline that ends it early.
const PROVIDER_WAIT_SLICE: Duration = Duration::from_millis(200);

/// The host path an inline jar's `load-cookies` step names. It is no
/// file: the bytes come off the wire, and the step's own record says
/// where they came from.
const INLINE_JAR: &str = "(inline jar)";

/// Why an attached session takes no `reset`.
const NO_CLEAN_STATE: &str = "reset is refused under --attach: the browser's sign-ins and storage \
     are its own, so no command there starts from clean state";

/// The op that loads a `webprobe-cookie-jar/1` object given inline.
pub(super) const LOAD_COOKIES_JSON: &str = "load_cookies_json";

impl Runner<'_> {
    /// The secret registry every emitter and the scan share.
    fn vault(&self) -> SecretVault {
        interrupt::lock(self.shared).secrets.clone()
    }

    /// Record one report event in the run tree and, when the wire
    /// carries its kind, on the wire.
    fn record(&mut self, event: &Event) {
        {
            let mut run = interrupt::lock(self.shared);
            if let Some(recorder) = run.recorder.as_mut() {
                let _ = recorder.emit(event.clone());
            }
        }
        self.keep(event);
        self.wire.note(event, &self.vault());
    }

    /// Keep one event for the session's own scans, scrubbed against the
    /// vault as it stands: a later change to a kept event can then only
    /// come from a secret bound later.
    fn keep(&mut self, event: &Event) {
        let mut event = event.clone();
        if self.vault().scrub(&mut event).is_err() {
            self.scrub_failed = true;
            return;
        }
        self.events.push(event);
    }

    /// One `run` command: bind its `set` values and its headers, then
    /// the segment pipeline.
    pub(super) fn run(&mut self, id: &str, run: &RunCommand) -> Status {
        let RunCommand {
            kdl,
            set,
            deadline_ms,
            output,
            headers,
            reset,
        } = run;
        self.command_started = Some(Instant::now());
        self.vault_mark = self.vault().generation();
        self.deadline_ms = *deadline_ms;
        self.is_run = true;
        self.command_key = None;
        self.command_output.clone_from(output);
        self.command_headers.clear();
        self.command_reset = false;
        self.command_secret = set.iter().chain(headers).any(|(_, _, secret)| *secret);
        self.command_sets = set
            .iter()
            .filter(|(_, _, secret)| !secret)
            .map(|(name, value, _)| (name.clone(), value.clone()))
            .collect();
        // A secret below the floor refuses the whole command before
        // anything binds, as `--set` refuses before the lease.
        let short: Vec<String> = set
            .iter()
            .filter(|(_, value, secret)| *secret && value.len() < webprobe_report::SECRET_FLOOR)
            .map(|(name, value, _)| {
                format!(
                    "set {name} binds a secret of {} bytes; a secret needs at least {}",
                    value.len(),
                    webprobe_report::SECRET_FLOOR
                )
            })
            // A name is written into the probe header of this segment and of
            // each after it, where any other text would be nodes.
            .chain(
                set.iter()
                    .filter(|(name, _, _)| !webprobe_plan::is_name(name))
                    .map(|(name, _, _)| super::no_name("set", name)),
            )
            .chain(headers.iter().filter_map(header_refusal))
            .chain((*reset && self.attached).then(|| NO_CLEAN_STATE.to_owned()))
            .collect();
        if !short.is_empty() {
            return self.invalid(id, &short);
        }
        // A segment longer than a document may be is refused, as stdin
        // past the cap is: `hello.max_document_bytes` is the bound.
        if kdl.len() as u64 > webprobe_plan::policy::INPUT_MAX_BYTES {
            return self.invalid(
                id,
                &[format!(
                    "input-too-large: the segment holds {} bytes; a document may hold at most {}",
                    kdl.len(),
                    webprobe_plan::policy::INPUT_MAX_BYTES
                )],
            );
        }
        // A `reset` on the command: the segment is vetted against the
        // names a reset leaves, and as from clean state, but the browser
        // is reset only once the segment is accepted, so a refused
        // command changes nothing. What stood comes back if the segment
        // never ran.
        let before = (self.scope.clone(), self.hosts.clone());
        if *reset {
            self.command_reset = true;
            self.reset_scope();
            self.clean = true;
        }
        // A wire `set` binds like a document `set`: it persists, and it
        // may replace a name an earlier command persisted.
        for (name, value, secret) in set {
            if *secret {
                self.vault()
                    .bind(name, webprobe_report::SecretSource::Param, value);
            }
            self.scope.bind(name, value, *secret);
        }
        for (name, value, secret) in headers {
            if *secret {
                self.vault().bind(
                    &format!("header.{}", marker_safe(name)),
                    webprobe_report::SecretSource::Param,
                    value,
                );
            }
            self.command_headers.push((name.clone(), value.clone()));
        }
        let status = self.segment(id, kdl, None);
        if status == Status::Invalid {
            (self.scope, self.hosts) = before;
        }
        status
    }

    /// The session's own names as a `reset` leaves them, the init
    /// `serve` origins alone, and no `allow-hosts` fixed: the next
    /// command to run fixes them afresh.
    fn reset_scope(&mut self) {
        self.hosts = None;
        self.scope.reset();
        for (name, origin) in &self.serve_bindings {
            self.scope.bind(name, origin, false);
        }
    }

    /// What the pages raised since the last command ended, before they are
    /// closed: no command observed it, so it is the session's own failure,
    /// never that of the command that comes next.
    pub(super) fn late_guards(&mut self) {
        use webprobe_driver::GuardEvent;
        use webprobe_kdl::types::{ExternalMode, GuardMode};
        use webprobe_report::Status as Judged;
        let vault = self.vault();
        let Some(page) = self.page.as_mut() else {
            return;
        };
        let mut late = Vec::new();
        let mut flood = crate::exec::Flood::default();
        for (kind, status, said) in crate::exec::host_refusals(page) {
            late.push((kind, status, said));
        }
        for raised in page.drain_guard_events() {
            let mode = match &raised {
                GuardEvent::ConsoleError { .. } => self.guards.console,
                GuardEvent::PageError { .. } => self.guards.page_error,
                GuardEvent::CspViolation { .. } => self.guards.csp_violation,
                GuardEvent::Popup { .. } => crate::exec::popup_mode(self.guards.external),
                GuardEvent::Route { .. } => GuardMode::Fail,
                _ => continue,
            };
            let status = match mode {
                GuardMode::Fail => Judged::Fail,
                GuardMode::Warn => Judged::Warn,
                GuardMode::Off => continue,
            };
            let kind = raised.kind();
            let unheard = match raised {
                GuardEvent::Popup { .. } => crate::exec::popup_unheard(self.guards.external),
                GuardEvent::Route { .. } => crate::exec::ROUTE_PAST,
                _ => "",
            };
            if !flood.past(kind, status) {
                late.push((
                    kind,
                    status,
                    format!("{kind}: {}{unheard}", raised.message()),
                ));
            }
        }
        let asked = page.take_request_urls();
        if matches!(self.guards.external, ExternalMode::Block) {
            match asked {
                Ok(urls) => late.extend(
                    urls.into_iter()
                        .filter(|url| {
                            !self.scope.holds(url) && !flood.past("external", Judged::Fail)
                        })
                        .map(|url| ("external", Judged::Fail, format!("external: {url}"))),
                ),
                // Every command already failed on a watch that cannot be.
                Err(error) => late.push(("external", Judged::Fail, format!("external: {error}"))),
            }
        }
        late.extend(flood.rest());
        for (kind, status, mut said) in late {
            // A page can say what a secret holds.
            if vault.redact(&mut said).is_err() {
                said = format!("{kind}: the message is withheld");
            }
            if status == Judged::Fail {
                self.records.push(CommandRecord {
                    id: String::new(),
                    status: Status::Fail,
                    reason: format!("between commands: guard/{said}"),
                });
            }
            let mut detail = webprobe_report::Detail::default();
            detail.path = format!("guard/{kind}");
            detail.node = "guard".to_owned();
            detail.label = Some(kind.to_owned());
            detail.observed = Some(said);
            detail.class = Some(self.class_word.to_owned());
            let record =
                webprobe_report::Step::new(status, Some(webprobe_report::Check::FailGuard));
            self.report.push(record.with_detail(detail));
        }
    }

    /// Under `external=block`, close the pages before the browser ends:
    /// what one asks for as it closes is heard only so.
    pub(super) fn leave_pages(&mut self) {
        use webprobe_kdl::types::ExternalMode;
        if matches!(self.guards.external, ExternalMode::Block) {
            self.late_guards();
            if let Some(page) = self.page.as_mut() {
                // One that will not close ends with the browser.
                let _ = page.reset_contexts();
            }
        }
    }

    /// Close every page and context the browser holds, and open the
    /// default context again where the init's certificate stance asks
    /// for it.
    fn reset_browser(&mut self) -> Result<(), String> {
        self.late_guards();
        let page = self
            .page
            .as_mut()
            .ok_or_else(|| "the session's browser is gone".to_owned())?;
        let closed = page.reset_contexts().map_err(|error| error.to_string());
        // What the pages asked for as they closed.
        self.late_guards();
        let page = self
            .page
            .as_mut()
            .ok_or_else(|| "the session's browser is gone".to_owned())?;
        // The next context opens under the init stance, as the
        // first one did; an init that ignored certificate
        // errors opens its default context again now.
        page.set_context_policy(webprobe_driver::ContextPolicy {
            ignore_https_errors: self.ignore_https_errors,
            service_workers: None,
            identity: None,
        });
        closed?;
        if self.ignore_https_errors {
            page.open_named_context(None)
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    /// One `op` command: lower the typed op to its KDL node, then the
    /// segment pipeline over the lowered text.
    pub(super) fn op(
        &mut self,
        id: &str,
        op: &str,
        args: &[(String, Value)],
        children: &[Value],
        deadline_ms: Option<u64>,
    ) -> Status {
        self.command_started = Some(Instant::now());
        self.vault_mark = self.vault().generation();
        self.deadline_ms = deadline_ms;
        self.is_run = false;
        self.command_key = None;
        self.command_output = None;
        self.command_headers.clear();
        self.command_reset = false;
        // An op the vet refuses never ran, so it fixes no `allow-hosts`.
        let hosts = self.hosts.clone();
        let status = if op == LOAD_COOKIES_JSON {
            self.load_cookies_json(id, args, children)
        } else {
            match lower::op(&self.table, op, args, children) {
                Ok(text) => self.segment(id, &text, None),
                Err(error) => self.invalid(id, &[format!("op {op:?}: {error}")]),
            }
        };
        if status == Status::Invalid {
            self.hosts = hosts;
        }
        status
    }

    /// `op load_cookies_json`: a `webprobe-cookie-jar/1` object given
    /// inline as `args.jar`, loaded into the current context's jar the
    /// way `load-cookies` loads a file. The jar never touches disk:
    /// every non-empty value is bound as a secret before anything runs,
    /// so the scrubber redacts it from every event and record; the
    /// segment the run tree keeps names no file and holds no value; and
    /// no host file is recorded. A value shorter than the secret floor
    /// cannot be redacted safely, so it refuses the command.
    fn load_cookies_json(
        &mut self,
        id: &str,
        args: &[(String, Value)],
        children: &[Value],
    ) -> Status {
        if !children.is_empty() {
            return self.invalid(id, &[format!("op {LOAD_COOKIES_JSON:?} takes no children")]);
        }
        let mut jar = None;
        for (name, value) in args {
            match name.as_str() {
                "jar" => jar = Some(value),
                other => {
                    return self.invalid(
                        id,
                        &[format!(
                            "op {LOAD_COOKIES_JSON:?} takes no argument {other:?}"
                        )],
                    );
                }
            }
        }
        let Some(jar) = jar.filter(|jar| jar.is_object()) else {
            return self.invalid(
                id,
                &[format!(
                    "op {LOAD_COOKIES_JSON:?} needs `jar`, one jar object"
                )],
            );
        };
        let bytes = match serde_json::to_vec(jar) {
            Ok(bytes) => bytes,
            Err(error) => {
                return self.invalid(id, &[format!("op {LOAD_COOKIES_JSON:?}: {error}")]);
            }
        };
        let writes = match crate::exec::jar::decode(&bytes) {
            Ok(writes) => writes,
            Err(why) => {
                return self.invalid(
                    id,
                    &[format!(
                        "op {LOAD_COOKIES_JSON:?}: the jar is refused: {why}"
                    )],
                );
            }
        };
        let short: Vec<String> = writes
            .iter()
            .enumerate()
            .filter(|(_, cookie)| {
                !cookie.value.is_empty() && cookie.value.len() < webprobe_report::SECRET_FLOOR
            })
            .map(|(index, cookie)| {
                format!(
                    "op {LOAD_COOKIES_JSON:?}: cookie {index} holds a value of {} bytes; an \
                     inline jar's values are secrets, and a secret needs at least {}",
                    cookie.value.len(),
                    webprobe_report::SECRET_FLOOR
                )
            })
            .collect();
        if !short.is_empty() {
            return self.invalid(id, &short);
        }
        let vault = self.vault();
        for (index, cookie) in writes.iter().enumerate() {
            if !cookie.value.is_empty() {
                vault.bind(
                    &format!("{}.jar.{index}", marker_safe(id)),
                    webprobe_report::SecretSource::Param,
                    &cookie.value,
                );
            }
        }
        let text = format!("load-cookies {}", webprobe_plan::quoted(INLINE_JAR));
        self.segment(id, &text, Some(&bytes))
    }

    /// A command the client cancelled before it started: answered as
    /// interrupted and cancelled, never run. Returns its result's
    /// status when `id` was such a command.
    pub(super) fn take_precancelled(&mut self, id: &str) -> Option<Status> {
        let found = {
            let mut run = interrupt::lock(self.shared);
            match run
                .session_precancelled
                .iter()
                .position(|target| target == id)
            {
                Some(at) => {
                    run.session_precancelled.remove(at);
                    true
                }
                None => false,
            }
        };
        if !found {
            return None;
        }
        self.command_started = Some(Instant::now());
        self.vault_mark = self.vault().generation();
        self.deadline_ms = None;
        self.is_run = false;
        self.command_key = None;
        let reason = format!("cancelled: the client cancelled `{id}` before it started");
        let status = self.result(
            id,
            Status::Interrupted,
            reason.clone(),
            json!({
                "precedence_reason": reason,
                "retryable": true,
                "cancelled": true,
            }),
            0,
        );
        if status == Status::Interrupted {
            self.cancelled.insert(id.to_owned());
        }
        Some(status)
    }

    /// A `cancel`'s own result, after its target's: `applied` says
    /// whether the target's result was the cancelled one, or the target
    /// had already finished. The browser is untouched, so clean state
    /// stays what it was.
    pub(super) fn cancel_ack(&mut self, id: &str, target: &str) -> Status {
        self.command_started = Some(Instant::now());
        self.vault_mark = self.vault().generation();
        self.deadline_ms = None;
        self.is_run = false;
        self.command_key = None;
        // Channel order put the target before this cancel, so whatever
        // note the reader left for it is spent.
        interrupt::lock(self.shared)
            .session_precancelled
            .retain(|pending| pending != target);
        let applied = self.cancelled.contains(target);
        let clean = self.clean;
        let status = self.result(
            id,
            Status::Pass,
            "cancel".to_owned(),
            json!({
                "precedence_reason": if applied { "cancel applied" } else { "cancel applied to nothing: the target had finished" },
                "target": target,
                "applied": applied,
            }),
            0,
        );
        // A cancel leaves the browser as it was; a transcript failure
        // that made it infrastructure ends clean state with the rest.
        if status == Status::Pass {
            self.clean = clean;
        }
        status
    }

    /// One `reset`: every page and context closed, so the jar, storage,
    /// routes, extra headers and init scripts go with them; the
    /// session's variables back to the init `serve` origins alone. The
    /// browser, the lease, the providers, the guards and the secret
    /// registry stay. A successful reset puts the session back in clean
    /// state. `keep_jar` is refused: a reset that kept the jar would
    /// carry one fetch's cookies into the next unseen. A reset the
    /// browser fails leaves state that cannot be trusted, so it ends
    /// the session as infrastructure.
    pub(super) fn reset(&mut self, id: &str, keep_jar: bool) -> Status {
        self.command_started = Some(Instant::now());
        self.vault_mark = self.vault().generation();
        self.deadline_ms = None;
        self.is_run = false;
        self.command_key = None;
        let started = Instant::now();
        if self.attached {
            return self.invalid(id, &[NO_CLEAN_STATE.to_owned()]);
        }
        if keep_jar {
            return self.invalid(
                id,
                &[
                    "reset keep_jar is refused: a reset carries no cookie into the next fetch; \
                   carry one on purpose with `set-cookie` or `op load_cookies_json`"
                        .to_owned(),
                ],
            );
        }
        if let Err(why) = self.reset_browser() {
            return self.infra(id, Failure::infra(format!("reset: {why}")), started);
        }
        self.reset_scope();
        // What the previous command captured is no longer this
        // command's: the reset's own result lists none.
        self.command_captures.clear();
        let elapsed = elapsed_ms(started);
        let status = self.result(
            id,
            Status::Pass,
            "reset".to_owned(),
            json!({
                "precedence_reason": "reset",
                "bindings": self.scope.names(),
                "captures": [],
            }),
            elapsed,
        );
        // Clean state again, unless the result itself failed (a
        // transcript failure or a leak an earlier line held).
        if status == Status::Pass {
            self.clean = true;
        }
        status
    }

    /// One `vars` command: read bindings back, their secrets redacted.
    pub(super) fn vars(&mut self, id: &str, names: &[String]) -> Status {
        self.command_started = Some(Instant::now());
        self.vault_mark = self.vault().generation();
        self.deadline_ms = None;
        self.is_run = false;
        self.command_key = None;
        let vault = self.vault();
        let mut values = serde_json::Map::new();
        for name in names {
            let Some(rendered) = self.scope.rendered(name) else {
                return self.invalid(id, &[format!("`{name}` is not bound in this session")]);
            };
            // Every value passes the funnel: a binding the walk
            // derived from a secret carries its bytes without the
            // scope marking it, and the registry knows the derived
            // forms.
            let mut shown = rendered.clone();
            let _ = vault.redact(&mut shown);
            values.insert(name.clone(), json!(shown));
        }
        self.result(
            id,
            Status::Pass,
            "read".to_owned(),
            json!({ "vars": Value::Object(values) }),
            0,
        )
    }

    /// A step's place as the host counts it: in its own segment, whatever
    /// the wrapper put before it.
    fn told(&self, site: &webprobe_plan::Site) -> String {
        let (line, column) = if site.path == self.segment {
            self.wrapped.place(site.line, site.column)
        } else {
            (site.line, site.column)
        };
        format!("{line}:{column}")
    }

    /// The segment pipeline both `run` and `op` walk: persist, accept,
    /// vet against the session's root, execute against the live
    /// browser, and decide the command.
    fn segment(&mut self, id: &str, text: &str, inline_jar: Option<&[u8]>) -> Status {
        self.ordinal += 1;
        let started = Instant::now();
        let name = format!("{:04}-{}.kdl", self.ordinal, file_word(id));
        // The segment persists before it is vetted, whatever it holds,
        // redacted against the vault as it stands: a secret bound later
        // is scrubbed from the file when it is bound.
        let path = self.tree.path().join("session").join(&name);
        let mut kept = text.to_owned();
        if events::redact_document(&self.vault(), &mut kept).is_err() {
            return self.infra(
                id,
                Failure::coded(
                    Code::RedactionFailed,
                    format!("{}: secret bytes survived redaction", path.display()),
                ),
                started,
            );
        }
        if let Err(error) = persist(&path, kept.as_bytes()) {
            return self.infra(
                id,
                Failure::coded(
                    Code::PersistenceFailed,
                    format!("{}: {error}", path.display()),
                ),
                started,
            );
        }
        let _ = self.wire.event(
            "accepted",
            Some(id),
            json!({ "kdl": text, "path": format!("session/{name}") }),
            &self.vault(),
        );
        // The segment's shape: nothing the implicit probe fixed, and
        // bare page-level steps inside the session's default page.
        let top = match lower::top_level(text) {
            Ok(top) => top,
            Err(why) => return self.invalid(id, &[format!("the segment does not parse: {why}")]),
        };
        if let Some(forbidden) = top.iter().find(|name| FORBIDDEN.contains(&name.as_str())) {
            return self.invalid(
                id,
                &[format!(
                    "a segment may not carry `{forbidden}`: the session's probe header is fixed"
                )],
            );
        }
        let implicit_page = top.iter().any(|name| !PROBE_LEVEL.contains(&name.as_str()));
        // The leading `allow-hosts` nodes stay at the probe level.
        let steps = match webprobe_plan::leading_allow_hosts(text) {
            Ok(end) => end,
            Err(why) => return self.invalid(id, &[why]),
        };
        let shown = format!("session/{name}");
        // Judged before it is wrapped: braces that match the wrapper's own
        // would read well there, and a brace that is missing is told by the
        // indentation of the segment as it is written.
        if !lower::is_whole(text) {
            let own = match crate::document::read_text(text, &shown, &self.root) {
                Ok(own) => own,
                Err(failure) => return self.infra(id, failure, started),
            };
            // What it says of the syntax or, past a limit of the reader's,
            // of that.
            let told = |area: &str| {
                let all = own.diagnostics().iter();
                let of_area = all.filter(|one| one.code.as_str().starts_with(area));
                lines_of(of_area, &shown, &|line, column| (line, column))
            };
            let mut refusals = told("KDLITH-SYN");
            if refusals.is_empty() {
                refusals = told("KDLITH-SRC");
            }
            if refusals.is_empty() {
                refusals.push("the segment is no whole document by itself".to_owned());
            }
            return self.invalid(id, &refusals);
        }
        let names = self.scope.names();
        self.wrapped = webprobe_plan::wrap(text, &names, implicit_page, steps);
        // The wrapped segment is read in memory as a file of the
        // session's root, shown as its persisted name, so its imports
        // resolve there and no read copy is written.
        self.segment.clone_from(&shown);
        let reading = crate::document::read_text(self.wrapped.text(), &shown, &self.root);
        let reading = match reading {
            Ok(reading) => reading,
            Err(failure) => return self.infra(id, failure, started),
        };
        if reading.failed() {
            let place = |line, column| self.wrapped.place(line, column);
            let refusals = lines_of(reading.diagnostics().iter(), &shown, &place);
            return self.invalid(id, &refusals);
        }
        let lowered = webprobe_plan::lower_segment(
            &reading,
            &self.root,
            &webprobe_vet::StdFs,
            &webprobe_driver::LIGHT,
            Some(self.plan_class),
        );
        let (mut program, imported) = match lowered {
            Ok(plan) => (plan.program().clone(), plan.imported().to_vec()),
            Err(webprobe_plan::LowerError::Refused(refusals)) => {
                let said: Vec<String> = refusals
                    .iter()
                    .map(|refusal| {
                        format!(
                            "{}: {}: {}",
                            self.told(&refusal.site),
                            refusal.code.spelling(),
                            refusal.message
                        )
                    })
                    .collect();
                return self.invalid(id, &said);
            }
            Err(other) => {
                return self.infra(id, Failure::infra(format!("vet: {other:?}")), started);
            }
        };
        if self.attached {
            let refused = crate::attach::refusals(&program, &|site| self.told(site));
            if !refused.is_empty() {
                return self.invalid(id, &refused);
            }
        }
        // A segment holds no `guard` header; it runs under the session's.
        program.guards = self.guards;
        // Its `allow-hosts` are the session's: fixed by the first command
        // and kept until a `reset`, so no command widens what a live
        // page may reach.
        match &self.hosts {
            // An init that ignores certificate errors opens its context
            // at once (and again at each `reset`), before any command,
            // so no proxy of the guard's reaches it.
            None if self.ignore_https_errors && !program.allow_hosts.is_empty() => {
                return self.invalid(
                    id,
                    &[
                        "`allow-hosts` cannot guard a session whose init ignores certificate \
                       errors: its page opens before any command"
                            .to_owned(),
                    ],
                );
            }
            None => self.hosts = Some(program.allow_hosts.clone()),
            Some(fixed) if program.allow_hosts.is_empty() => {
                program.allow_hosts = fixed.clone();
            }
            Some(fixed) if *fixed == program.allow_hosts => {}
            Some(fixed) => {
                let why = if fixed.is_empty() {
                    "this command's `allow-hosts` comes after the session ran without one, and a \
                     page keeps the hosts it was opened under: send `reset` first"
                } else {
                    "this command's `allow-hosts` differs from the session's, and a page keeps \
                     the hosts it was opened under: send `reset` first"
                };
                return self.invalid(id, &[why.to_owned()]);
            }
        }
        // The segment's host reads, resolved and read before it runs:
        // the names the session carries are its params, known now
        // unless secret.
        let carried: Vec<(String, String)> = self
            .scope
            .names()
            .into_iter()
            .filter(|name| !self.scope.secret(name))
            .filter_map(|name| self.scope.rendered(&name).map(|value| (name, value)))
            .collect();
        let read = match inline_jar {
            Some(bytes) => Ok(webprobe_vet::host::HostReads::inline_jar(
                &program.body,
                INLINE_JAR,
                bytes,
            )),
            None => webprobe_vet::host::read(&program, &self.root, &carried, &webprobe_vet::StdFs),
        };
        let hosts = match read {
            Ok(hosts) => hosts,
            Err(refusals) => {
                let said: Vec<String> = refusals
                    .iter()
                    .map(|refusal| {
                        format!(
                            "{}: {}: {}",
                            self.told(&refusal.site),
                            refusal.code.spelling(),
                            refusal.message
                        )
                    })
                    .collect();
                return self.invalid(id, &said);
            }
        };
        if self.is_run {
            let imports = crate::cache_key::import_digests(&imported, &self.root);
            self.command_key = crate::cache_key::for_command(&crate::cache_key::CommandFacts {
                program: &program,
                digest: &crate::input::sha256(text.as_bytes()),
                hosts: &hosts,
                sets: &self.command_sets,
                headers: &self.command_headers,
                secret_set: self.command_secret,
                browser: self.cache_browser.as_ref(),
                browser_overridden: self.browser_overridden,
                served: self.served,
                imports: imports.as_deref(),
                init_sha256: &self.init_digest,
                not_clean: !self.clean,
            });
        }
        let files = crate::host_files(&hosts);
        if !files.is_empty()
            && let Err(failure) =
                crate::run::record(self.shared, |provenance| provenance.add_host_files(files))
        {
            return self.infra(id, failure, started);
        }
        // The segment's provider calls and command-sourced secrets
        // against the client's claims and the discovered manifest — the
        // session's vet is per command, but the refusal is the same one
        // a run sees before its lease.
        let calls = exec::provider_calls(&program.body);
        let sources = exec::secret_sources(&program.body);
        if !calls.is_empty() || !sources.is_empty() {
            if !self.manifest_tried {
                self.manifest_tried = true;
                if let Some(source) = webprobe_provider::manifest::discover(None, &self.root) {
                    match crate::load_manifest(&source, &self.root) {
                        Ok(manifest) => {
                            let vault = self.vault();
                            self.subprocess = Some(webprobe_provider::subprocess::Subprocess::new(
                                manifest.clone(),
                                Box::new(crate::launch::GrantLauncher {
                                    shared: self.shared,
                                }),
                                self.tree.path().join("logs"),
                                Box::new(move |text: &mut String| {
                                    let _ = vault.redact(text);
                                }),
                            ));
                            self.manifest = Some(manifest);
                        }
                        Err(why) => {
                            return self.invalid(
                                id,
                                &[format!(
                                    "provider-manifest-invalid: the provider manifest: {why}"
                                )],
                            );
                        }
                    }
                }
            }
            let mut declared = self.claims.clone();
            if let Some(manifest) = &self.manifest {
                declared.extend(manifest.names());
            }
            let undeclared: Vec<String> = calls
                .iter()
                .filter(|(name, _)| !declared.iter().any(|entry| entry == name))
                .map(|(name, site)| {
                    format!(
                        "{}: provider-undeclared: `provider {name}` names a provider no \
                         session claim or manifest entry declares",
                        self.told(site)
                    )
                })
                .collect();
            if !undeclared.is_empty() {
                return self.invalid(id, &undeclared);
            }
            // A `secret` naming a command source is declared the same
            // way, in the same manifest; a session client claims
            // providers, never sources.
            let mut declared: Vec<String> = Vec::new();
            if let Some(manifest) = &self.manifest {
                declared.extend(manifest.sources());
            }
            let undeclared: Vec<String> = sources
                .iter()
                .filter(|(name, _, _)| !declared.iter().any(|entry| entry == name))
                .map(|(name, reference, site)| {
                    format!(
                        "{}: secret-source-undeclared: `secret {reference:?}` names the \
                         command source `{name}`, which no manifest entry declares",
                        self.told(site)
                    )
                })
                .collect();
            if !undeclared.is_empty() {
                return self.invalid(id, &undeclared);
            }
        }
        // The segment is accepted: a `reset` it carries is done now, and
        // fails as a `reset` command does.
        if self.command_reset
            && let Err(why) = self.reset_browser()
        {
            return self.infra(id, Failure::infra(format!("reset: {why}")), started);
        }
        let (queued_ms, limits) = {
            let run = interrupt::lock(self.shared);
            (run.queued_ms, run.limits.clone())
        };
        let vault = self.vault();
        let mut callback = CallbackHost {
            shared: self.shared,
            wire: &mut *self.wire,
            claims: &self.claims,
            subprocess: self.subprocess.as_mut(),
            seq: &mut self.provider_seq,
            bounded: self.deadline_ms.is_some(),
        };
        // An external-tool audit step starts its children under the
        // session's held grant, the same launcher a run hands its
        // execution — one seam, not a session-side reimplementation.
        let external = crate::launch::GrantLauncher {
            shared: self.shared,
        };
        let mut execution = exec::Execution {
            program: &program,
            shared: self.shared,
            runid: self.tree.id(),
            class: self.class_word,
            class_source: "session",
            purpose: self.purpose,
            queued_ms,
            limits,
            origins: Vec::new(),
            sets: &[],
            bail: false,
            root: self.root.clone(),
            hosts: &hosts,
            downloads: self.tree.path().join("downloads"),
            shots: self.tree.path().join("shots"),
            audits: self.tree.path().join("audits"),
            har: program.har,
            net: self.tree.path().join("net"),
            secrets: vault,
            providers: Some(&mut callback),
            sources: self.manifest.as_ref(),
            external: Some(&external),
            browser: Some(self.browser.clone()),
            host_map: &[],
            front: None,
            capture_storage: self.capture_storage,
            solver: self.solver.as_ref(),
        };
        {
            let mut run = interrupt::lock(self.shared);
            run.session_running = Some(id.to_owned());
            // A stale trip from an earlier command must not cut this
            // one's waits short: the cell resets the moment the command
            // runs.
            run.cancel.reset();
            // A cancel that arrived while the command was still being
            // vetted names it as queued: it applies now, at the first
            // boundary.
            if let Some(at) = run
                .session_precancelled
                .iter()
                .position(|target| target == id)
            {
                run.session_precancelled.remove(at);
                run.session_cancel = Some(id.to_owned());
                run.cancel.trip(webprobe_driver::CancelState::Cancel);
            }
        }
        // The command's own deadline counts from when the command
        // started (it was taken off the queue, before vetting); what is
        // left of it arms a watchdog that ends with the walk.
        let watchdog = match self.deadline_ms {
            None => None,
            Some(ms) => {
                let spent = self
                    .command_started
                    .map_or(Duration::ZERO, |at| at.elapsed());
                match arm_deadline(
                    self.shared,
                    id,
                    Duration::from_millis(ms).saturating_sub(spent),
                ) {
                    Ok(stop) => Some(stop),
                    Err(failure) => {
                        interrupt::lock(self.shared).session_running = None;
                        return self.infra(id, failure, started);
                    }
                }
            }
        };
        let walked = match self.page.as_mut() {
            Some(page) => page
                .set_command_headers(&self.command_headers)
                .map_err(|error| Failure::infra(format!("run headers: {error}")))
                .and_then(|()| exec::execute_segment(&mut execution, page, &mut self.scope)),
            None => Err(Failure::infra("the session's browser is gone".to_owned())),
        };
        drop(watchdog);
        let overran = {
            // Whatever reached this command after its last boundary is
            // spent with it: no flag it left may cut the next one short.
            let mut run = interrupt::lock(self.shared);
            run.session_running = None;
            if run.session_cancel.as_deref() == Some(id) {
                run.session_cancel = None;
                run.session_cancel_violation = false;
            }
            let flagged = run.session_command_deadline.as_deref() == Some(id);
            if flagged {
                run.session_command_deadline = None;
            }
            flagged
                || self.deadline_ms.is_some_and(|ms| {
                    self.command_started
                        .is_some_and(|at| at.elapsed() >= Duration::from_millis(ms))
                })
        };
        // The deadline is checked at each step boundary, so a last step
        // that outlived it (a long navigation, a provider call) ends the
        // walk as if it had passed: the command fails closed as
        // `command-timeout`, never `pass`.
        let walked = match walked {
            Ok(vetted) if overran => {
                self.scope.walked = vetted.events;
                Err(Failure::command_timeout(id))
            }
            other => other,
        };
        // The command's headers end with it, on every page it leaves
        // open. A page that may still send them cannot be trusted with
        // the next command, so a failure ends the session.
        let mut cleared = Ok(());
        if let Some(page) = self.page.as_mut() {
            page.park_current();
            cleared = page.set_command_headers(&[]);
        }
        let walked = match cleared {
            Err(error) => Err(Failure::infra(format!(
                "run headers: a page kept them past the command: {error}"
            ))),
            Ok(()) => walked,
        };
        let elapsed = elapsed_ms(started);
        match walked {
            Ok(vetted) => {
                let status = match self.stream(id, &vetted) {
                    Ok(status) => status,
                    // Entries a scrub could not clean are never emitted:
                    // the command ends as infrastructure, by name.
                    Err(failure) => return self.infra(id, failure, started),
                };
                let withheld = self.withhold_files();
                let mut body = self.result_body(&vetted);
                // A command that failed or errored names the step that
                // did it, so a host reports it without reading text.
                if matches!(status, Status::Fail | Status::Error)
                    && let Some(failed) = failed_step(id, &vetted)
                {
                    body["failed_step"] = failed;
                }
                // The files this command's read-back withheld, whichever
                // command saved them; earlier `result` lines were already
                // sent and cannot be recalled, so this names what they
                // list that is no longer on disk.
                body["withheld"] = json!(withheld);
                let status = self.result(id, status, status.spelling().to_owned(), body, elapsed);
                if let Some(summary) = vetted.verdict.summary() {
                    self.checks_executed += summary.counts.checks.executed();
                    self.captures_executed += summary.captures_executed;
                    self.report.captures_executed_add(summary.captures_executed);
                    self.declare(&summary.limits);
                }
                status
            }
            Err(failure) => {
                let failure = self.memory_kill(failure);
                // A read-back that withheld files before the failure still
                // applies to the session's own records.
                let _ = self.withhold_files();
                let abort = Failure::session_abort(&failure);
                let (status, cause) = match abort {
                    crate::SessionAbort::Cancelled => (Status::Interrupted, None),
                    crate::SessionAbort::Deadline => {
                        (Status::Interrupted, Some(Code::SessionTimeout))
                    }
                    // The command's own deadline is a timeout like any
                    // other: an error of that command, and the session
                    // carries on.
                    crate::SessionAbort::CommandDeadline => {
                        (Status::Error, Some(Code::CommandTimeout))
                    }
                    crate::SessionAbort::No => (Status::Infra, None),
                };
                let cancelled = abort == crate::SessionAbort::Cancelled;
                // What it did until then is told all the same. A cancelled
                // command weighs nothing, so the session does not count it.
                let walked = std::mem::take(&mut self.scope.walked);
                let mut done = webprobe_report::Run::new();
                for event in &walked {
                    self.tell(id, event, !cancelled);
                    if let Event::Step(step) = event {
                        done.push((**step).clone());
                    }
                }
                let mut message = failure.message.clone();
                if let Some(at) = self.scope.stopped.take() {
                    if at.of != self.segment {
                        message = format!(
                            "{message}, in `{}` at line {} of {}",
                            at.node, at.line, at.of
                        );
                    } else {
                        message = format!("{message}, in `{}` at line {}", at.node, at.line);
                    }
                }
                let mut extra = json!({
                    "precedence_reason": message,
                    "retryable": failure.retryable(failure.exit.retryable_default()),
                    "cancelled": cancelled,
                });
                if !cancelled {
                    extra["counts"] = counts_of(done.counts());
                    extra["elisions"] = elisions_of(done.elision_counts());
                }
                if let Some(code) = cause {
                    extra["cause"] = json!(code.spelling());
                }
                let status = self.result(id, status, message.clone(), extra, elapsed);
                if cancelled && status == Status::Interrupted {
                    self.cancelled.insert(id.to_owned());
                }
                status
            }
        }
    }

    /// Apply the files the latest read-back withheld to the session's
    /// own records: the manifest, the accumulated report, the recorded
    /// events and the run tree's recorder. Returns the withheld `rel`s.
    fn withhold_files(&mut self) -> Vec<String> {
        let withheld = std::mem::take(&mut self.scope.withheld);
        for rel in &withheld {
            for entry in self
                .capture_manifest
                .iter_mut()
                .chain(self.command_captures.iter_mut())
            {
                if entry.rel.as_deref() == Some(rel.as_str()) {
                    entry.rel = None;
                    entry.sha256 = None;
                    entry.inline = None;
                }
            }
            self.report.withhold(rel);
            for event in &mut self.events {
                if let Event::Step(step) = event {
                    step.withhold(rel);
                }
            }
            if let Some(recorder) = interrupt::lock(self.shared).recorder.as_mut() {
                recorder.withhold(rel);
            }
        }
        withheld
    }

    /// Tell one event of a walked segment: on the wire where the level
    /// takes it, in the run tree, and in the session's own records, whose
    /// report a step enters where it `counts`. The wire number of a step
    /// that was written.
    fn tell(&mut self, id: &str, event: &Event, counts: bool) -> Option<u64> {
        let admitted = self.level.admits(event.grade());
        if admitted && matches!(event, Event::Note(_) | Event::Progress(_)) {
            self.record(event);
            return None;
        }
        let mut told = None;
        if let Event::Step(step) = event
            && admitted
        {
            let vault = self.vault();
            told = self.wire.step(id, step, &vault);
        }
        // The files name the command, as the wire does.
        let mut event = event.clone();
        if let Event::Step(step) = &mut event {
            step.of_command(id);
        }
        let event = &event;
        // The run lock is released before `keep`, which takes it again to
        // read the vault.
        {
            let mut run = interrupt::lock(self.shared);
            if let Some(recorder) = run.recorder.as_mut() {
                let _ = recorder.emit(event.clone());
            }
        }
        self.keep(event);
        // A step whose infrastructure failed ends the session by its
        // command's own record; the outcome model takes no such step.
        if let Event::Step(step) = event
            && counts
            && step.code().is_none_or(|code| code.class() != Exit::Infra)
        {
            self.report.push((**step).clone());
        }
        told
    }

    /// Stream a walked segment's events, then decide its status from
    /// the exit function over its records: a segment that ran steps
    /// but no checks is a pass, not a vacuity.
    fn stream(&mut self, id: &str, vetted: &Vetted) -> Result<Status, Failure> {
        let vault = self.vault();
        let mut made = Self::command_captures(id, vetted, &vault)?;
        // A step the level keeps off the wire has no wire number: its
        // element carries no `seq`, never a segment-local one.
        for entry in &mut made {
            entry.seq = None;
        }
        for event in &vetted.events {
            let told = self.tell(id, event, true);
            // The manifest element of a step on the wire carries the
            // number the event was written under, and none when nothing
            // was written.
            if let (Event::Step(step), Some(wire_seq)) = (event, told) {
                let path = format!("cmd:{id}/{}", step.detail().path);
                if let Some(entry) = made.iter_mut().find(|entry| entry.step == path) {
                    entry.seq = Some(wire_seq);
                }
            }
        }
        // The step events carried their wire numbers; the command's
        // elements join the session's manifest.
        self.command_captures.clone_from(&made);
        self.capture_manifest.extend(made);
        let verdict = &vetted.verdict;
        Ok(match verdict.exit() {
            Exit::Pass => Status::Pass,
            Exit::Fail => Status::Fail,
            Exit::Error => Status::Error,
            Exit::Infra => Status::Infra,
            Exit::Vacuous => {
                // A setup segment that executed no check is a pass with
                // zero checks; only a segment that ran no step at all
                // is vacuous.
                let steps = verdict.summary().map_or(0, |summary| summary.counts.steps);
                if steps > 0 {
                    Status::Pass
                } else {
                    Status::Vacuous
                }
            }
            _ => Status::Infra,
        })
    }

    /// The capture manifest elements one command made, its id on each
    /// step path as the wire's step events carry it.
    /// Every entry passes the vault before it reaches the wire, the
    /// run tree or the manifest: no inline value leaves unredacted.
    fn command_captures(
        id: &str,
        vetted: &Vetted,
        vault: &SecretVault,
    ) -> Result<Vec<webprobe_report::CaptureEntry>, Failure> {
        let mut entries: Vec<webprobe_report::CaptureEntry> =
            vetted.verdict.summary().map_or_else(Vec::new, |summary| {
                summary
                    .captures
                    .iter()
                    .cloned()
                    .map(|mut entry| {
                        entry.step = format!("cmd:{id}/{}", entry.step);
                        entry
                    })
                    .collect()
            });
        vault.scrub_captures(&mut entries).map_err(|_| {
            Failure::coded(
                webprobe_report::Code::RedactionFailed,
                "secret bytes survived redaction in the capture manifest".to_owned(),
            )
        })?;
        Ok(entries)
    }

    /// The `result` payload of a walked segment: its own counts,
    /// elisions and bindings, per the wire.
    fn result_body(&mut self, vetted: &Vetted) -> Value {
        let Some(summary) = vetted.verdict.summary() else {
            return json!({ "bindings": self.scope.names() });
        };
        let mut captures: Value =
            serde_json::from_str(&webprobe_report::captures_array(&self.command_captures))
                .unwrap_or_else(|_| json!([]));
        // The capture the host named as the command's output: every
        // element of that name is marked, so a loop's iterations all
        // show, in manifest order.
        if let (Some(output), Some(elements)) = (&self.command_output, captures.as_array_mut()) {
            for element in elements {
                if element.get("name").and_then(Value::as_str) == Some(output.as_str()) {
                    element["output"] = json!(true);
                }
            }
        }
        json!({
            "counts": counts_of(summary.counts.checks),
            "elisions": elisions_of(summary.elisions),
            "bindings": self.scope.names(),
            // A segment that ran steps and no check passes: only the whole
            // session is vacuous.
            "precedence_reason": match vetted.verdict.exit() {
                Exit::Vacuous if summary.counts.steps > 0 => "pass",
                _ => vetted.verdict.reason(),
            },
            "captures": captures,
            "retryable": vetted.verdict.retryable(),
        })
    }

    /// Close the meter scope that ends at this moment and return its
    /// meters: from the end of the previous scope to now, the idle time
    /// before the command charged to it, the cumulative counters
    /// differenced so the scopes sum to the whole. `result` calls it
    /// for every command; the `reset` command (W6) takes its scope the
    /// same way, by emitting its result after its teardown.
    pub(super) fn close_command_scope(&mut self) -> Option<webprobe_report::Meters> {
        let wall = self.command_started.take().map_or(0, elapsed_ms);
        let previous = self.meter_cursor.clone()?;
        let net = self.page.as_ref().and_then(CdpPage::net_counts);
        let closed = {
            let run = interrupt::lock(self.shared);
            crate::meters::close_command_scope(&run, &previous, net, wall)
        };
        let (now, meters) = closed?;
        self.meter_cursor = Some(now);
        self.command_wall_ms += wall;
        Some(meters)
    }

    /// Emit one command's result, the last event for its id, and
    /// record it for the session's own exit.
    fn result(
        &mut self,
        id: &str,
        status: Status,
        reason: String,
        extra: Value,
        duration_ms: u64,
    ) -> Status {
        let meters = self.close_command_scope();
        // A transcript or record failure ends the command as
        // infrastructure, by name. Otherwise a secret this command bound
        // may already stand in earlier wire lines, which cannot be
        // recalled: each such line has leaked, so the command fails, and
        // the transcript is rewritten so no line is counted twice. Every
        // command arm ends here, so no leak goes unattributed.
        let (leaked, status, reason, failure) = self.wire_leaks(status, reason);
        let mut extra = extra;
        if let Some(why) = failure {
            extra = json!({ "reason": why, "retryable": true });
        }
        self.report.leak_hits(leaked);
        // The command's `cache_key`: a `run` command's, when its
        // segment reached the key, else `null`. Any command ends clean
        // state.
        let cache_key = if self.is_run {
            self.command_key.take()
        } else {
            None
        };
        self.clean = false;
        self.is_run = false;
        let mut body = json!({
            "cache_key": cache_key,
            "leaked_earlier": leaked,
            "status": status.spelling(),
            "code": status.code(),
            "exit_name": status.exit().name(),
            "cancelled": false,
            "duration_ms": duration_ms,
            "retryable": matches!(status, Status::Infra | Status::Interrupted),
        });
        if let (Some(target), Some(source)) = (body.as_object_mut(), extra.as_object()) {
            for (name, value) in source {
                target.insert(name.clone(), value.clone());
            }
        }
        // A leak, not the walk, is why such a command failed.
        if leaked > 0 && body.get("failed_step").is_none() && status == Status::Fail {
            body["precedence_reason"] = json!(reason);
        }
        // Only a result that is still interrupted says it was cancelled:
        // one the transcript turned into a failure says what it is.
        if status != Status::Interrupted {
            body["cancelled"] = json!(false);
        }
        if let Some(meters) = meters
            && let Ok(value) = serde_json::from_str(&webprobe_report::meters_object(&meters))
        {
            body["meters"] = value;
        }
        // Every result type lists its captures, an empty array when it
        // made none.
        if body.get("captures").is_none() {
            body["captures"] = json!([]);
        }
        let _ = self.wire.event("result", Some(id), body, &self.vault());
        self.records.push(CommandRecord {
            id: id.to_owned(),
            status,
            reason,
        });
        status
    }

    /// What the wire transcript says about this command: how many of its
    /// lines held a form of a secret bound during the command (`0`
    /// without a scan: no secret was bound), the status that follows,
    /// and the failure that made it infrastructure, if any.
    fn wire_leaks(
        &mut self,
        status: Status,
        reason: String,
    ) -> (u32, Status, String, Option<String>) {
        let failed = self.wire.take_failure().or_else(|| {
            std::mem::take(&mut self.scrub_failed).then(|| {
                "redaction-failed: secret bytes survived redaction in a recorded event".to_owned()
            })
        });
        if let Some(why) = failed {
            return (0, Status::Infra, why.clone(), Some(why));
        }
        let vault = self.vault();
        if vault.generation() == self.vault_mark {
            return (0, status, reason, None);
        }
        self.vault_mark = vault.generation();
        // The persisted command documents are read back against the
        // grown vault first: one that cannot be redacted is withheld,
        // and the command ends as infrastructure by name.
        if let Err(why) = self.scrub_documents() {
            return (0, Status::Infra, why.clone(), Some(why));
        }
        match self.wire.rescrub(&vault, false) {
            Ok(0) => (0, status, reason, None),
            Ok(leaked) if matches!(status, Status::Pass | Status::Vacuous) => (
                leaked,
                Status::Fail,
                format!("{leaked} earlier wire line(s) held a secret this command bound"),
                None,
            ),
            Ok(leaked) => (leaked, status, reason, None),
            Err(why) => (0, Status::Infra, why.clone(), Some(why)),
        }
    }

    /// Read every persisted command document (`session/NNNN-id.kdl`)
    /// back against the vault as it stands, and rewrite each that holds
    /// a form of a secret redacted, so no file of the run tree keeps a
    /// value a later command made secret. A document that cannot be
    /// redacted is removed, and the error names it as withheld; one that
    /// cannot be removed either is named as kept.
    pub(super) fn scrub_documents(&mut self) -> Result<(), String> {
        let vault = self.vault();
        if vault.is_empty() {
            return Ok(());
        }
        let dir = self.tree.path().join("session");
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(format!(
                    "redaction-failed: {} could not be read back: {error}",
                    dir.display()
                ));
            }
        };
        let mut withheld = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!(
                    "redaction-failed: {} could not be read back: {error}",
                    dir.display()
                )
            })?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("kdl") {
                continue;
            }
            if let Err(why) = events::scrub_document(&path, &vault) {
                let rel = format!("session/{}", entry.file_name().to_string_lossy());
                if let Err(error) = fs::remove_file(&path) {
                    return Err(format!(
                        "redaction-failed: {rel} kept secret bytes and could not be removed \
                         ({why}; {error})"
                    ));
                }
                withheld.push(rel);
            }
        }
        if withheld.is_empty() {
            Ok(())
        } else {
            withheld.sort();
            Err(format!(
                "redaction-failed: command document(s) withheld, they could not be redacted: {}",
                withheld.join(", ")
            ))
        }
    }

    /// A command the session refused before the browser: its result is
    /// `invalid`, and the refusals ride it.
    fn invalid(&mut self, id: &str, refusals: &[String]) -> Status {
        self.result(
            id,
            Status::Invalid,
            format!("{} refusals", refusals.len()),
            json!({ "refusals": refusals }),
            0,
        )
    }

    /// A command the infrastructure failed: session-fatal, so the
    /// caller ends the session after this result.
    /// A browser killed for its memory shows first as a lost connection:
    /// one more look at the lease names what ended it.
    fn memory_kill(&self, failure: Failure) -> Failure {
        if failure.code != Some(Code::BackendCrashed) {
            return failure;
        }
        let mut run = interrupt::lock(self.shared);
        if run.fault.is_none() {
            crate::lease::sample(&mut run);
        }
        match &run.fault {
            Some(fault) => Failure {
                exit: fault.exit,
                message: fault.message.clone(),
                code: fault.code,
            },
            None => failure,
        }
    }

    fn infra(&mut self, id: &str, failure: Failure, started: Instant) -> Status {
        let message = failure.message.clone();
        let duration = elapsed_ms(started);
        self.result(
            id,
            Status::Infra,
            message.clone(),
            json!({ "reason": message, "retryable": failure.retryable(true) }),
            duration,
        )
    }

    /// Declare for the session what a command or the launch declared,
    /// each once.
    fn declare(&mut self, limits: &[webprobe_report::Limitation]) {
        for limit in limits {
            if !self.report.limitations().contains(limit) {
                self.report.declare(*limit);
            }
        }
    }

    /// The end-of-session summary event's body: the whole session's
    /// records through the summary encoder, the exit the session
    /// actually takes, and the command counts beside them.
    pub(super) fn summary_body(
        &mut self,
        exit: Exit,
        reason: &str,
        meta: RunMeta,
        meters: webprobe_report::Meters,
    ) -> Result<Value, String> {
        let vault = self.vault();
        let bound = vault.len() as u32;
        let scanned = vault
            .scan(&self.events)
            .map_err(|_| "secret bytes survived redaction".to_owned())?;
        self.report.leak_hits(scanned);
        // The earlier leaks the commands counted stand beside the end
        // scan's: the summary's leak scan names them all.
        let hits = self.report.leak_hit_count();
        let leak = if bound == 0 {
            webprobe_report::LeakScan::NotApplicable
        } else if hits > 0 {
            webprobe_report::LeakScan::Hit(hits)
        } else {
            webprobe_report::LeakScan::Clean
        };
        let launched = interrupt::lock(self.shared).limits.clone();
        self.declare(&launched);
        let mut meta = meta;
        meta.leak_scan = Some(leak);
        meta.secrets_bound = Some(bound);
        let (_, mut summary) = self
            .report
            .summary(meta)
            .map_err(|why| format!("the outcome model refused the session: {why}"))?;
        // The session's manifest is every command's own elements, in
        // wire order, not the accumulated report's re-numbered ones.
        summary.captures.clone_from(&self.capture_manifest);
        vault
            .scrub_captures(&mut summary.captures)
            .map_err(|_| "secret bytes survived redaction in the capture manifest".to_owned())?;
        let mut body: Value = serde_json::from_str(&webprobe_report::summary_object(&summary))
            .map_err(|error| error.to_string())?;
        body["exit_code"] = json!(exit.code());
        body["exit_name"] = json!(exit.name());
        body["precedence_reason"] = json!(reason);
        if let Ok(value) = serde_json::from_str(&webprobe_report::meters_object(&meters)) {
            body["meters"] = value;
        }
        let mut by_status = serde_json::Map::new();
        for record in &self.records {
            let spelling = record.status.spelling();
            let count = by_status.get(spelling).and_then(Value::as_i64).unwrap_or(0);
            by_status.insert(spelling.to_owned(), json!(count + 1));
        }
        body["commands"] = json!({
            "total": self.records.len(),
            "by_status": Value::Object(by_status),
        });
        Ok(body)
    }
}

/// A result's `counts`.
fn counts_of(checks: webprobe_report::Counts) -> Value {
    json!({
        "checks": {
            "executed": checks.executed(),
            "ok": checks.ok(),
            "fail": checks.fail(),
            "warn": checks.warn(),
            "error": checks.error(),
            "not_run": checks.not_run(),
        }
    })
}

/// A result's `elisions`.
fn elisions_of(elisions: webprobe_report::ElisionCounts) -> Value {
    json!({
        "duration_waits": elisions.duration_waits,
        "optional_misses": elisions.optional_misses,
        "eval_uses": elisions.eval_uses,
        "matrix_cells_skipped": elisions.cells_skipped,
    })
}

/// How the session's command loop ended.
#[derive(Clone, Debug)]
pub(super) enum Abort {
    None,
    /// Why, and the input line it was on: 0 for none.
    Protocol(String, u64),
    InputTooLarge(u64),
    SignalLike,
    /// The client closed the end it reads, so nothing more reaches it.
    BrokenPipe,
    Deadline,
    /// A wire line could not be redacted and was withheld.
    Redaction,
    /// No command arrived within `init.idle_timeout_ms`: a clean end,
    /// judged over the commands like `close`.
    Idle,
}

/// The session's provider transport: a claimed name goes to the client
/// (one `provider_call` event, the command blocked on the `provide`
/// answer); every other declared name to the subprocess host.
struct CallbackHost<'a, 'l> {
    shared: &'a Shared,
    wire: &'a mut Wire,
    claims: &'a [String],
    subprocess: Option<&'a mut webprobe_provider::subprocess::Subprocess<'l>>,
    seq: &'a mut u64,
    /// The command in hand has a `deadline_ms` of its own.
    bounded: bool,
}

impl webprobe_provider::Host for CallbackHost<'_, '_> {
    fn call(&mut self, call: webprobe_provider::Call<'_>) -> webprobe_provider::Outcome {
        if !self.claims.iter().any(|claim| claim == call.provider) {
            return match self.subprocess.as_deref_mut() {
                Some(subprocess) => subprocess.call(call),
                None => webprobe_provider::Outcome::Unreachable(format!(
                    "the provider `{}` is neither claimed nor in a manifest",
                    call.provider
                )),
            };
        }
        *self.seq += 1;
        let id = format!("p{}", self.seq);
        let (send, recv) = std::sync::mpsc::channel::<Value>();
        interrupt::lock(self.shared).provider_answer = Some((id.clone(), send));
        let input: serde_json::Map<String, Value> = call.input.iter().cloned().collect();
        // The event belongs to the running command; the lock ends
        // before the wire writes, which may block.
        let command = interrupt::lock(self.shared).session_running.clone();
        let payload = json!({
            "call": id,
            "provider": call.provider,
            "op": call.op,
            "input": Value::Object(input),
            "deadline_ms": call.timeout_ms,
        });
        // The inputs reach the client in clear — the client is the
        // provider here, the one party that needs them; the event never
        // enters the run tree's records.
        let held = interrupt::lock(self.shared).secrets.clone();
        // The wire line is in clear; the transcript keeps it redacted,
        // and a redaction that fails there ends the command as infra.
        if self
            .wire
            .event("provider_call", command.as_deref(), payload, &held)
            .is_err()
        {
            interrupt::lock(self.shared).provider_answer = None;
            return webprobe_provider::Outcome::Unreachable(
                "the session's wire broke carrying the provider call".to_owned(),
            );
        }
        let deadline = Instant::now() + std::time::Duration::from_millis(call.timeout_ms);
        // `recv_deadline` is unstable; the remaining time is the stable
        // spelling of the same bound, and `recv_timeout` never wakes
        // spuriously.
        // The wait goes in slices, so a cancel of the running command,
        // its own `deadline_ms` or the session's timeout ends it within
        // a slice instead of at the call's own deadline.
        let mut ended = None;
        let answered = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break Err(std::sync::mpsc::RecvTimeoutError::Timeout);
            }
            match recv.recv_timeout(remaining.min(PROVIDER_WAIT_SLICE)) {
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                other => break other,
            }
            let run = interrupt::lock(self.shared);
            if run.input_ended {
                // An answer sent before the end may have come meanwhile.
                match recv.try_recv() {
                    Ok(answer) => break Ok(answer),
                    // No flag ends the command: what it waited for never
                    // came, whether or not a `close` was sent. A command
                    // with a `deadline_ms` of its own ends there instead,
                    // and the queued commands go on.
                    Err(_) if !self.bounded => {
                        ended = Some("the client's input ended");
                    }
                    Err(_) => {}
                }
            }
            let mine = |flag: &Option<String>| flag.is_some() && *flag == command;
            if run.session_deadline {
                ended = Some("the session's timeout passed");
            } else if mine(&run.session_command_deadline) {
                ended = Some("the command's deadline_ms passed");
            } else if mine(&run.session_cancel) {
                ended = Some(if run.session_cancel_violation {
                    "the session ended on a protocol violation"
                } else {
                    "the client cancelled the command"
                });
            }
            if ended.is_some() {
                break Err(std::sync::mpsc::RecvTimeoutError::Timeout);
            }
        };
        {
            let mut run = interrupt::lock(self.shared);
            run.provider_answer = None;
            if answered.is_err() {
                run.provider_unanswered.insert(id.clone());
            }
        }
        match (answered, ended) {
            (Ok(answer), _) => webprobe_provider::callback::outcome_of(&id, answer),
            // The interpreter folds this into the abort the flag names.
            (Err(_), Some(why)) => webprobe_provider::Outcome::Timeout(format!(
                "the wait for a provide for `{}` ended: {why}",
                call.provider
            )),
            (Err(_), None) => webprobe_provider::Outcome::Timeout(format!(
                "the client answered no provide for `{}` within {} ms",
                call.provider, call.timeout_ms
            )),
        }
    }

    fn via(&self, provider: &str) -> &'static str {
        if self.claims.iter().any(|claim| claim == provider) {
            "callback"
        } else {
            "subprocess"
        }
    }
}

impl Runner<'_> {
    /// Stop the session's provider subprocesses and scrub their logs,
    /// while the run tree still stands to hold the redacted log.
    pub(super) fn end_providers(&mut self) {
        if let Some(host) = self.subprocess.as_mut() {
            host.finish();
        }
    }
}

/// The session's exit over every command's outcome: a protocol
/// violation outranks everything, an abort at the client's end of input
/// counts as a signal, and the fail-closed ladder decides the rest. A
/// session that executed no check anywhere is vacuous, never green; one
/// that declared `purpose extract` is vacuous only when it executed no
/// required capture either.
/// The third member names the cause code behind the winning exit, when
/// one exists.
pub(super) fn session_exit(
    records: &[CommandRecord],
    checks_executed: usize,
    purpose: webprobe_report::Purpose,
    captures_executed: usize,
    abort: &Abort,
) -> (Exit, String, Option<webprobe_report::Code>) {
    let mut raised: Vec<(Exit, String)> = Vec::new();
    match abort {
        Abort::None | Abort::Idle => {}
        Abort::Protocol(reason, _) => raised.push((Exit::Usage, reason.clone())),
        Abort::InputTooLarge(_) => raised.push((
            Exit::Infra,
            "input-too-large: a line exceeded the cap".to_owned(),
        )),
        Abort::SignalLike => raised.push((
            Exit::Sigint,
            "interrupted at the client's end of input".to_owned(),
        )),
        Abort::BrokenPipe => raised.push((
            Exit::Sigint,
            "interrupted: the client closed the session's output".to_owned(),
        )),
        Abort::Deadline => raised.push((
            Exit::Error,
            webprobe_report::Code::SessionTimeout.spelling().to_owned(),
        )),
        Abort::Redaction => raised.push((
            Exit::Infra,
            "redaction-failed: a wire line kept secret bytes and was withheld".to_owned(),
        )),
    }
    for record in records {
        if let Some(exit) = record.status.weighs() {
            raised.push((
                exit,
                match record.id.as_str() {
                    "" => record.reason.clone(),
                    id => format!("cmd {id}: {}", record.reason),
                },
            ));
        }
    }
    // Under `purpose extract` the required captures judge the session
    // instead of the checks: checks still run and can fail, but a
    // session that captured nothing is vacuous whatever they did.
    let (judged, reason) = match purpose {
        webprobe_report::Purpose::Check => {
            (checks_executed > 0, "no check executed across the session")
        }
        webprobe_report::Purpose::Extract => (
            captures_executed > 0,
            "no required capture executed across the session",
        ),
    };
    if !judged {
        raised.push((Exit::Vacuous, reason.to_owned()));
    }
    let winner = raised
        .into_iter()
        .min_by_key(|(exit, _)| exit.rank())
        .unwrap_or((Exit::Pass, String::new()));
    // The code names the winner's cause, so it rides the verdict only
    // when the deadline entry itself decided the exit.
    let code = if matches!(abort, Abort::Deadline)
        && winner.1 == webprobe_report::Code::SessionTimeout.spelling()
    {
        Some(webprobe_report::Code::SessionTimeout)
    } else {
        None
    };
    (winner.0, winner.1, code)
}

/// Arm a command's own deadline: past `after`, if the command is still
/// the running one, its flag is set and the cancellation cell trips, so
/// the walk ends at its next boundary or armed wait with
/// `command-timeout`. Dropping the returned sender disarms it at once.
fn arm_deadline(
    shared: &Shared,
    id: &str,
    after: Duration,
) -> Result<std::sync::mpsc::Sender<()>, Failure> {
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let watched = std::sync::Arc::clone(shared);
    let target = id.to_owned();
    std::thread::Builder::new()
        .name("webprobe-command-deadline".to_owned())
        .spawn(move || {
            if let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(after) {
                let mut run = interrupt::lock(&watched);
                if run.session_running.as_deref() == Some(target.as_str()) {
                    run.session_command_deadline = Some(target);
                    run.cancel.trip(webprobe_driver::CancelState::Deadline);
                }
            }
        })
        .map(|_| stop)
        .map_err(|error| Failure::infra(format!("session: the command deadline: {error}")))
}

/// A command id as one path word.
fn file_word(id: &str) -> String {
    let mut word = String::new();
    for character in id.chars() {
        if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
            word.push(character);
        } else {
            word.push('_');
        }
    }
    if word.is_empty() {
        word.push('_');
    }
    word
}

/// Write bytes durably to a new file.
fn persist(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Diagnostics, one line each, with every place of `segment` as `place`
/// has it.
fn lines_of<'a>(
    diagnostics: impl Iterator<Item = &'a DiagnosticRecord>,
    segment: &str,
    place: &dyn Fn(u32, u32) -> (u32, u32),
) -> Vec<String> {
    // A place of the reading as the place in the file it names.
    let told = |path: Option<&str>, line: Option<u32>, column: Option<u32>| {
        let (line, column) = (line.unwrap_or(0), column.unwrap_or(0));
        let (line, column) = match path {
            Some(path) if path != segment => (line, column),
            _ => place(line, column),
        };
        format!("{line}:{column}")
    };
    diagnostics
        .map(|diagnostic| {
            format!(
                "{}: {}: {}{}",
                told(
                    diagnostic.source_path.as_deref(),
                    diagnostic.line,
                    diagnostic.col
                ),
                diagnostic.code.as_str(),
                diagnostic.message.as_deref().unwrap_or(""),
                diagnostic
                    .labels
                    .iter()
                    .map(|label| {
                        let elsewhere = label.source_path != diagnostic.source_path
                            || (label.line, label.col) != (diagnostic.line, diagnostic.col);
                        match (label.line, label.col) {
                            (Some(_), Some(_)) if elsewhere => {
                                let at = told(label.source_path.as_deref(), label.line, label.col);
                                format!(" (note: {} (at {at}))", label.message)
                            }
                            _ => format!(" (note: {})", label.message),
                        }
                    })
                    .collect::<String>()
            )
        })
        .collect()
}

/// The first step of a command's walk that failed or errored, as the
/// `result`'s `failed_step`: its position among the command's step
/// records (0-based, in execution order), its address, the node it ran,
/// its line in the segment, and its code. `None` when no step did.
fn failed_step(id: &str, vetted: &Vetted) -> Option<Value> {
    use webprobe_report::Status as StepStatus;
    let (index, step) = vetted
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Step(step) => Some(step),
            _ => None,
        })
        .enumerate()
        .find(|(_, step)| matches!(step.status(), StepStatus::Fail | StepStatus::Error))?;
    let detail = step.detail();
    Some(json!({
        "index": index,
        "path": format!("cmd:{id}/{}", detail.path),
        "node": detail.node,
        "line": detail.line,
        "label": detail.label,
        "status": step.status().spelling(),
        "code": step.code().map(Code::spelling),
    }))
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

/// A command id as it may stand inside a redaction marker
/// (`«secret:<name>»`): `%`, `«` and `»` percent-encoded, so an id
/// that holds the marker's own delimiters can neither close the marker
/// early nor collide with another id's name.
fn marker_safe(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for ch in id.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '«' => out.push_str("%C2%AB"),
            '»' => out.push_str("%C2%BB"),
            other => out.push(other),
        }
    }
    out
}
