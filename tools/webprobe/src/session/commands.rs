//! The session's commands: one segment's way from the wire to a
//! per-command result, the session scope it binds into, and the whole
//! session's records the exit and summary come from.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{Value, json};
use webprobe_driver::{BrowserDriver as _, CdpPage};
use webprobe_kdl::{Item, Reading};
use webprobe_plan::{FORBIDDEN, PROBE_LEVEL};
use webprobe_report::{Code, Event, Exit, Level, RunMeta, RunTree, SecretVault};

use crate::exec;
use crate::interrupt::{self, Shared};
use crate::session::events::Wire;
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
    pub(super) is_run: bool,
}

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

    /// One `run` command: bind its `set` values, then the segment
    /// pipeline.
    pub(super) fn run(&mut self, id: &str, kdl: &str, set: &[(String, String, bool)]) -> Status {
        self.command_started = Some(Instant::now());
        self.vault_mark = self.vault().generation();
        self.is_run = true;
        self.command_key = None;
        self.command_secret = set.iter().any(|(_, _, secret)| *secret);
        self.command_sets = set
            .iter()
            .filter(|(_, _, secret)| !secret)
            .map(|(name, value, _)| (name.clone(), value.clone()))
            .collect();
        // A wire `set` binds like a document `set`: it persists, and it
        // may replace a name an earlier command persisted. The scope as
        // it stood comes back if the segment never ran.
        let before = self.scope.clone();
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
            .collect();
        if !short.is_empty() {
            return self.invalid(id, &short);
        }
        for (name, value, secret) in set {
            if *secret {
                self.vault()
                    .bind(name, webprobe_report::SecretSource::Param, value);
            }
            self.scope.bind(name, value, *secret);
        }
        let status = self.segment(id, kdl);
        if status == Status::Invalid {
            self.scope = before;
        }
        status
    }

    /// One `op` command: lower the typed op to its KDL node, then the
    /// segment pipeline over the lowered text.
    pub(super) fn op(
        &mut self,
        id: &str,
        op: &str,
        args: &[(String, Value)],
        children: &[Value],
    ) -> Status {
        self.command_started = Some(Instant::now());
        self.vault_mark = self.vault().generation();
        self.is_run = false;
        self.command_key = None;
        match lower::op(&self.table, op, args, children) {
            Ok(text) => self.segment(id, &text),
            Err(error) => self.invalid(id, &[format!("op {op:?}: {error}")]),
        }
    }

    /// One `vars` command: read bindings back, their secrets redacted.
    pub(super) fn vars(&mut self, id: &str, names: &[String]) -> Status {
        self.command_started = Some(Instant::now());
        self.vault_mark = self.vault().generation();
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

    /// The segment pipeline both `run` and `op` walk: persist, accept,
    /// vet against the session's root, execute against the live
    /// browser, and decide the command.
    fn segment(&mut self, id: &str, text: &str) -> Status {
        self.ordinal += 1;
        let started = Instant::now();
        let name = format!("{:04}-{}.kdl", self.ordinal, file_word(id));
        // The segment persists before it is vetted, whatever it holds.
        let path = self.tree.path().join("session").join(&name);
        if let Err(error) = persist(&path, text.as_bytes()) {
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
        let wrapper = webprobe_plan::wrap(text, &self.scope.names(), implicit_page);
        // The read copy kdlith reads, in the session's root so the
        // segment's imports resolve there.
        let copy = self.root.join(format!(
            ".webprobe-input-{}-{}.kdl",
            self.tree.id(),
            self.ordinal
        ));
        // The copy's slot discipline: the slot holds the path from
        // before the file exists until after it is removed, but the
        // run lock is never held across the read itself — the reader
        // takes it for its own staging.
        interrupt::lock(self.shared).read_copy = Some(copy.clone());
        let read = stage(&copy, wrapper.as_bytes())
            .map_err(|error| {
                Failure::coded(
                    Code::PersistenceFailed,
                    format!("{}: {error}", copy.display()),
                )
            })
            .and_then(|()| crate::document::read(&copy, self.tree.id(), self.shared));
        let reading = {
            let removal = interrupt::lock(self.shared)
                .read_copy
                .take()
                .map(|path| fs::remove_file(&path));
            match removal {
                Some(Err(error)) => Err(Failure::coded(
                    Code::PersistenceFailed,
                    format!("{}: {error}", copy.display()),
                )),
                _ => read,
            }
        };
        let reading = match reading {
            Ok(reading) => reading,
            Err(failure) => return self.infra(id, failure, started),
        };
        if reading.failed() {
            return self.invalid(id, &refusals_of(&reading));
        }
        let lowered = webprobe_plan::lower_segment(
            &reading,
            &self.root,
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
                            "{}:{}: {}: {}",
                            refusal.site.line,
                            refusal.site.column,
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
        // A segment holds no `guard` header; it runs under the session's.
        program.guards = self.guards;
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
        let hosts = match exec::host::read(&program, &self.root, &carried) {
            Ok(hosts) => hosts,
            Err(refusals) => {
                let said: Vec<String> = refusals
                    .iter()
                    .map(|refusal| {
                        format!(
                            "{}:{}: {}: {}",
                            refusal.site.line,
                            refusal.site.column,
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
                secret_set: self.command_secret,
                browser: self.cache_browser.as_ref(),
                browser_overridden: self.browser_overridden,
                served: self.served,
                imports: imports.as_deref(),
                init_sha256: &self.init_digest,
                not_clean: !self.clean,
            });
        }
        let shown = copy.to_string_lossy().into_owned();
        let files = crate::host_files(&hosts, &|path: &str| {
            if path == shown {
                format!("session/{name}")
            } else {
                path.to_owned()
            }
        });
        if !files.is_empty()
            && let Err(failure) =
                crate::run::record(self.shared, |provenance| provenance.add_host_files(files))
        {
            return self.infra(id, failure, started);
        }
        // The segment's provider calls against the client's claims and
        // the discovered manifest — the session's vet is per command,
        // but the refusal is the same one a run sees before its lease.
        let calls = exec::provider_calls(&program.body);
        if !calls.is_empty() {
            if !self.manifest_tried {
                self.manifest_tried = true;
                if let Some(source) = webprobe_provider::manifest::discover(None, &self.root) {
                    match crate::load_manifest(&source, &self.root, self.shared, self.tree.id()) {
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
                            return self.invalid(id, &[format!("the provider manifest: {why}")]);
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
                        "{}:{}: provider-undeclared: `provider {name}` names a provider no \
                         session claim or manifest entry declares",
                        site.line, site.column
                    )
                })
                .collect();
            if !undeclared.is_empty() {
                return self.invalid(id, &undeclared);
            }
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
            external: Some(&external),
            browser: Some(self.browser.clone()),
            host_map: &[],
            front: None,
            capture_storage: self.capture_storage,
        };
        interrupt::lock(self.shared).session_running = Some(id.to_owned());
        // A stale trip from an earlier command must not cut this one's
        // waits short: the cell resets the moment the command runs.
        interrupt::lock(self.shared).cancel.reset();
        let walked = match self.page.as_mut() {
            Some(page) => exec::execute_segment(&mut execution, page, &mut self.scope),
            None => Err(Failure::infra("the session's browser is gone".to_owned())),
        };
        interrupt::lock(self.shared).session_running = None;
        if let Some(page) = self.page.as_mut() {
            page.park_current();
        }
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
                }
                status
            }
            Err(failure) => {
                // A read-back that withheld files before the failure still
                // applies to the session's own records.
                let _ = self.withhold_files();
                let status = match Failure::session_abort(&failure) {
                    crate::SessionAbort::Cancelled | crate::SessionAbort::Deadline => {
                        Status::Interrupted
                    }
                    crate::SessionAbort::No => Status::Infra,
                };
                let message = failure.message.clone();
                self.result(
                    id,
                    status,
                    message.clone(),
                    json!({
                        "precedence_reason": message,
                        "retryable": failure.retryable(failure.exit.retryable_default()),
                    }),
                    elapsed,
                )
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
            match event {
                Event::Step(step) => {
                    if self.level.admits(event.grade()) {
                        // The manifest element of a step on the wire
                        // carries the number the event was written under,
                        // and none when nothing was written.
                        if let Some(wire_seq) = self.wire.step(id, step, &vault) {
                            let path = format!("cmd:{id}/{}", step.detail().path);
                            if let Some(entry) = made.iter_mut().find(|entry| entry.step == path) {
                                entry.seq = Some(wire_seq);
                            }
                        }
                    }
                    {
                        let mut run = interrupt::lock(self.shared);
                        if let Some(recorder) = run.recorder.as_mut() {
                            let _ = recorder.emit(event.clone());
                        }
                    }
                    self.keep(event);
                    self.report.push((**step).clone());
                }
                other @ (Event::Note(_) | Event::Progress(_))
                    if self.level.admits(other.grade()) =>
                {
                    self.record(other);
                }
                other => {
                    let mut run = interrupt::lock(self.shared);
                    if let Some(recorder) = run.recorder.as_mut() {
                        let _ = recorder.emit(other.clone());
                    }
                    self.keep(other);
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
        let captures: Value =
            serde_json::from_str(&webprobe_report::captures_array(&self.command_captures))
                .unwrap_or_else(|_| json!([]));
        let checks = summary.counts.checks;
        let elisions = summary.elisions;
        json!({
            "counts": {
                "checks": {
                    "executed": checks.executed(),
                    "ok": checks.ok(),
                    "fail": checks.fail(),
                    "warn": checks.warn(),
                    "error": checks.error(),
                    "not_run": checks.not_run(),
                }
            },
            "elisions": {
                "duration_waits": elisions.duration_waits,
                "optional_misses": elisions.optional_misses,
                "eval_uses": elisions.eval_uses,
                "matrix_cells_skipped": elisions.cells_skipped,
            },
            "bindings": self.scope.names(),
            "precedence_reason": vetted.verdict.reason(),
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
            "duration_ms": duration_ms,
            "retryable": matches!(status, Status::Infra | Status::Interrupted),
        });
        if let (Some(target), Some(source)) = (body.as_object_mut(), extra.as_object()) {
            for (name, value) in source {
                target.insert(name.clone(), value.clone());
            }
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

/// How the session's command loop ended.
#[derive(Clone, Debug)]
pub(super) enum Abort {
    None,
    Protocol(String),
    InputTooLarge,
    SignalLike,
    Deadline,
    /// A wire line could not be redacted and was withheld.
    Redaction,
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
        let remaining = deadline.saturating_duration_since(Instant::now());
        let answered = if remaining.is_zero() {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        } else {
            recv.recv_timeout(remaining)
        };
        interrupt::lock(self.shared).provider_answer = None;
        match answered {
            Ok(answer) => webprobe_provider::callback::outcome_of(&id, answer),
            Err(_) => webprobe_provider::Outcome::Timeout(format!(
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
        Abort::None => {}
        Abort::Protocol(reason) => raised.push((Exit::Usage, reason.clone())),
        Abort::InputTooLarge => raised.push((
            Exit::Infra,
            "input-too-large: a line exceeded the cap".to_owned(),
        )),
        Abort::SignalLike => raised.push((
            Exit::Sigint,
            "interrupted at the client's end of input".to_owned(),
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
            raised.push((exit, format!("cmd {}: {}", record.id, record.reason)));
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

/// Create the read copy kdlith reads.
fn stage(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// A refused read's diagnostics, one line each.
fn refusals_of(reading: &Reading<Item>) -> Vec<String> {
    reading
        .diagnostics()
        .iter()
        .map(|diagnostic| {
            format!(
                "{}:{}: {}: {}",
                diagnostic.line.unwrap_or(0),
                diagnostic.col.unwrap_or(0),
                diagnostic.code.as_str(),
                diagnostic.message.as_deref().unwrap_or("")
            )
        })
        .collect()
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}
