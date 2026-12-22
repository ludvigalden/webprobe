//! The outcome script: one step, cell, condition or declaration per line.

use webprobe_report::{
    Ahead, Artifact, ArtifactKind, Capture, Cell, Check, Code, Condition, Detail, Elision,
    EvalSource, Event, Expected, LeaseProgress, Limitation, NotRunCause, NoteKind, Progress,
    Purpose, QueueOutcome, QueueProgress, Run, SecretSource, Secrets, Show, SkipReason, Status,
    Step, Value,
};

/// The check kinds as scripts spell them.
const CHECKS: [(&str, Check); 8] = [
    ("expect", Check::Expect),
    ("expect-fields-row", Check::ExpectFieldsRow),
    ("expect-focused", Check::ExpectFocused),
    ("expect-ordered", Check::ExpectOrdered),
    ("expect-same-set", Check::ExpectSameSet),
    ("repeat-until", Check::RepeatUntil),
    ("each-overflow", Check::EachOverflow),
    ("fail-guard", Check::FailGuard),
];

/// A script entry in written order: a step of the run, by index, or a
/// note event between steps.
pub(crate) enum Entry {
    Step(usize),
    Note(NoteKind, String),
    Progress(Progress),
}

/// The run and the order its steps and notes were written in.
pub(crate) struct Script {
    pub(crate) run: Run,
    pub(crate) order: Vec<Entry>,
    /// The secrets the script bound; the replay feeds them to the
    /// funnel and the leak scan.
    pub(crate) secrets: Secrets,
    /// Text artifacts the script declared, by name and content.
    pub(crate) artifacts: Vec<(String, String)>,
    /// The `queued` line: milliseconds queued and how the queue ended.
    pub(crate) queued: Option<(u64, QueueOutcome)>,
    /// The `cache-key` line's result: `Some(None)` where the inputs
    /// withhold the key.
    pub(crate) cache_key: Option<Option<String>>,
}

impl Script {
    /// Every step and note as an event, in written order.
    pub(crate) fn events(&self) -> Vec<Event> {
        self.order
            .iter()
            .map(|entry| match entry {
                Entry::Step(index) => Event::step(self.run.steps()[*index].clone()),
                Entry::Note(kind, text) => Event::note(*kind, text.clone()),
                Entry::Progress(progress) => Event::progress(progress.clone()),
            })
            .collect()
    }
}

/// Build a run from the script; an error names the 1-based line.
pub(crate) fn parse(text: &str) -> Result<Script, String> {
    let mut state = State::default();
    let mut lines = 0;
    for (index, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        lines += 1;
        let split = split(line).map_err(|why| format!("{}: {why}", index + 1))?;
        let fields: Vec<&str> = split.iter().map(String::as_str).collect();
        state
            .entry(&fields)
            .map_err(|why| format!("{}: {why}", index + 1))?;
    }
    if lines == 0 {
        return Err("0: the script names no step or condition".to_owned());
    }
    Ok(state.finish())
}

/// Whitespace-separated fields; a `"…"` span keeps its spaces and
/// loses its quotes, the same rule the fixture manifests split by.
fn split(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut open = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                open = true;
            }
            ch if quoted => field.push(ch),
            ch if ch.is_whitespace() => {
                if !field.is_empty() || open {
                    fields.push(std::mem::take(&mut field));
                    open = false;
                }
            }
            ch => field.push(ch),
        }
    }
    if quoted {
        return Err("a quote is never closed".to_owned());
    }
    if !field.is_empty() || open {
        fields.push(field);
    }
    Ok(fields)
}

/// The run so far, with the last step held back so `elision` lines can
/// still attach to it.
#[derive(Default)]
struct State {
    run: Run,
    pending: Option<Step>,
    order: Vec<Entry>,
    secrets: Secrets,
    artifacts: Vec<(String, String)>,
    queued: Option<(u64, QueueOutcome)>,
    cache_key: Option<Option<String>>,
}

impl State {
    fn finish(mut self) -> Script {
        self.flush();
        Script {
            run: self.run,
            order: self.order,
            secrets: self.secrets,
            artifacts: self.artifacts,
            queued: self.queued,
            cache_key: self.cache_key,
        }
    }

    fn flush(&mut self) {
        if let Some(step) = self.pending.take() {
            self.run.push(step);
            self.order.push(Entry::Step(self.run.steps().len() - 1));
        }
    }

    fn entry(&mut self, fields: &[&str]) -> Result<(), String> {
        if let ["elision", rest @ ..] = fields {
            let step = self
                .pending
                .take()
                .ok_or("an elision line must follow a step")?;
            self.pending = Some(step.with_elision(elision_of(rest)?));
            return Ok(());
        }
        self.flush();
        match fields {
            ["step", status, check, rest @ ..] => {
                self.pending = Some(step_of(status, check, rest)?);
            }
            ["cell", how, coords @ ..] => {
                let mut cell = Cell::new(coords.iter().map(|c| pair(c)).collect::<Result<_, _>>()?);
                match *how {
                    "run" => {}
                    "bail" => cell = cell.skipped(SkipReason::Bail),
                    "infra" => cell = cell.skipped(SkipReason::Infra),
                    other => return Err(format!("unknown cell state {other:?}")),
                }
                self.run.add_cell(cell);
            }
            ["limit", "each-truncated", items] => self.run.declare(Limitation::EachTruncated {
                items: number(items)?,
            }),
            ["limit", "append-truncated", items] => self.run.declare(Limitation::AppendTruncated {
                items: number(items)?,
            }),
            ["limit", "secret-leftover-outlived", count] => {
                self.run.declare(Limitation::SecretLeftoverOutlived {
                    count: number(count)?,
                })
            }
            ["limit", name] => self.run.declare(
                Limitation::ALL
                    .into_iter()
                    .filter(|limit| {
                        !matches!(
                            limit,
                            Limitation::EachTruncated { .. }
                                | Limitation::AppendTruncated { .. }
                                | Limitation::SecretLeftoverOutlived { .. }
                        )
                    })
                    .find(|limit| limit.spelling() == *name)
                    .ok_or_else(|| format!("unknown limitation {name:?}"))?,
            ),
            ["note", kind, text @ ..] if !text.is_empty() => {
                let kind = NoteKind::ALL
                    .into_iter()
                    .find(|note| note.spelling() == *kind)
                    .ok_or_else(|| format!("unknown note kind {kind:?}"))?;
                self.order.push(Entry::Note(kind, text.join(" ")));
            }
            ["progress", rest @ ..] => self.order.push(Entry::Progress(progress_of(rest)?)),
            ["queued", ms, outcome] => {
                if self.queued.is_some() {
                    return Err("a script has at most one queued line".to_owned());
                }
                let outcome = QueueOutcome::ALL
                    .into_iter()
                    .find(|o| o.spelling() == *outcome)
                    .ok_or_else(|| format!("unknown queue outcome {outcome:?}"))?;
                self.queued = Some((number(ms)?, outcome));
            }
            ["secret", name, source, value] => {
                let source_of = SecretSource::ALL
                    .into_iter()
                    .find(|s| s.spelling() == *source)
                    .ok_or_else(|| format!("unknown secret source {source:?}"))?;
                self.secrets.bind(name, source_of, value);
            }
            ["taint", name, derived] => {
                if !self.secrets.taint(name, derived) {
                    return Err(format!("taint names no bound secret {name:?}"));
                }
            }
            ["artifact", name, text @ ..] if !text.is_empty() => {
                self.artifacts.push(((*name).to_owned(), text.join(" ")));
            }
            ["artifact-bytes", name, count] => {
                let count: usize = count
                    .parse()
                    .map_err(|_| format!("artifact size {count:?} is not a number"))?;
                self.artifacts.push(((*name).to_owned(), "x".repeat(count)));
            }
            ["purpose", word] => self.run.set_purpose(
                Purpose::from_spelling(word).ok_or_else(|| format!("unknown purpose {word:?}"))?,
            ),
            ["cache-key", options @ ..] => {
                if self.cache_key.is_some() {
                    return Err("a script has at most one cache-key line".to_owned());
                }
                self.cache_key = Some(cache_key_of(options)?);
            }
            ["captured", count] => self.run.captures_executed_add(number(count)? as usize),
            ["usage"] => self.run.raise(Condition::Usage),
            ["refused"] => self.run.raise(Condition::Refused),
            ["infra", code] => self.run.raise(Condition::Infra(code_of(code)?)),
            ["interrupted", code] => self.run.raise(Condition::Interrupted(code_of(code)?)),
            ["leak", hits] => self.run.leak_hits(
                hits.parse()
                    .map_err(|_| format!("leak hits {hits:?} is not a number"))?,
            ),
            _ => return Err(format!("unrecognised line `{}`", fields.join(" "))),
        }
        Ok(())
    }
}

/// `step <status> <check|-> [<code>] [cell=N] [cause=C] [ms=N] [as=NAME]
/// [path=P] [node=N] [value=V] [show=S] [report=yes]`, and for a capture
/// the manifest facts: `type=T bytes=N media=M inline=TEXT
/// saved=REL:SHA256 truncated=yes withheld=yes secret=yes`, and
/// `retry=yes|no` for the step's own answer over its code's flag.
fn step_of(status: &str, check: &str, rest: &[&str]) -> Result<Step, String> {
    let mut step = Step::new(status_of(status)?, check_of(check)?);
    let mut detail = Detail::default();
    let mut coded = false;
    let mut facts = CaptureFacts::default();
    for field in rest {
        match field.split_once('=') {
            Some(("type", kind)) => facts.kind = Some(kind.to_owned()),
            Some(("bytes", count)) => facts.bytes = Some(number(count)?),
            Some(("media", media)) => facts.media = Some(media.to_owned()),
            Some(("inline", text)) => facts.inline = Some(text.to_owned()),
            Some(("saved", file)) => {
                let (rel, sha) = file
                    .split_once(':')
                    .ok_or_else(|| format!("saved={file:?} is not REL:SHA256"))?;
                facts.saved = Some((rel.to_owned(), sha.to_owned()));
            }
            Some(("truncated", "yes")) => detail.observed_truncated = true,
            Some(("withheld", "yes")) => facts.withheld = true,
            Some(("secret", "yes")) => facts.secret = true,
            Some(("retry", "yes")) => step = step.with_retryable(true),
            Some(("retry", "no")) => step = step.with_retryable(false),
            None if !coded => {
                step = step.with_code(code_of(field)?);
                coded = true;
            }
            None => return Err("a step takes at most one code".to_owned()),
            Some(("cell", n)) => {
                step = step.in_cell(usize::try_from(number(n)?).map_err(|e| e.to_string())?)
            }
            Some(("cause", cause)) => step = step.with_not_run_cause(cause_of(cause)?),
            Some(("ms", ms)) => detail.duration_ms = Some(number(ms)?),
            Some(("as", name)) => detail.capture = Some(Capture::new(name, "string", false)),
            Some(("path", path)) => detail.path = path.to_owned(),
            Some(("node", node)) => detail.node = node.to_owned(),
            Some(("label", label)) => detail.label = Some(label.to_owned()),
            Some(("value", value)) => detail.observed = Some(value.to_owned()),
            Some(("expected", operand)) => {
                // `op:value` or `op:value:tol`.
                let parts: Vec<&str> = operand.splitn(3, ':').collect();
                let [op, value, rest @ ..] = parts.as_slice() else {
                    return Err(format!("expected operand {operand:?} is not op:value"));
                };
                detail.expected = Some(Expected::new(
                    (*op).to_owned(),
                    (*value).to_owned(),
                    rest.first().map(|tol| (*tol).to_owned()),
                ));
            }
            Some(("show", show)) => {
                detail.show = Some(
                    Show::ALL
                        .into_iter()
                        .find(|s| s.spelling() == show)
                        .ok_or_else(|| format!("unknown show {show:?}"))?,
                );
            }
            Some(("report", "yes")) => step = step.reporting(),
            Some((key, _)) => return Err(format!("unknown step option {key:?}")),
        }
    }
    facts.apply(&mut detail)?;
    Ok(step.with_detail(detail))
}

/// What a script says about the capture a step bound.
#[derive(Default)]
struct CaptureFacts {
    kind: Option<String>,
    bytes: Option<u64>,
    media: Option<String>,
    inline: Option<String>,
    saved: Option<(String, String)>,
    withheld: bool,
    secret: bool,
}

impl CaptureFacts {
    fn apply(self, detail: &mut Detail) -> Result<(), String> {
        let described = self.bytes.is_some()
            || self.media.is_some()
            || self.inline.is_some()
            || self.saved.is_some();
        let Some(capture) = detail.capture.take() else {
            if described || self.kind.is_some() || self.withheld || self.secret {
                return Err("a capture fact needs `as=` first".to_owned());
            }
            return Ok(());
        };
        let name = capture.name.clone();
        let mut capture =
            Capture::new(&name, self.kind.as_deref().unwrap_or("string"), self.secret);
        if described {
            let bytes = self.bytes.unwrap_or(0);
            capture = capture.described(bytes, self.media.clone(), self.inline.map(Value::Str));
            if let Some((rel, sha)) = &self.saved {
                detail.artifacts.push(
                    Artifact::new(
                        match self.kind.as_deref() {
                            Some("screenshot") => ArtifactKind::Screenshot,
                            _ => ArtifactKind::Capture,
                        },
                        std::path::PathBuf::from(rel),
                        rel.clone(),
                        sha.clone(),
                        bytes,
                    )
                    .with_media_type(self.media),
                );
            }
        }
        capture.withheld = self.withheld;
        detail.capture = Some(capture);
        Ok(())
    }
}

/// A `progress` line's payload; the grammar is in the tool's help.
/// In `budget=` an underscore stands for a space.
fn progress_of(fields: &[&str]) -> Result<Progress, String> {
    Ok(match fields {
        ["queue", "position", n, rest @ ..] => {
            let mut ahead_of = Vec::new();
            let mut budget = None;
            for field in rest {
                match field.split_once('=') {
                    Some(("ahead", list)) => {
                        for waiter in list.split(',') {
                            let [label, purpose, class] = waiter.split('/').collect::<Vec<_>>()[..]
                            else {
                                return Err(format!("ahead entry {waiter:?} is not L/P/C"));
                            };
                            ahead_of.push(Ahead::new(label, purpose, class));
                        }
                    }
                    Some(("budget", line)) => budget = Some(line.replace('_', " ")),
                    _ => return Err(format!("unknown position option {field:?}")),
                }
            }
            Progress::Queue(QueueProgress::Position {
                position: number(n)?,
                ahead_of,
                budget,
            })
        }
        ["queue", "backfilled", by, count] => Progress::Queue(QueueProgress::Backfilled {
            by: (*by).to_owned(),
            count: number(count)?,
        }),
        ["queue", "granted", id, ms] => Progress::Queue(QueueProgress::Granted {
            id: (*id).to_owned(),
            queued_ms: number(ms)?,
        }),
        ["queue", "refused", code, message @ ..] if !message.is_empty() => {
            Progress::Queue(QueueProgress::Refused {
                code: (*code).to_owned(),
                message: message.join(" "),
            })
        }
        ["queue", "timeout", ms] => Progress::Queue(QueueProgress::Timeout {
            waited_ms: number(ms)?,
        }),
        ["lease", "granted", id] => Progress::Lease(LeaseProgress::Granted {
            id: (*id).to_owned(),
        }),
        ["lease", "released", id] => Progress::Lease(LeaseProgress::Released {
            id: (*id).to_owned(),
        }),
        ["lease", "revoked", id] => Progress::Lease(LeaseProgress::Revoked {
            id: (*id).to_owned(),
        }),
        _ => return Err(format!("unrecognised progress `{}`", fields.join(" "))),
    })
}

/// `duration-wait <ms> reason=R`, `optional-miss <code>`,
/// `eval [init-script] reason=R`.
fn elision_of(fields: &[&str]) -> Result<Elision, String> {
    let reason = |field: &str| {
        field
            .strip_prefix("reason=")
            .map(str::to_owned)
            .ok_or_else(|| format!("expected reason=…, found {field:?}"))
    };
    match fields {
        ["duration-wait", ms, why] => Ok(Elision::DurationWait {
            ms: number(ms)?,
            reason: reason(why)?,
        }),
        ["optional-miss", code] => Ok(Elision::OptionalMiss {
            code: code_of(code)?,
        }),
        ["eval", "init-script", why] => Ok(Elision::Eval {
            source: EvalSource::InitScript,
            reason: reason(why)?,
        }),
        ["eval", why] => Ok(Elision::Eval {
            source: EvalSource::Eval,
            reason: reason(why)?,
        }),
        ["matrix-cell-skipped", reason] => Ok(Elision::MatrixCellSkipped {
            reason: SkipReason::ALL
                .into_iter()
                .find(|r| r.spelling() == *reason)
                .ok_or_else(|| format!("unknown skip reason {reason:?}"))?,
        }),
        _ => Err(format!("unrecognised elision `{}`", fields.join(" "))),
    }
}

fn pair(field: &str) -> Result<(String, String), String> {
    field
        .split_once('=')
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .ok_or_else(|| format!("cell coordinate {field:?} is not key=value"))
}

fn number(word: &str) -> Result<u64, String> {
    word.parse()
        .map_err(|_| format!("{word:?} is not a number"))
}

fn status_of(word: &str) -> Result<Status, String> {
    Status::ALL
        .into_iter()
        .find(|status| status.spelling() == word)
        .ok_or_else(|| format!("unknown status {word:?}"))
}

fn check_of(word: &str) -> Result<Option<Check>, String> {
    if word == "-" {
        return Ok(None);
    }
    CHECKS
        .iter()
        .find(|(name, _)| *name == word)
        .map(|(_, check)| Some(*check))
        .ok_or_else(|| format!("unknown check {word:?}"))
}

fn cause_of(word: &str) -> Result<NotRunCause, String> {
    NotRunCause::ALL
        .into_iter()
        .find(|cause| cause.spelling() == word)
        .ok_or_else(|| format!("unknown not-run cause {word:?}"))
}

fn code_of(word: &str) -> Result<Code, String> {
    Code::ALL
        .iter()
        .copied()
        .find(|code| code.spelling() == word)
        .ok_or_else(|| format!("unknown code {word:?}"))
}

/// The `cache-key` line: `version=`, `document=`, `schema=`,
/// `browser=<class>/<engine>/<version>/<variant or ->` (or `none`),
/// `set=NAME=VALUE`, `header=NAME=VALUE`, `host-file=PATH:SHA256`, `import=PATH:SHA256`,
/// `init=SHA256` and `withhold=<fact>`,
/// each given as often as it applies.
fn cache_key_of(options: &[&str]) -> Result<Option<String>, String> {
    let mut version = None;
    let mut document = None;
    let mut schema = None;
    let mut browser: Option<Option<Vec<&str>>> = None;
    let mut sets: Vec<(String, String)> = Vec::new();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut files: Vec<(String, String)> = Vec::new();
    let mut imports: Vec<(String, String)> = Vec::new();
    let mut input = webprobe_report::CacheKeyInput {
        webprobe_version: "",
        document_sha256: "",
        schema: "",
        browser: None,
        sets: &[],
        headers: &[],
        host_files: &[],
        secret_set: false,
        env_or_provider: false,
        browser_overridden: false,
        host_mapped: false,
        profile_reused: false,
        not_clean: false,
        imports: &[],
        served: false,
        init_sha256: None,
    };
    for option in options {
        let (key, value) = option
            .split_once('=')
            .ok_or_else(|| format!("cache-key option {option:?} is not key=value"))?;
        match key {
            "version" => version = Some(value),
            "document" => document = Some(value),
            "schema" => schema = Some(value),
            "browser" if value == "none" => browser = Some(None),
            "browser" => {
                let parts: Vec<&str> = value.split('/').collect();
                if parts.len() != 4 {
                    return Err(format!(
                        "browser {value:?} is not class/engine/version/variant"
                    ));
                }
                browser = Some(Some(parts));
            }
            "set" => {
                let (name, text) = value
                    .split_once('=')
                    .ok_or_else(|| format!("set {value:?} is not NAME=VALUE"))?;
                sets.push((name.to_owned(), text.to_owned()));
            }
            "header" => {
                let (name, text) = value
                    .split_once('=')
                    .ok_or_else(|| format!("header {value:?} is not NAME=VALUE"))?;
                headers.push((name.to_owned(), text.to_owned()));
            }
            "host-file" => {
                let (path, digest) = value
                    .rsplit_once(':')
                    .ok_or_else(|| format!("host-file {value:?} is not PATH:SHA256"))?;
                files.push((path.to_owned(), digest.to_owned()));
            }
            "import" => {
                let (path, digest) = value
                    .rsplit_once(':')
                    .ok_or_else(|| format!("import {value:?} is not PATH:SHA256"))?;
                imports.push((path.to_owned(), digest.to_owned()));
            }
            "init" => input.init_sha256 = Some(value),
            "withhold" => match value {
                "served" => input.served = true,
                "secret-set" => input.secret_set = true,
                "env-or-provider" => input.env_or_provider = true,
                "browser-override" => input.browser_overridden = true,
                "host-map" => input.host_mapped = true,
                "profile-reuse" => input.profile_reused = true,
                "not-clean" => input.not_clean = true,
                other => return Err(format!("unknown withheld fact {other:?}")),
            },
            other => return Err(format!("unknown cache-key option {other:?}")),
        }
    }
    input.webprobe_version = version.ok_or("cache-key needs version=")?;
    input.document_sha256 = document.ok_or("cache-key needs document=")?;
    input.schema = schema.ok_or("cache-key needs schema=")?;
    input.browser =
        browser
            .ok_or("cache-key needs browser=")?
            .map(|parts| webprobe_report::BrowserPin {
                class: parts[0],
                engine: parts[1],
                version: parts[2],
                variant: (parts[3] != "-").then_some(parts[3]),
            });
    input.sets = &sets;
    input.headers = &headers;
    input.host_files = &files;
    input.imports = &imports;
    Ok(webprobe_report::cache_key(&input))
}
