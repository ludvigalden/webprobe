//! The session wire's framing: bounded line reading on a
//! dedicated thread, command parsing, and the violations.

use std::collections::HashSet;
use std::io::{BufRead, Read};
use std::sync::mpsc::Sender;

use serde_json::Value;
use webprobe_kdl::types::{ExternalMode, GuardMode};
use webprobe_plan::Guards;

use crate::interrupt::{self, Shared};
use crate::session::commands::RunCommand;

/// The most bytes one command line may hold: kdlith's per-document
/// source cap, so a fragment never exceeds what the reader would read.
pub(super) const LINE_CAP: usize = 16 * 1024 * 1024;

/// `init.capture_storage`: `{"mode": "inline"|"artifacts", "min_bytes": N}`,
/// the default `inline` with 4096 when absent. A mode, a bound or a key
/// outside that is a violation, never a silent default.
fn capture_storage_of(value: Option<&Value>) -> Result<webprobe_plan::CaptureStorage, String> {
    let mut storage = webprobe_plan::CaptureStorage::default();
    let Some(value) = value else {
        return Ok(storage);
    };
    let object = value
        .as_object()
        .ok_or_else(|| "init capture_storage is no object".to_owned())?;
    for key in object.keys() {
        if key != "mode" && key != "min_bytes" {
            return Err(format!(
                "init capture_storage names the unknown key {key:?}"
            ));
        }
    }
    match object.get("mode").and_then(Value::as_str) {
        Some("inline") => storage.artifacts = false,
        Some("artifacts") => storage.artifacts = true,
        Some(other) => {
            return Err(format!(
                "init capture_storage mode {other:?} is neither \"inline\" nor \"artifacts\""
            ));
        }
        None => return Err("init capture_storage names no mode".to_owned()),
    }
    if let Some(bound) = object.get("min_bytes") {
        let bytes = bound
            .as_u64()
            .filter(|bytes| *bytes <= webprobe_plan::policy::CAPTURE_MIN_BYTES_MAX)
            .ok_or_else(|| {
                format!(
                    "init capture_storage min_bytes is not an integer from 0 to {}",
                    webprobe_plan::policy::CAPTURE_MIN_BYTES_MAX
                )
            })?;
        storage.min_bytes = bytes;
    }
    Ok(storage)
}

/// The longest a command id may be.
const ID_MAX: usize = 128;

/// One command off the wire, framing-checked.
#[derive(Clone, Debug)]
pub(super) enum In {
    Init {
        id: String,
        version: u64,
        class: Option<String>,
        reserve: Option<(Option<u64>, Option<u64>)>,
        root: Option<String>,
        label: Option<String>,
        purpose: webprobe_report::Purpose,
        providers: Vec<String>,
        level: Option<String>,
        timeout_ms: Option<u64>,
        idle_timeout_ms: Option<u64>,
        ignore_https_errors: bool,
        guards: Guards,
        serve: Vec<(String, String)>,
        capture_storage: webprobe_plan::CaptureStorage,
    },
    Run {
        id: String,
        run: RunCommand,
    },
    Op {
        id: String,
        op: String,
        args: Vec<(String, Value)>,
        children: Vec<Value>,
        deadline_ms: Option<u64>,
    },
    /// Back to clean state between unrelated fetches: every page and
    /// context closed, the jar, storage, routes and variables gone, the
    /// browser and the lease kept. `keep_jar` is parsed so that asking
    /// for it is refused by name, never ignored.
    Reset {
        id: String,
        keep_jar: bool,
    },
    Vars {
        id: String,
        names: Vec<String>,
    },
    Cancel {
        id: String,
        target: String,
    },
    /// The id was framing-checked on the way in; nothing after the
    /// loop reads it.
    Close,
}

/// What the reader thread hands the session loop.
pub(super) enum Msg {
    Command(Box<In>),
    /// The client closed its side: the contract's release path.
    Eof,
    /// A `provide` answer the reader routed to the waiting provider
    /// call; the loop only notes that the line was no command.
    Answered,
    /// A protocol violation: the session exits 6 once it has released.
    Violation {
        reason: String,
        line: u64,
    },
    /// A line past the cap: `input-too-large`, never truncation.
    Overflow {
        line: u64,
    },
}

/// Read stdin's lines on this thread, forever: the session ends when
/// the channel closes or the input does. A cancel for the command now
/// running is applied at once (the interpreter reads it at its next
/// step boundary); a cancel for anything else is a violation, and any
/// violation or overflow also cancels a running command, which the
/// wire says is aborted.
pub(super) fn read(shared: &Shared, send: Sender<Msg>) {
    let mut stdin = std::io::stdin().lock();
    let mut reader = std::io::BufReader::new(stdin.by_ref());
    let mut seen: HashSet<String> = HashSet::new();
    let mut line_no = 0_u64;
    let mut opened = false;
    loop {
        line_no += 1;
        let line = match bounded_line(&mut reader) {
            Ok(None) => {
                interrupt::lock(shared).input_ended = true;
                let _ = send.send(Msg::Eof);
                return;
            }
            Ok(Some(line)) => line,
            Err(()) => {
                cancel_running(shared);
                let _ = send.send(Msg::Overflow { line: line_no });
                return;
            }
        };
        // A byte replaced would reach the page as another value.
        let parsed = String::from_utf8(line)
            .map_err(|_| "a line is not UTF-8".to_owned())
            .and_then(|line| parse(&line, &mut seen, shared));
        let message = match parsed {
            Ok(Msg::Command(command)) if opened && matches!(*command, In::Init { .. }) => {
                Msg::Violation {
                    reason: "init arrives twice".to_owned(),
                    line: line_no,
                }
            }
            Ok(message) => {
                opened = true;
                message
            }
            Err(reason) => Msg::Violation {
                reason,
                line: line_no,
            },
        };
        if matches!(message, Msg::Violation { .. }) {
            cancel_running(shared);
        }
        if send.send(message).is_err() {
            return;
        }
    }
}

/// A desynchronised channel (a violation, or a line past the cap)
/// stops the running command's walk: the boundary flag first, then the
/// token, so a wait that observes the trip always finds the flag that
/// spells the failure. A cancel trips its own target in `parse`.
fn cancel_running(shared: &Shared) {
    let mut run = interrupt::lock(shared);
    if let Some(running) = run.session_running.clone() {
        run.session_cancel = Some(running);
        run.session_cancel_violation = true;
        run.cancel.trip(webprobe_driver::CancelState::Cancel);
    }
}

/// One line without its newline, refused past the cap. `Ok(None)` is end
/// of input, and an empty line is not; `Err(())` is a line longer than
/// the cap, which the caller must refuse exactly as loudly as a read
/// failure it cannot diagnose further.
fn bounded_line(reader: &mut impl BufRead) -> Result<Option<Vec<u8>>, ()> {
    let mut bytes: Vec<u8> = Vec::new();
    let mut ended = false;
    while !ended {
        let (take, newline) = {
            let available = reader.fill_buf().map_err(|_| ())?;
            if available.is_empty() {
                // End of input without the newline: the line still
                // counts.
                return Ok((!bytes.is_empty()).then_some(bytes));
            }
            match available.iter().position(|byte| *byte == b'\n') {
                Some(at) => (at + 1, true),
                None => (available.len(), false),
            }
        };
        if take > 0 && bytes.len() + take > LINE_CAP {
            return Err(());
        }
        {
            let available = reader.fill_buf().map_err(|_| ())?;
            let piece = if newline {
                &available[..take - 1]
            } else {
                &available[..take]
            };
            bytes.extend_from_slice(piece);
        }
        reader.consume(take);
        ended = newline;
    }
    Ok(Some(bytes))
}

/// Parse and framing-check one line. Every command carries `v` and a
/// client-unique `id`; a reused id is a violation.
fn parse(line: &str, seen: &mut HashSet<String>, shared: &Shared) -> Result<Msg, String> {
    if line.trim().is_empty() {
        return Err("an empty line is no command".to_owned());
    }
    let value: Value = serde_json::from_str(line).map_err(|error| format!("not JSON: {error}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "a command is one JSON object".to_owned())?;
    let version = object.get("v").and_then(Value::as_i64);
    if version != Some(1) {
        return Err(format!("v is {version:?}, not 1"));
    }
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| "the command names no type".to_owned())?
        .to_owned();
    if kind == "provide" {
        // An answer, judged against the call the interpreter holds;
        // anything else is a desynchronised channel.
        let call = object
            .get("call")
            .and_then(Value::as_str)
            .ok_or_else(|| "provide names no call".to_owned())?
            .to_owned();
        let sender = {
            let mut run = interrupt::lock(shared);
            if run.provider_unanswered.remove(&call) {
                return Ok(Msg::Answered);
            }
            match &run.provider_answer {
                Some((pending, sender)) if *pending == call => sender.clone(),
                _ => {
                    return Err(format!(
                        "provide names {call:?}, which is no provider call waiting for an answer"
                    ));
                }
            }
        };
        // A call that ended meanwhile is answered as one that had ended.
        let _ = sender.send(value);
        return Ok(Msg::Answered);
    }
    if kind == "cancel" {
        // A cancel names a command this session already read: the one
        // running now is stopped at its next step boundary (or inside
        // an armed wait); one still queued is noted, and the loop
        // answers it as interrupted without running it; one already
        // finished is past cancelling, and the cancel's own result says
        // it applied to nothing. A target never read is a
        // desynchronised channel. The cancel's own id must be fresh.
        let id = id_of(object)?;
        let target = object
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| "cancel names no target".to_owned())?
            .to_owned();
        if !seen.contains(&target) {
            return Err(format!(
                "cancel names {target:?}, which is no command this session read"
            ));
        }
        if !seen.insert(id.clone()) {
            return Err(format!("the id {id:?} was already used"));
        }
        let mut run = interrupt::lock(shared);
        if run.session_running.as_deref() == Some(target.as_str()) {
            run.session_cancel = Some(target.clone());
            run.cancel.trip(webprobe_driver::CancelState::Cancel);
        } else if !run.session_precancelled.contains(&target) {
            run.session_precancelled.push(target.clone());
        }
        drop(run);
        return Ok(Msg::Command(Box::new(In::Cancel { id, target })));
    }
    let id = id_of(object)?;
    if !seen.insert(id.clone()) {
        return Err(format!("the id {id:?} was already used"));
    }
    let command = match kind.as_str() {
        "init" => In::Init {
            id,
            version: object
                .get("version")
                .and_then(Value::as_u64)
                .ok_or_else(|| match object.get("version") {
                    Some(_) => "init.version must be the integer 1".to_owned(),
                    None => "init names no version".to_owned(),
                })?,
            class: text_of(object, "init", "class")?,
            reserve: match object.get("reserve") {
                None => None,
                Some(entry) => {
                    let entry = entry
                        .as_object()
                        .ok_or_else(|| "reserve is no object".to_owned())?;
                    Some((
                        count_of(entry, "init reserve", "memory_mib")?,
                        count_of(entry, "init reserve", "cores")?,
                    ))
                }
            },
            root: text_of(object, "init", "root")?,
            label: text_of(object, "init", "label")?,
            purpose: match object.get("purpose") {
                None => webprobe_report::Purpose::Check,
                Some(Value::String(word)) => webprobe_report::Purpose::from_spelling(word)
                    .ok_or_else(|| {
                        format!("init purpose {word:?} is neither \"check\" nor \"extract\"")
                    })?,
                Some(_) => return Err("init purpose is no string".to_owned()),
            },
            providers: match object.get("providers") {
                None => Vec::new(),
                Some(names) => texts_of(names, "init providers")?,
            },
            level: text_of(object, "init", "level")?,
            timeout_ms: positive_ms(object, "init", "timeout_ms")?,
            idle_timeout_ms: positive_ms(object, "init", "idle_timeout_ms")?,
            ignore_https_errors: match object.get("ignore_https_errors") {
                None => false,
                Some(Value::Bool(flag)) => *flag,
                Some(_) => return Err("init ignore_https_errors is no boolean".to_owned()),
            },
            guards: guards_of(object.get("guard"))?,
            capture_storage: capture_storage_of(object.get("capture_storage"))?,
            serve: match object.get("serve") {
                None => Vec::new(),
                Some(entry) => {
                    let map = entry
                        .as_object()
                        .ok_or_else(|| "init serve is no object".to_owned())?;
                    let mut out = Vec::new();
                    for (name, dir) in map {
                        let dir = dir
                            .as_str()
                            .ok_or_else(|| format!("init serve {name} is no string"))?;
                        out.push((name.clone(), dir.to_owned()));
                    }
                    out
                }
            },
        },
        "run" => In::Run {
            run: RunCommand {
                kdl: object
                    .get("kdl")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "run names no kdl".to_owned())?
                    .to_owned(),
                set: values_of(object.get("set"), "set")?,
                deadline_ms: positive_ms(object, "run", "deadline_ms")?,
                output: match text_of(object, "run", "output")? {
                    Some(name) if name.is_empty() => {
                        return Err("run output names no capture".to_owned());
                    }
                    other => other,
                },
                headers: headers_of(object.get("headers"))?,
                reset: match object.get("reset") {
                    None => false,
                    Some(Value::Bool(flag)) => *flag,
                    Some(_) => return Err("run reset is no boolean".to_owned()),
                },
            },
            id,
        },
        "op" => In::Op {
            op: object
                .get("op")
                .and_then(Value::as_str)
                .ok_or_else(|| "op names no op".to_owned())?
                .to_owned(),
            args: match object.get("args") {
                None => Vec::new(),
                Some(Value::Object(map)) => map
                    .into_iter()
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect(),
                Some(_) => return Err("op args is no object".to_owned()),
            },
            children: match object.get("children") {
                None => Vec::new(),
                Some(Value::Array(children)) => children.clone(),
                Some(_) => return Err("op children is no array".to_owned()),
            },
            deadline_ms: positive_ms(object, "op", "deadline_ms")?,
            id,
        },
        "reset" => In::Reset {
            keep_jar: match object.get("keep_jar") {
                None => false,
                Some(Value::Bool(flag)) => *flag,
                Some(_) => return Err("reset keep_jar is no boolean".to_owned()),
            },
            id,
        },
        "vars" => In::Vars {
            names: texts_of(
                object
                    .get("names")
                    .ok_or_else(|| "vars names no names".to_owned())?,
                "vars names",
            )?,
            id,
        },
        "close" => In::Close,
        other => return Err(format!("no command type is named {other:?}")),
    };
    Ok(Msg::Command(Box::new(command)))
}

/// An optional millisecond bound: absent, or a whole number from 1 to
/// [`MS_MAX`]. Anything else is a violation, never a silent default.
fn positive_ms(
    object: &serde_json::Map<String, Value>,
    command: &str,
    key: &str,
) -> Result<Option<u64>, String> {
    match object.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .filter(|ms| (1..=MS_MAX).contains(ms))
            .map(Some)
            .ok_or_else(|| format!("{command} {key} is not a whole number from 1 to {MS_MAX}")),
    }
}

/// An optional text field: absent, or a string. Any other type is a
/// violation, never read as absent.
fn text_of(
    object: &serde_json::Map<String, Value>,
    command: &str,
    key: &str,
) -> Result<Option<String>, String> {
    match object.get(key) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("{command} {key} is no string")),
    }
}

/// An optional count: absent, or a whole number, zero or more.
fn count_of(
    object: &serde_json::Map<String, Value>,
    command: &str,
    key: &str,
) -> Result<Option<u64>, String> {
    match object.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{command} {key} is not a whole number, zero or more")),
    }
}

/// An array of strings; an entry of any other type is a violation,
/// never dropped.
fn texts_of(value: &Value, what: &str) -> Result<Vec<String>, String> {
    let entries = value
        .as_array()
        .ok_or_else(|| format!("{what} is no array"))?;
    entries
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{what} holds an entry that is no string"))
        })
        .collect()
}

/// The longest any millisecond bound on the wire may be: 24 hours, the
/// session's own lifetime ceiling.
pub(super) const MS_MAX: u64 = 24 * 60 * 60 * 1000;

/// The command id: a string of at most [`ID_MAX`] bytes.
fn id_of(object: &serde_json::Map<String, Value>) -> Result<String, String> {
    let id = object
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| "the command names no id".to_owned())?;
    if id.is_empty() {
        return Err("the command's id is empty".to_owned());
    }
    if id.len() > ID_MAX {
        return Err(format!("the command's id is longer than {ID_MAX} bytes"));
    }
    Ok(id.to_owned())
}

/// The `headers` map of a `run`, read as a `set` map is. A header's name
/// is case-insensitive, so two spellings of one name are a violation:
/// which of them would be sent is not the client's to guess.
fn headers_of(headers: Option<&Value>) -> Result<Vec<(String, String, bool)>, String> {
    let headers = values_of(headers, "headers")?;
    let mut names = HashSet::new();
    match headers
        .iter()
        .find(|(name, _, _)| !names.insert(name.to_ascii_lowercase()))
    {
        Some((name, _, _)) => Err(format!("headers names {name:?} twice")),
        None => Ok(headers),
    }
}

/// One map of name to value, or the secret envelope: a `set`, or a
/// `run`'s `headers`.
fn values_of(values: Option<&Value>, what: &str) -> Result<Vec<(String, String, bool)>, String> {
    let Some(values) = values else {
        return Ok(Vec::new());
    };
    let map = values
        .as_object()
        .ok_or_else(|| format!("{what} is no object"))?;
    let mut out = Vec::new();
    for (name, value) in map {
        let (value, secret) = match value {
            Value::String(text) => (text.clone(), false),
            Value::Number(number) => (number.to_string(), false),
            Value::Bool(flag) => (flag.to_string(), false),
            Value::Object(envelope) => {
                let secret = match envelope.get("secret") {
                    None => false,
                    Some(Value::Bool(flag)) => *flag,
                    Some(_) => return Err(format!("{what} {name:?} secret is no boolean")),
                };
                let text = envelope
                    .get("value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("{what} {name:?} envelopes no value"))?;
                (text.to_owned(), secret)
            }
            _ => return Err(format!("{what} {name:?} holds no value that binds")),
        };
        out.push((name.clone(), value, secret));
    }
    Ok(out)
}

/// The init `guard` object, keyed and defaulted as the header `guard`.
/// An unknown key or mode is a violation: a misspelled tripwire never
/// silently stands down.
fn guards_of(value: Option<&Value>) -> Result<Guards, String> {
    let mut guards = Guards::default();
    let Some(value) = value else {
        return Ok(guards);
    };
    let object = value
        .as_object()
        .ok_or_else(|| "init guard is no object".to_owned())?;
    for (key, mode) in object {
        let word = mode
            .as_str()
            .ok_or_else(|| format!("init guard {key} is no string"))?;
        let unknown = || format!("init guard {key} {word:?} is no mode it takes");
        let mode_of = || {
            GuardMode::MEMBERS
                .iter()
                .find(|(spelled, _)| *spelled == word)
                .map(|(_, mode)| *mode)
                .ok_or_else(unknown)
        };
        match key.as_str() {
            "console" => guards.console = mode_of()?,
            "page_error" => guards.page_error = mode_of()?,
            "csp_violation" => guards.csp_violation = mode_of()?,
            "external" => {
                guards.external = ExternalMode::MEMBERS
                    .iter()
                    .find(|(spelled, _)| *spelled == word)
                    .map(|(_, mode)| *mode)
                    .ok_or_else(unknown)?;
            }
            other => return Err(format!("init guard names {other:?}, which is no guard")),
        }
    }
    Ok(guards)
}
