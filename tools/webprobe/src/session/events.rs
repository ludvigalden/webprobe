//! The events the session writes: one NDJSON line each, framed with
//! the protocol version, a per-session sequence number and the command
//! id the event belongs to.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use webprobe_report::{Event, SecretVault};

/// The session's stdout wire. Every line is flushed when written: the
/// client reads `hello` and `ready` before it speaks again. A broken
/// pipe stops the writes and is reported, never retried.
pub(super) struct Wire {
    seq: u64,
    broken: Option<String>,
    /// A line kept secret bytes after redaction and was not written: the
    /// wire is broken from then on and the session ends as infra, since
    /// a client waiting on that line would otherwise wait for ever.
    redaction_failed: bool,
    tee: Tee,
}

/// The transcript: every line the wire wrote, the very bytes redacted
/// against the vault as it stood when the line was written, appended and
/// flushed per line to `session/wire.ndjson` in the run tree. It is the
/// record of what left the process, and what a later-bound secret is
/// counted against.
#[derive(Default)]
struct Tee {
    path: Option<PathBuf>,
    file: Option<File>,
    /// Lines written before the run tree existed.
    pending: Vec<String>,
    /// Why the transcript could not be kept, by code: the command in
    /// hand ends as infrastructure.
    failed: Option<String>,
    /// The transcript was replaced by a failure stub; nothing more is
    /// appended.
    dead: bool,
}

const FAILED_REDACTION: &str =
    "redaction-failed: secret bytes survived redaction in the wire transcript";

/// Whether `text` holds a redaction marker (`«…»`).
fn split_markers(text: &str) -> Vec<(bool, &str)> {
    let mut parts = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('«') {
        let Some(close) = rest[open..].find('»') else {
            break;
        };
        let end = open + close + '»'.len_utf8();
        if open > 0 {
            parts.push((false, &rest[..open]));
        }
        parts.push((true, &rest[open..end]));
        rest = &rest[end..];
    }
    if !rest.is_empty() {
        parts.push((false, rest));
    }
    parts
}

/// Redact one string, leaving existing redaction markers alone, so a
/// secret that is a substring of a marker never changes a redacted
/// line. Whether it changed.
fn redact_str(vault: &SecretVault, text: &mut String) -> Result<bool, ()> {
    let before = text.clone();
    if !text.contains('«') {
        vault.redact(text).map_err(|_| ())?;
        return Ok(*text != before);
    }
    let mut out = String::with_capacity(text.len());
    for (marker, part) in split_markers(&before) {
        if marker {
            out.push_str(part);
        } else {
            let mut piece = part.to_owned();
            vault.redact(&mut piece).map_err(|_| ())?;
            out.push_str(&piece);
        }
    }
    *text = out;
    Ok(*text != before)
}

/// Redact every object key and string leaf of `value` in place, and a
/// number whose whole literal is a secret form (never a substring: a
/// `seq` is not a secret because its digits occur in one). Whether any
/// changed.
fn redact_json(vault: &SecretVault, value: &mut Value) -> Result<bool, ()> {
    match value {
        Value::String(text) => redact_str(vault, text),
        Value::Number(number) => {
            let literal = number.to_string();
            if vault.is_form(&literal) {
                let mut text = literal;
                vault.redact(&mut text).map_err(|_| ())?;
                *value = Value::String(text);
                return Ok(true);
            }
            Ok(false)
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= redact_json(vault, item)?;
            }
            Ok(changed)
        }
        Value::Object(map) => {
            let mut changed = false;
            let mut rebuilt = Map::new();
            for (mut key, mut item) in std::mem::take(map) {
                changed |= redact_str(vault, &mut key)?;
                changed |= redact_json(vault, &mut item)?;
                rebuilt.insert(key, item);
            }
            *map = rebuilt;
            Ok(changed)
        }
        _ => Ok(false),
    }
}

/// The read-back over a structured line: object keys and string leaves
/// by substring (outside markers), numbers by whole literal.
fn leaks_in(vault: &SecretVault, value: &Value) -> bool {
    let text = |text: &str| {
        split_markers(text)
            .into_iter()
            .any(|(marker, part)| !marker && vault.found_in_text(part))
    };
    match value {
        Value::String(leaf) => text(leaf),
        Value::Number(number) => vault.is_form(&number.to_string()),
        Value::Array(items) => items.iter().any(|item| leaks_in(vault, item)),
        Value::Object(map) => map
            .iter()
            .any(|(key, item)| text(key) || leaks_in(vault, item)),
        _ => false,
    }
}

/// A command document's text redacted against the vault as it stands,
/// markers left alone, and read back: `Err` when a form survives.
pub(super) fn redact_document(vault: &SecretVault, text: &mut String) -> Result<(), ()> {
    redact_str(vault, text)?;
    let kept = split_markers(text)
        .into_iter()
        .any(|(marker, part)| !marker && vault.found_in_text(part));
    if kept { Err(()) } else { Ok(()) }
}

/// Read a persisted command document (`session/NNNN-id.kdl`) back
/// against the vault as it stands and, when it holds a form of a
/// secret bound since it was written, rewrite it redacted (a private
/// temp file renamed over it). Whether it was rewritten. An `Err`
/// leaves the document as it was: the caller withholds it.
pub(super) fn scrub_document(path: &Path, vault: &SecretVault) -> Result<bool, String> {
    let io = |error: io::Error| format!("{}: {error}", path.display());
    let bytes = fs::read(path).map_err(io)?;
    if !vault.found_in(&bytes) {
        return Ok(false);
    }
    let mut text = String::from_utf8(bytes)
        .map_err(|_| format!("{}: the document is not UTF-8", path.display()))?;
    let before = text.clone();
    redact_document(vault, &mut text)
        .map_err(|()| format!("{}: secret bytes survived redaction", path.display()))?;
    if text == before {
        return Ok(false);
    }
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    let _ = fs::remove_file(&temp);
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&temp)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temp, path));
    if let Err(error) = written {
        let _ = fs::remove_file(&temp);
        return Err(io(error));
    }
    Ok(true)
}

/// A private file at `path`, opened for appending; a symlink there is
/// refused.
fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(path)
}

impl Wire {
    pub(super) fn new() -> Self {
        Self {
            seq: 0,
            broken: None,
            redaction_failed: false,
            tee: Tee::default(),
        }
    }

    /// Start keeping the transcript at `path`, the lines written so far
    /// first.
    pub(super) fn attach(&mut self, path: PathBuf) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        let mut file = open_append(&path)?;
        for line in std::mem::take(&mut self.tee.pending) {
            file.write_all(line.as_bytes())?;
        }
        file.flush()?;
        self.tee.path = Some(path);
        self.tee.file = Some(file);
        Ok(())
    }

    /// Why the transcript failed since the last call, as
    /// `<code>: <detail>`.
    pub(super) fn take_failure(&mut self) -> Option<String> {
        self.tee.failed.take()
    }

    /// Replace the transcript with one stub line naming the failure (no
    /// values), removing the temp file. A transcript that cannot be
    /// replaced or removed is a persistence failure, which then names
    /// itself. Returns what the caller reports.
    fn fail_closed(&mut self, temp: &Path, why: String) -> String {
        self.tee.dead = true;
        self.tee.file = None;
        let _ = fs::remove_file(temp);
        let Some(path) = self.tee.path.clone() else {
            return why;
        };
        let stub = json!({ "v": 1, "type": "transcript-failed", "reason": why }).to_string();
        let truncated = OpenOptions::new()
            .write(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| {
                file.write_all(stub.as_bytes())?;
                file.write_all(b"\n")?;
                file.sync_all()
            });
        let stale = temp.exists();
        match truncated {
            Ok(()) if !stale => why,
            Ok(()) => format!(
                "persistence-failed: {}: could not be removed; {why}",
                temp.display()
            ),
            Err(error) => match fs::remove_file(&path) {
                Ok(()) if !stale => why,
                _ => format!(
                    "persistence-failed: {}: {error}; the transcript may hold secrets; {why}",
                    path.display()
                ),
            },
        }
    }

    /// Count the transcript lines that hold a form of a secret bound
    /// since they were written, and rewrite the transcript with those
    /// forms redacted (a temp file renamed over it), so no line is
    /// counted twice. The transcript streams line by line. `verify`
    /// also reads every rewritten line back, structurally. Any failure
    /// replaces the transcript with a stub naming it, never leaves the
    /// old lines behind.
    pub(super) fn rescrub(&mut self, vault: &SecretVault, verify: bool) -> Result<u32, String> {
        let Some(path) = self.tee.path.clone() else {
            return Ok(0);
        };
        if self.tee.dead {
            return Err("persistence-failed: the wire transcript already failed".to_owned());
        }
        let temp = path.with_extension("ndjson.tmp");
        match self.rewrite(&path, &temp, vault, verify) {
            Ok(hits) => Ok(hits),
            Err(why) => Err(self.fail_closed(&temp, why)),
        }
    }

    fn rewrite(
        &mut self,
        path: &Path,
        temp: &Path,
        vault: &SecretVault,
        verify: bool,
    ) -> Result<u32, String> {
        let io = |error: io::Error| format!("persistence-failed: {}: {error}", path.display());
        let _ = fs::remove_file(temp);
        let reader = BufReader::new(File::open(path).map_err(io)?);
        let mut out = BufWriter::new(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .mode(0o600)
                .open(temp)
                .map_err(io)?,
        );
        let mut hits = 0;
        for line in reader.lines() {
            let line = line.map_err(io)?;
            let (text, changed, leaks) = match serde_json::from_str::<Value>(&line) {
                Ok(mut value) => {
                    let changed =
                        redact_json(vault, &mut value).map_err(|()| FAILED_REDACTION.to_owned())?;
                    let leaks = verify && leaks_in(vault, &value);
                    if changed {
                        (value.to_string(), true, leaks)
                    } else {
                        (line, false, leaks)
                    }
                }
                Err(_) => {
                    let mut text = line.clone();
                    let changed =
                        redact_str(vault, &mut text).map_err(|()| FAILED_REDACTION.to_owned())?;
                    let leaks = verify && vault.found_in_text(&text);
                    (text, changed, leaks)
                }
            };
            if leaks {
                return Err(FAILED_REDACTION.to_owned());
            }
            hits += u32::from(changed);
            out.write_all(text.as_bytes()).map_err(io)?;
            out.write_all(b"\n").map_err(io)?;
        }
        out.flush().map_err(io)?;
        out.get_ref().sync_all().map_err(io)?;
        drop(out);
        // The open handle moves only once the rename has landed.
        fs::rename(temp, path).map_err(io)?;
        self.tee.file = Some(open_append(path).map_err(io)?);
        Ok(hits)
    }

    /// End of session: leave no stray transcript temp in `session/`, and
    /// read the transcript back against the final vault.
    pub(super) fn seal(&mut self, vault: &SecretVault) -> Result<(), String> {
        let Some(path) = self.tee.path.clone() else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            if let (Ok(entries), Some(name)) = (fs::read_dir(dir), name) {
                for entry in entries.flatten() {
                    let found = entry.file_name().to_string_lossy().into_owned();
                    if found != name && found.starts_with(&name) {
                        fs::remove_file(entry.path()).map_err(|error| {
                            format!("persistence-failed: {}: {error}", entry.path().display())
                        })?;
                    }
                }
            }
        }
        self.rescrub(vault, true).map(|_| ())
    }

    /// The transcript's and the wire's copy of a line: redacted as of
    /// now, in one pass, so both carry the same bytes.
    fn redacted(&mut self, framed: &Value, vault: &SecretVault) -> Result<String, ()> {
        let mut copy = framed.clone();
        if redact_json(vault, &mut copy).is_err() {
            self.tee.failed = Some(FAILED_REDACTION.to_owned());
            return Err(());
        }
        let mut line = copy.to_string();
        line.push('\n');
        Ok(line)
    }

    /// Append a line the wire wrote to the transcript.
    fn tee_write(&mut self, line: String) {
        if self.tee.dead {
            return;
        }
        match (self.tee.path.is_some(), self.tee.file.as_mut()) {
            (_, Some(file)) => {
                if let Err(error) = file.write_all(line.as_bytes()).and_then(|()| file.flush()) {
                    self.tee.failed = Some(format!("persistence-failed: wire transcript: {error}"));
                }
            }
            // Attached, but the handle is gone: a failure, never a
            // silent loss into the pre-attach buffer.
            (true, None) => {
                self.tee.failed =
                    Some("persistence-failed: the wire transcript is not open".to_owned());
            }
            (false, None) => self.tee.pending.push(line),
        }
    }

    /// Why the wire stopped, once it has.
    pub(super) fn broken(&self) -> Option<&str> {
        self.broken.as_deref()
    }

    /// Whether the wire broke because a line could not be redacted.
    pub(super) fn redaction_failed(&self) -> bool {
        self.redaction_failed
    }

    /// One event: `kind` names its type, `id` the command it belongs
    /// to (`None` for the session's own events), `body` the payload
    /// fields. Every object key, string and whole-literal number passes
    /// the vault first, and the redacted bytes are what both stdout and
    /// the transcript get; a line redaction cannot clear is not
    /// written. The one exception is `provider_call`: its inputs go to
    /// the host provider in clear by design, so stdout gets the line
    /// unredacted and the transcript the redacted copy. The payload is
    /// encoded before the framing so the two never interleave mid-line.
    pub(super) fn event(
        &mut self,
        kind: &str,
        id: Option<&str>,
        body: Value,
        vault: &SecretVault,
    ) -> io::Result<()> {
        if self.broken.is_some() {
            return Err(io::Error::other("the wire is already broken"));
        }
        self.seq += 1;
        let mut framed = json!({
            "v": 1,
            "seq": self.seq,
            "type": kind,
            "id": id,
        });
        if let (Some(target), Some(object)) = (framed.as_object_mut(), body.as_object()) {
            for (name, value) in object {
                if name != "v" && name != "seq" && name != "type" && name != "id" {
                    target.insert(name.clone(), value.clone());
                }
            }
        }
        let Ok(kept) = self.redacted(&framed, vault) else {
            let said = "secret bytes survived redaction on the wire".to_owned();
            self.redaction_failed = true;
            self.broken = Some(said.clone());
            return Err(io::Error::other(said));
        };
        let line = if kind == "provider_call" {
            let mut clear = serde_json::to_string(&framed)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            clear.push('\n');
            clear
        } else {
            kept.clone()
        };
        let stdout = io::stdout();
        let mut locked = stdout.lock();
        let written = locked
            .write_all(line.as_bytes())
            .and_then(|()| locked.flush());
        if let Err(error) = written {
            let said = error.to_string();
            self.broken = Some(said.clone());
            return Err(io::Error::other(said));
        }
        drop(locked);
        self.tee_write(kept);
        Ok(())
    }

    /// One step record, verbatim as the report encodes it, its path
    /// prefixed with the command that ran it.
    /// The wire number the event was written under, `None` when nothing
    /// was written (a failed scrub, an unreadable record, a broken wire).
    pub(super) fn step(
        &mut self,
        id: &str,
        step: &webprobe_report::Step,
        vault: &SecretVault,
    ) -> Option<u64> {
        let mut event = Event::step(step.clone());
        if vault.scrub(&mut event).is_err() {
            // A failed scrub never reaches the wire; the run tree's
            // own record says what happened.
            return None;
        }
        let bare = webprobe_report::bare_object(&event);
        let Ok(mut value) = serde_json::from_str::<Value>(&bare) else {
            return None;
        };
        if let Some(path) = value.get("path").and_then(Value::as_str) {
            let prefixed = format!("cmd:{id}/{path}");
            value["path"] = json!(prefixed);
        }
        self.event("step", Some(id), value, vault)
            .ok()
            .map(|()| self.seq)
    }

    /// One of the note kinds the wire carries: queue, lease, class and
    /// flow. The trace-only kinds stay on the run tree.
    pub(super) fn note(&mut self, event: &Event, vault: &SecretVault) {
        let kind = match event {
            Event::Note(note) => note.kind,
            Event::Progress(progress) => match progress.kind() {
                webprobe_report::Kind::Lease => webprobe_report::NoteKind::Lease,
                _ => webprobe_report::NoteKind::Queue,
            },
            _ => return,
        };
        let spelling = match kind {
            webprobe_report::NoteKind::Queue
            | webprobe_report::NoteKind::Lease
            | webprobe_report::NoteKind::Class
            | webprobe_report::NoteKind::Flow => kind.spelling(),
            _ => return,
        };
        let mut event = event.clone();
        if vault.scrub(&mut event).is_err() {
            return;
        }
        let bare = webprobe_report::bare_object(&event);
        let Ok(value) = serde_json::from_str::<Value>(&bare) else {
            return;
        };
        let _ = self.event(spelling, None, value, vault);
    }
}
