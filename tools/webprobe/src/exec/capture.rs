//! Captures as files: the canonical encoding of a read's value, the
//! redaction funnel in its normative order, the saved-or-inline
//! decision, the inline ceilings and the end-of-run read-back.
//!
//! The order is the contract's (`51_result_contract.md` section 1.5):
//! the variable binds the full value, every string leaf is redacted,
//! the redacted value is encoded, the bytes are verified against the
//! vault, measured, then saved or kept inline.

use std::path::PathBuf;

use webprobe_driver::SourceBody;
use webprobe_report::{
    Artifact, ArtifactKind, CAPTURE_PREVIEW_BYTES, Capture, Code, Detail, INLINE_CAPTURE_MAX_BYTES,
    INLINE_TOTAL_MAX_BYTES, Status, Step as Record, Value,
};

use super::{Info, Interp, Row, Scalar, Val, write_new_private};
use crate::Failure;

/// What a saveable read's value is, for its canonical encoding.
pub(super) enum Form<'a> {
    /// `text`, `value`, `attr`, `title`, `url`.
    Text,
    /// `html` in any single-document or single-element form.
    Html,
    /// `html all=#true`: NDJSON `{index, html}`.
    HtmlAll,
    /// `list`: NDJSON, one row per line.
    List,
    /// `eval`: compact JSON of the answered value, `\n` last.
    Eval(&'a serde_json::Value),
    /// `html source=#true`: the body as the network delivered it.
    Source(&'a SourceBody),
}

/// One capture's canonical encoding, redacted.
pub(super) struct Encoded {
    bytes: Vec<u8>,
    ext: &'static str,
    media_type: String,
    inline: Value,
    /// Text the preview is cut from; `None` for a body that is not
    /// UTF-8, which is previewed from its lossy decoding.
    always_save: bool,
}

const TEXT: &str = "text/plain; charset=utf-8";
const HTML: &str = "text/html; charset=utf-8";
const NDJSON: &str = "application/x-ndjson";
const JSON: &str = "application/json";
const OCTET: &str = "application/octet-stream";

impl Form<'_> {
    fn media_and_ext(&self) -> (String, &'static str) {
        match self {
            Form::Text => (TEXT.to_owned(), "txt"),
            Form::Html => (HTML.to_owned(), "html"),
            Form::HtmlAll | Form::List => (NDJSON.to_owned(), "ndjson"),
            Form::Eval(_) => (JSON.to_owned(), "json"),
            Form::Source(body) => source_type(body.content_type.as_deref()),
        }
    }
}

/// A `source` body's media type and file extension, by the server's
/// `Content-Type`.
fn source_type(content_type: Option<&str>) -> (String, &'static str) {
    let Some(raw) = content_type.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return (OCTET.to_owned(), "bin");
    };
    let essence = raw
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let ext = if essence == "text/html" {
        "html"
    } else if essence.ends_with("/json") || essence.ends_with("+json") {
        "json"
    } else if essence.ends_with("/xml") || essence.ends_with("+xml") {
        "xml"
    } else if essence == "text/plain" {
        "txt"
    } else {
        "bin"
    };
    (raw.to_owned(), ext)
}

fn redaction_failed() -> Failure {
    Failure::coded(
        Code::RedactionFailed,
        "secret bytes survived redaction".to_owned(),
    )
}

fn json_text(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_owned())
}

impl Interp<'_, '_> {
    /// One string leaf through the vault: whole-leaf secrets become
    /// their marker, forms inside a longer leaf become `«redacted»`.
    fn leaf(&self, text: &str) -> Result<String, Failure> {
        let mut text = text.to_owned();
        self.vault
            .redact(&mut text)
            .map_err(|_| redaction_failed())?;
        Ok(text)
    }

    fn scalar_leaf(&self, scalar: &Scalar) -> Result<(String, Value), Failure> {
        Ok(match scalar {
            Scalar::Str(text) => {
                let text = self.leaf(text)?;
                (json_text(&text), Value::Str(text))
            }
            Scalar::Bool(flag) => (flag.to_string(), Value::Bool(*flag)),
            Scalar::Null => ("null".to_owned(), Value::Null),
        })
    }

    fn row_leaf(&self, row: &Row) -> Result<(String, Value), Failure> {
        match row {
            Row::Item(scalar) => self.scalar_leaf(scalar),
            Row::Record(fields) => {
                let mut text = String::from("{");
                let mut pairs = Vec::new();
                for (index, (name, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        text.push(',');
                    }
                    let value = self.leaf(value)?;
                    text.push_str(&json_text(name));
                    text.push(':');
                    text.push_str(&json_text(&value));
                    pairs.push((name.clone(), Value::Str(value)));
                }
                text.push('}');
                Ok((text, Value::Map(pairs)))
            }
        }
    }

    fn json_leaf(&self, value: &serde_json::Value) -> Result<serde_json::Value, Failure> {
        Ok(match value {
            serde_json::Value::String(text) => serde_json::Value::String(self.leaf(text)?),
            serde_json::Value::Array(items) => serde_json::Value::Array(
                items
                    .iter()
                    .map(|item| self.json_leaf(item))
                    .collect::<Result<_, _>>()?,
            ),
            serde_json::Value::Object(fields) => {
                let mut out = serde_json::Map::new();
                for (name, item) in fields {
                    out.insert(self.leaf(name)?, self.json_leaf(item)?);
                }
                serde_json::Value::Object(out)
            }
            other => other.clone(),
        })
    }

    /// The canonical encoding of `value` under `form`, every string
    /// leaf redacted first and the encoded bytes verified after.
    pub(super) fn encode_capture(&self, form: &Form<'_>, value: &Val) -> Result<Encoded, Failure> {
        let (media_type, ext) = form.media_and_ext();
        let mut always_save = false;
        let (bytes, inline) = match form {
            Form::Text | Form::Html => {
                let text = self.leaf(&value.render())?;
                (text.clone().into_bytes(), Value::Str(text))
            }
            Form::HtmlAll => {
                let Val::List(rows) = value else {
                    return Err(Failure::infra("an `html all` read held no list".to_owned()));
                };
                let mut text = String::new();
                let mut items = Vec::new();
                for (index, row) in rows.iter().enumerate() {
                    let html = self.leaf(&row.render())?;
                    text.push_str(&format!(
                        "{{\"index\":{index},\"html\":{}}}\n",
                        json_text(&html)
                    ));
                    items.push(Value::Map(vec![
                        ("index".to_owned(), Value::Int(index as i64)),
                        ("html".to_owned(), Value::Str(html)),
                    ]));
                }
                (text.into_bytes(), Value::List(items))
            }
            Form::List => {
                let Val::List(rows) = value else {
                    return Err(Failure::infra("a `list` read held no list".to_owned()));
                };
                let mut text = String::new();
                let mut items = Vec::new();
                for row in rows {
                    let (line, item) = self.row_leaf(row)?;
                    text.push_str(&line);
                    text.push('\n');
                    items.push(item);
                }
                (text.into_bytes(), Value::List(items))
            }
            Form::Eval(answer) => {
                let redacted = self.json_leaf(answer)?;
                let mut text = serde_json::to_string(&redacted)
                    .map_err(|error| Failure::infra(format!("the eval answer: {error}")))?;
                text.push('\n');
                (text.into_bytes(), json_to_value(&redacted))
            }
            Form::Source(body) => match std::str::from_utf8(&body.bytes) {
                Ok(text) => {
                    let text = self.leaf(text)?;
                    (text.clone().into_bytes(), Value::Str(text))
                }
                Err(_) => {
                    // Not text: the bytes are saved as they came, whatever
                    // their size, and no leaf redaction can reach them,
                    // so a bound secret's bytes in them refuse the write.
                    if self.vault.found_in(&body.bytes) {
                        return Err(redaction_failed());
                    }
                    always_save = true;
                    (
                        body.bytes.clone(),
                        Value::Str(String::from_utf8_lossy(&body.bytes).into_owned()),
                    )
                }
            },
        };
        if !always_save && self.vault.found_in(&bytes) {
            return Err(redaction_failed());
        }
        Ok(Encoded {
            bytes,
            ext,
            media_type,
            inline,
            always_save,
        })
    }

    /// Decide saved or inline, write the file when saved, and describe
    /// the capture on `detail`. A secret capture is never saved: its
    /// manifest value is its marker, and its length is the marker's.
    pub(super) fn settle_capture(
        &mut self,
        info: &Info,
        detail: &mut Detail,
        into: &str,
        form: &Form<'_>,
        value: &Val,
        save: Option<bool>,
    ) -> Result<(), Failure> {
        if info.secret {
            let marker = format!("«secret:{into}»");
            let (media_type, _) = form.media_and_ext();
            detail.capture = Some(Capture::new(into, info.name.clone(), true).described(
                marker.len() as u64,
                Some(media_type),
                Some(Value::Str(marker)),
            ));
            return Ok(());
        }
        let encoded = self.encode_capture(form, value)?;
        let bytes = encoded.bytes.len() as u64;
        let storage = self.capture_storage;
        let saved = encoded.always_save
            || match save {
                Some(save) => save,
                None => storage.artifacts && bytes >= storage.min_bytes,
            };
        if !saved {
            detail.capture = Some(Capture::new(into, info.name.clone(), false).described(
                bytes,
                Some(encoded.media_type),
                Some(encoded.inline),
            ));
            return Ok(());
        }
        let artifact = self.write_capture(into, &encoded)?;
        let (preview, truncated) = preview_of(&encoded.bytes);
        detail.observed_truncated = truncated;
        detail.observed = Some(preview);
        detail.artifacts.push(artifact);
        detail.capture = Some(Capture::new(into, info.name.clone(), false).described(
            bytes,
            Some(encoded.media_type),
            None,
        ));
        Ok(())
    }

    /// The run tree's `captures/` directory, beside `shots/`.
    pub(super) fn captures_dir(&self) -> PathBuf {
        self.shots.with_file_name("captures")
    }

    /// The next capture file number: one past the largest the tree
    /// holds, so a session's counter spans its commands.
    fn next_capture_seq(&mut self) -> u64 {
        let top = std::fs::read_dir(self.captures_dir())
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter_map(|entry| {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        name.split('-').next()?.parse::<u64>().ok()
                    })
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        // The counter never steps back: a number whose file the
        // read-back deleted is not handed out again.
        let next = top.max(self.capture_next) + 1;
        self.capture_next = next;
        next
    }

    /// Write the encoded bytes to `captures/NNNN-<name>.<ext>`, mode
    /// 0600, through a `.partial` renamed into place; the digest covers
    /// exactly the bytes written.
    fn write_capture(&mut self, into: &str, encoded: &Encoded) -> Result<Artifact, Failure> {
        let dir = self.captures_dir();
        let failed = |path: &std::path::Path, error: std::io::Error| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {error}", path.display()),
            )
        };
        std::fs::create_dir_all(&dir).map_err(|error| failed(&dir, error))?;
        let seq = self.next_capture_seq();
        let name = format!("{seq:04}-{into}.{}", encoded.ext);
        let path = dir.join(&name);
        let partial = dir.join(format!("{name}.partial"));
        // A stale partial of an earlier failure goes first; the new one
        // is created exclusively, so a planted symlink is never followed.
        match std::fs::remove_file(&partial) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(failed(&partial, error)),
        }
        write_new_private(&partial, &encoded.bytes).map_err(|error| failed(&partial, error))?;
        if let Err(error) = std::fs::rename(&partial, &path) {
            let _ = std::fs::remove_file(&partial);
            return Err(failed(&path, error));
        }
        let sha256 = crate::input::sha256(&encoded.bytes);
        Ok(Artifact::new(
            ArtifactKind::Capture,
            path,
            format!("captures/{name}"),
            sha256,
            encoded.bytes.len() as u64,
        )
        .with_media_type(Some(encoded.media_type.clone())))
    }

    /// Describe a capture a read did not describe itself from what the
    /// record holds, and enforce the inline ceilings on every inline
    /// capture. A breach replaces the record by its error: the ceiling
    /// is never truncation, and `optional` never absorbs it.
    pub(super) fn account_capture(&mut self, record: Record) -> Record {
        let detail = record.detail();
        let Some(capture) = detail.capture.clone() else {
            return record;
        };
        if record.status() != Status::Ok {
            return record;
        }
        let mut detail = detail.clone();
        let mut capture = capture;
        if !capture.described {
            let file = detail.artifacts.iter().find(|artifact| {
                matches!(
                    artifact.kind,
                    ArtifactKind::Screenshot | ArtifactKind::Download
                )
            });
            capture = match file {
                Some(file) => {
                    let media = file.media_type.clone();
                    let bytes = file.bytes;
                    capture.described(bytes, media, None)
                }
                None if capture.secret => {
                    let marker = format!("«secret:{}»", capture.name);
                    capture.described(
                        marker.len() as u64,
                        Some(TEXT.to_owned()),
                        Some(Value::Str(marker)),
                    )
                }
                None => {
                    // The inline value is what the manifest and the wire
                    // carry, so it is the redacted text, and its length
                    // the redacted bytes'.
                    let text = detail.observed.clone().unwrap_or_default();
                    let Ok(text) = self.leaf(&text) else {
                        detail.capture = None;
                        detail.observed = Some("secret bytes survived redaction".to_owned());
                        detail.observed_truncated = false;
                        self.forced_abort = true;
                        return Record::new(Status::Error, None)
                            .with_detail(detail)
                            .with_code(Code::RedactionFailed);
                    };
                    capture.described(
                        text.len() as u64,
                        Some(TEXT.to_owned()),
                        Some(Value::Str(text)),
                    )
                }
            };
        }
        let breach = if capture.inline.is_some() {
            let bytes = capture.bytes;
            if bytes > INLINE_CAPTURE_MAX_BYTES {
                // `console` keeps no file.
                let way = match detail.node.as_str() {
                    "console" => "",
                    _ => "; save it with `save=#true`",
                };
                Some(format!(
                    "the `{}` capture `{}` holds {bytes} bytes inline, past the \
                     {INLINE_CAPTURE_MAX_BYTES}-byte ceiling{way}",
                    detail.node, capture.name
                ))
            } else if self.inline_total.saturating_add(bytes) > INLINE_TOTAL_MAX_BYTES {
                Some(format!(
                    "the inline captures reach {} bytes with `{}`, past the \
                     {INLINE_TOTAL_MAX_BYTES}-byte total; save the larger ones with `save=#true`",
                    self.inline_total.saturating_add(bytes),
                    capture.name
                ))
            } else {
                self.inline_total += bytes;
                None
            }
        } else {
            None
        };
        if let Some(message) = breach {
            detail.capture = None;
            detail.observed = Some(message);
            detail.observed_truncated = false;
            self.forced_abort = true;
            return Record::new(Status::Error, None)
                .with_detail(detail)
                .with_code(Code::CaptureTooLargeInline);
        }
        detail.capture = Some(capture);
        record.with_detail(detail)
    }

    /// The end-of-run read-back: every `captures/` file, partials
    /// included, is read once more against the vault, so a secret bound
    /// after a file was written is caught. A hit deletes the file and
    /// withholds it from the records; returns the withheld `rel`s. It
    /// fails closed: a directory, an entry or a file it cannot read, or
    /// a hit it cannot delete, is a failure by name, never a skip.
    pub(super) fn scan_capture_files(&mut self) -> Result<Vec<String>, Failure> {
        if self.vault.is_empty() {
            return Ok(Vec::new());
        }
        // Held from the read on: a signal's watcher finds a file and the
        // steps that show it, or neither.
        let mut run = crate::interrupt::lock(self.shared);
        let withheld = read_back(&self.captures_dir(), &self.vault).map_err(|(path, error)| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {error}", path.display()),
            )
        })?;
        for rel in &withheld {
            self.report.withhold(rel);
            for event in self.events.iter_mut().chain(run.walked.iter_mut()) {
                if let webprobe_report::Event::Step(step) = event {
                    step.withhold(rel);
                }
            }
        }
        drop(run);
        Ok(withheld)
    }
}

/// The first `CAPTURE_PREVIEW_BYTES` bytes of the encoding, cut back to
/// a character boundary, and whether the cut dropped any of it: judged
/// by the cut point against the encoding's length, never by the
/// preview's own length (a lossy decoding changes that).
pub(super) fn preview_of(bytes: &[u8]) -> (String, bool) {
    if bytes.len() <= CAPTURE_PREVIEW_BYTES {
        return (String::from_utf8_lossy(bytes).into_owned(), false);
    }
    let mut cut = CAPTURE_PREVIEW_BYTES;
    while cut > 0 && (bytes[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    (
        String::from_utf8_lossy(&bytes[..cut]).into_owned(),
        cut < bytes.len(),
    )
}

fn json_to_value(value: &serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(flag) => Value::Bool(*flag),
        serde_json::Value::Number(number) => number
            .as_i64()
            .map_or_else(|| Value::Number(number.to_string()), Value::Int),
        serde_json::Value::String(text) => Value::Str(text.clone()),
        serde_json::Value::Array(items) => Value::List(items.iter().map(json_to_value).collect()),
        serde_json::Value::Object(fields) => Value::Map(
            fields
                .iter()
                .map(|(name, item)| (name.clone(), json_to_value(item)))
                .collect(),
        ),
    }
}

/// Read back every capture file in `dir` and remove each that holds a
/// secret bound by now; returns their names in the run tree. An error
/// names the file it was at.
pub(crate) fn read_back(
    dir: &std::path::Path,
    vault: &webprobe_report::SecretVault,
) -> Result<Vec<String>, (std::path::PathBuf, std::io::Error)> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err((dir.to_owned(), error)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| (dir.to_owned(), error))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    let mut withheld = Vec::new();
    for name in names {
        let path = dir.join(&name);
        let bytes = std::fs::read(&path).map_err(|error| (path.clone(), error))?;
        if !vault.found_in(&bytes) {
            continue;
        }
        std::fs::remove_file(&path).map_err(|error| (path.clone(), error))?;
        withheld.push(format!("captures/{name}"));
    }
    Ok(withheld)
}
