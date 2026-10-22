//! The stdin document's way in: a bounded read, the run record the run
//! directory holds, the document root, and the root-anchored read copy.

use std::borrow::Cow;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use kdlith_parse::{Event, Parser, Value};
use serde_json::json;
use sha2::{Digest, Sha256};
use webprobe_plan::policy::INPUT_MAX_BYTES;
use webprobe_report::{Code, Exit, RunTree, SCHEMA_VERSION};

use crate::Failure;

/// Read stdin to its end, refusing more than the input-size cap.
pub(crate) fn read_stdin() -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(INPUT_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Failure::infra(format!("stdin: {error}")))?;
    if bytes.len() as u64 > INPUT_MAX_BYTES {
        return Err(Failure::coded(
            Code::InputTooLarge,
            format!("stdin exceeds the input size cap of {INPUT_MAX_BYTES} bytes"),
        ));
    }
    Ok(bytes)
}

/// `$XDG_STATE_HOME`, or `$HOME/.local/state` when it is unset, empty,
/// or relative, as the base directory specification requires.
pub(crate) fn state_home() -> Result<PathBuf, Failure> {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from)
        && dir.is_absolute()
    {
        return Ok(dir);
    }
    match std::env::var_os("HOME").map(PathBuf::from) {
        Some(home) if home.is_absolute() => Ok(home.join(".local").join("state")),
        _ => Err(persisted(
            "state directory: neither XDG_STATE_HOME nor HOME is an absolute path",
        )),
    }
}

/// Create the run tree for one vet. The id stands in for the lease
/// grant's id until runs are leased.
pub(crate) fn create_tree(verb: &str) -> Result<RunTree, Failure> {
    let runs = state_home()?.join("webprobe").join("runs");
    let id = format!("{verb}-{}", fresh_id()?);
    RunTree::create(&runs, &id).map_err(|error| persisted(&error.to_string()))
}

/// `<millis>-<pid>`, the interim id until the grant ULID exists.
fn fresh_id() -> Result<String, Failure> {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| Failure::infra(format!("clock: {error}")))?
        .as_millis();
    Ok(format!("{millis}-{}", std::process::id()))
}

/// Write `input.kdl` verbatim through the run tree and prove it by
/// reading it back.
pub(crate) fn persist_input(tree: &RunTree, bytes: &[u8]) -> Result<String, Failure> {
    let digest = sha256(bytes);
    tree.write("input.kdl", bytes)
        .map_err(|error| persisted(&error.to_string()))?;
    verify(&tree.input_path(), &digest)?;
    Ok(digest)
}

fn verify(path: &Path, digest: &str) -> Result<(), Failure> {
    let read = fs::read(path).map_err(|error| persisted(&error.to_string()))?;
    if sha256(&read) == digest {
        Ok(())
    } else {
        Err(persisted(&format!(
            "{}: the persisted bytes differ from the input",
            path.display()
        )))
    }
}

fn persisted(detail: &str) -> Failure {
    Failure::coded(Code::PersistenceFailed, detail.to_owned())
}

/// The provenance the run record (`run.json`) is written from. Each
/// stage rewrites the whole record, so a killed run still holds what
/// was known when it died.
pub(crate) struct Provenance {
    started: Instant,
    value: serde_json::Value,
}

impl Provenance {
    pub(crate) fn open(runid: &str, verb: &str) -> Self {
        Self {
            started: Instant::now(),
            value: json!({
                "schemaVersion": SCHEMA_VERSION,
                "runid": runid,
                "verb": verb,
            }),
        }
    }

    pub(crate) fn set_input(&mut self, tree: &RunTree, bytes: usize, digest: &str) {
        self.value["input"] = json!({
            "path": tree.input_path(),
            "bytes": bytes,
            "sha256": digest,
        });
    }

    pub(crate) fn set_root(&mut self, root: &Path, source: &str, copy: &Path, digest: &str) {
        self.value["root"] = json!({ "path": root, "source": source });
        self.value["read_copy"] = json!({ "path": copy, "sha256": digest });
    }

    pub(crate) fn set_class(&mut self, class: &str, source: &str) {
        self.value["class"] = json!(class);
        self.value["class_source"] = json!(source);
    }

    /// The record as it stands, for the interim write of a stage.
    pub(crate) fn record(&self) -> &serde_json::Value {
        &self.value
    }

    /// The final record: the decided exit and verdict beside everything
    /// the run knew, and the record files that failed to land.
    pub(crate) fn final_record(
        &self,
        exit: Exit,
        reason: &str,
        limits: &[webprobe_report::Limitation],
        unpersisted: &[String],
    ) -> serde_json::Value {
        let mut record = self.value.clone();
        record["duration_ms"] = json!(self.started.elapsed().as_millis() as u64);
        record["grant"] = serde_json::Value::Null;
        record["elisions"] = json!([]);
        record["limitations"] = json!(
            limits
                .iter()
                .map(|limit| limit.to_string())
                .collect::<Vec<_>>()
        );
        record["secrets_bound"] = json!(0);
        // The leak scan never covers the input by design; vet binds no
        // secret, so nothing else is scanned either.
        record["declared_unscanned"] = json!(["input.kdl"]);
        record["unpersisted"] = json!(unpersisted);
        record["exit_code"] = json!(exit.code());
        record["exit_name"] = json!(exit.name());
        record["verdict"] = json!(reason);
        record
    }
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Where the document root came from.
#[derive(Clone, Copy)]
pub(crate) enum RootSource {
    Flag,
    Header,
    Cwd,
}

impl RootSource {
    pub(crate) fn name(self) -> &'static str {
        match self {
            RootSource::Flag => "flag",
            RootSource::Header => "header",
            RootSource::Cwd => "cwd",
        }
    }
}

/// The document root: `--root`, else the header's `root` resolved
/// against the working directory, else the working directory.
pub(crate) fn document_root(
    flag: Option<PathBuf>,
    text: &str,
) -> Result<(PathBuf, RootSource), Failure> {
    if let Some(root) = flag {
        return Ok((root, RootSource::Flag));
    }
    let cwd = std::env::current_dir()
        .map_err(|error| Failure::infra(format!("working directory: {error}")))?;
    match header_root(text)? {
        Some(written) => {
            let root = cwd
                .join(written.as_ref())
                .canonicalize()
                .ok()
                .filter(|root| root.is_dir());
            root.map(|root| (root, RootSource::Header)).ok_or_else(|| {
                Failure::invalid(format!(
                    "header root {written:?} does not resolve to a directory under {}",
                    cwd.display()
                ))
            })
        }
        None => cwd
            .canonicalize()
            .map(|cwd| (cwd, RootSource::Cwd))
            .map_err(|error| Failure::infra(format!("working directory: {error}"))),
    }
}

/// The string argument of `probe`'s `root` child, when the document
/// parses far enough to have one. A parse error is left for the reader
/// to report against the read copy.
fn header_root(text: &str) -> Result<Option<Cow<'_, str>>, Failure> {
    let mut parser = Parser::new(text);
    let mut open: Vec<Cow<'_, str>> = Vec::new();
    let mut found = None;
    let mut awaiting = false;
    while let Ok(Some(event)) = parser.next_event() {
        match event.item {
            Event::Node { name, .. } => {
                open.push(name);
                awaiting = open.len() == 2 && open[0] == "probe" && open[1] == "root";
            }
            Event::Entry(entry) if awaiting && entry.name.is_none() => {
                awaiting = false;
                if let Value::String(path) = entry.value {
                    if found.is_some() {
                        return Err(Failure::invalid(
                            "the header declares more than one root".to_owned(),
                        ));
                    }
                    found = Some(path);
                }
            }
            Event::Children => awaiting = false,
            Event::End => {
                awaiting = false;
                open.pop();
            }
            _ => {}
        }
    }
    Ok(found)
}

/// The copy of the input that kdlith reads, placed in the document root
/// so imports resolve there. It is removed as soon as the read ends, and
/// on every early return; its run-unique name keeps a copy left by a
/// killed process out of every later run's resolution.
pub(crate) struct ReadCopy {
    path: PathBuf,
    removed: bool,
}

impl ReadCopy {
    pub(crate) fn create(root: &Path, run: &RunTree, bytes: &[u8]) -> Result<Self, Failure> {
        let path = root.join(format!(".webprobe-input-{}.kdl", run.id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| persisted(&format!("{}: {error}", path.display())))?;
        let copy = Self {
            path,
            removed: false,
        };
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| persisted(&format!("{}: {error}", copy.path.display())))?;
        verify(&copy.path, &sha256(bytes))?;
        Ok(copy)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Remove the copy; a copy that cannot be removed fails the run.
    pub(crate) fn remove(mut self) -> Result<(), Failure> {
        self.removed = true;
        fs::remove_file(&self.path)
            .map_err(|error| persisted(&format!("{}: {error}", self.path.display())))
    }
}

impl Drop for ReadCopy {
    fn drop(&mut self) {
        if !self.removed {
            // Reached only on an early return that already carries its
            // own failure; nothing more can be reported from here.
            let _ = fs::remove_file(&self.path);
        }
    }
}
