//! The stdin document's way in: a bounded read, verbatim persistence to
//! the run directory, the document root, and the root-anchored read copy.

use std::borrow::Cow;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use kdlith_parse::{Event, Parser, Value};
use serde_json::json;
use sha2::{Digest, Sha256};
use webprobe_plan::policy::INPUT_MAX_BYTES;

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
        return Err(Failure::infra(format!(
            "stdin: the document exceeds the input size cap of {INPUT_MAX_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

/// One run's artifact directory, created exclusively.
pub(crate) struct RunDir {
    id: String,
    path: PathBuf,
}

impl RunDir {
    /// Create `<state>/webprobe/runs/<id>/`. The id stands in for the
    /// lease grant's id until runs are leased; a collision is an error,
    /// never a retry.
    pub(crate) fn create(verb: &str) -> Result<Self, Failure> {
        let runs = state_home()?.join("webprobe").join("runs");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&runs)
            .map_err(|error| persist_error(&runs, &error))?;
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| Failure::infra(format!("clock: {error}")))?
            .as_millis();
        let id = format!("{verb}-{millis}-{}", std::process::id());
        let path = runs.join(&id);
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| persist_error(&path, &error))?;
        sync_dir(&runs)?;
        Ok(Self { id, path })
    }

    pub(crate) fn input_path(&self) -> PathBuf {
        self.path.join("input.kdl")
    }

    /// Write `input.kdl` verbatim and prove it by reading it back.
    pub(crate) fn persist_input(&self, bytes: &[u8]) -> Result<String, Failure> {
        let digest = sha256(bytes);
        write_durably(&self.input_path(), bytes)?;
        verify(&self.input_path(), &digest)?;
        Ok(digest)
    }

    /// Replace the run record. Each write is complete or absent.
    pub(crate) fn record(&self, record: &serde_json::Value) -> Result<(), Failure> {
        let mut text = serde_json::to_vec_pretty(record)
            .map_err(|error| Failure::infra(format!("run record: {error}")))?;
        text.push(b'\n');
        write_durably(&self.path.join("run.json"), &text)
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }
}

/// `$XDG_STATE_HOME`, or `$HOME/.local/state` when it is unset, empty,
/// or relative, as the base directory specification requires.
fn state_home() -> Result<PathBuf, Failure> {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from)
        && dir.is_absolute()
    {
        return Ok(dir);
    }
    match std::env::var_os("HOME").map(PathBuf::from) {
        Some(home) if home.is_absolute() => Ok(home.join(".local").join("state")),
        _ => Err(Failure::infra(
            "state directory: neither XDG_STATE_HOME nor HOME is an absolute path".to_owned(),
        )),
    }
}

/// Write through a sibling temporary file, flushed to disk and renamed
/// into place, so a reader never sees a partial file.
fn write_durably(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let staging = path.with_extension("partial");
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&staging, path)
    })();
    if let Err(error) = result {
        // The staging file is never the record; its removal only tidies.
        let _ = fs::remove_file(&staging);
        return Err(persist_error(path, &error));
    }
    match path.parent() {
        Some(parent) => sync_dir(parent),
        None => Ok(()),
    }
}

fn verify(path: &Path, digest: &str) -> Result<(), Failure> {
    let read = fs::read(path).map_err(|error| persist_error(path, &error))?;
    if sha256(&read) == digest {
        Ok(())
    } else {
        Err(Failure::infra(format!(
            "{}: the persisted bytes differ from the input",
            path.display()
        )))
    }
}

fn sync_dir(dir: &Path) -> Result<(), Failure> {
    File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|error| persist_error(dir, &error))
}

fn persist_error(path: &Path, error: &io::Error) -> Failure {
    Failure::infra(format!("{}: {error}", path.display()))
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
    fn name(self) -> &'static str {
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
    pub(crate) fn create(root: &Path, run: &RunDir, bytes: &[u8]) -> Result<Self, Failure> {
        let path = root.join(format!(".webprobe-input-{}.kdl", run.id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| persist_error(&path, &error))?;
        let copy = Self {
            path,
            removed: false,
        };
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| persist_error(&copy.path, &error))?;
        verify(&copy.path, &sha256(bytes))?;
        Ok(copy)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Remove the copy; a copy that cannot be removed fails the run.
    pub(crate) fn remove(mut self) -> Result<(), Failure> {
        self.removed = true;
        fs::remove_file(&self.path).map_err(|error| persist_error(&self.path, &error))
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

/// The run record for the persisted input, before its root is known.
pub(crate) fn input_record(run: &RunDir, bytes: usize, digest: &str) -> serde_json::Value {
    json!({
        "run": run.id(),
        "input": {
            "path": run.input_path(),
            "bytes": bytes,
            "sha256": digest,
        },
    })
}

/// The run record once the root and the read copy are settled.
pub(crate) fn rooted_record(
    mut record: serde_json::Value,
    root: &Path,
    source: RootSource,
    copy: &ReadCopy,
    digest: &str,
) -> serde_json::Value {
    record["root"] = json!({ "path": root, "source": source.name() });
    record["read-copy"] = json!({ "path": copy.path(), "sha256": digest });
    record
}
