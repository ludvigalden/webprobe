//! The browser's own output as a run artifact: the child writes its
//! standard output and error straight into one private staging file
//! beside its home (no pipe, so a chatty browser never stalls on an
//! undrained one), and once the browser is gone the tail of that file,
//! redacted like every text artifact, lands in the run tree as
//! `logs/browser.log`, declared in `run.json`. The unredacted staging
//! file never enters the run tree and goes with the browser's home.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::json;
use webprobe_plan::policy::BROWSER_LOG_MAX_BYTES;
use webprobe_report::{Code, RunTree, SecretVault};

use crate::Failure;
use crate::interrupt::{self, Shared};

/// Where the landed log sits in the run tree.
pub(crate) const LOG_PATH: &str = "logs/browser.log";

/// How many of the log's last lines a crash's reason quotes.
const CRASH_LINES: usize = 3;

/// The longest one quoted line may be, in characters.
const CRASH_LINE_CHARS: usize = 200;

/// The browser's staging file, open for the child to write into.
pub(crate) struct Staged {
    path: PathBuf,
    file: File,
}

impl Staged {
    /// Create the staging file inside the run's private browser tree.
    /// A file that cannot be made fails the run before any launch.
    pub(crate) fn open(root: &Path) -> Result<Self, Failure> {
        let path = root.join("browser-output.log");
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| persistence(&path, &error))?;
        Ok(Self { path, file })
    }

    /// The descriptor the launch hands the child.
    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    /// Land the staged output's tail in the run tree, redacted against
    /// every secret the run bound, and declare it in `run.json`.
    /// Called once the browser is gone, before its tree is removed.
    /// Returns the last lines it kept, for a crash's reason. A log that
    /// cannot be read, redacted or written fails by name, like every
    /// declared artifact; nothing unredacted is ever written.
    pub(crate) fn land(self, tree: &RunTree, shared: &Shared) -> Result<Landed, Failure> {
        let Self { path, mut file } = self;
        let vault: SecretVault = interrupt::lock(shared).secrets.clone();
        let (mut text, written, truncated) = tail(&mut file, &path, vault.widest())?;
        drop(file);
        vault.redact(&mut text).map_err(|_| redaction())?;
        if truncated {
            text = cut(text);
        }
        if vault.found_in(text.as_bytes()) {
            return Err(redaction());
        }
        let target = tree.path().join(LOG_PATH);
        tree.write(LOG_PATH, text.as_bytes())
            .map_err(|error| persistence(&target, &error))?;
        let sha256 = crate::input::sha256(text.as_bytes());
        let bytes = text.len();
        crate::run::record(shared, |provenance| {
            provenance.set_browser_log(json!({
                "path": LOG_PATH,
                "sha256": sha256,
                "bytes": bytes,
                "written_bytes": written,
                "truncated": truncated,
            }));
        })?;
        Ok(Landed {
            last: last_lines(&text),
        })
    }
}

/// What the landed log says last.
pub(crate) struct Landed {
    last: Vec<String>,
}

impl Landed {
    /// A `backend-crashed` or `backend-launch-failed` failure names the
    /// browser's last lines and where the rest is, so the reason says
    /// why without a file read. Every other failure keeps its own
    /// reason.
    pub(crate) fn explain(&self, failure: Failure) -> Failure {
        if !matches!(
            failure.code,
            Some(Code::BackendCrashed | Code::BackendLaunchFailed)
        ) {
            return failure;
        }
        let said = if self.last.is_empty() {
            format!("; the browser wrote nothing to {LOG_PATH}")
        } else {
            format!(
                "; the browser's last output ({LOG_PATH}): {}",
                self.last.join(" | ")
            )
        };
        Failure {
            message: format!("{}{said}", failure.message),
            ..failure
        }
    }
}

/// The staged output's last [`BROWSER_LOG_MAX_BYTES`] at most, as text,
/// read from `reach` bytes earlier still: a secret that runs across
/// where the cap falls, multi-line ones included, then lies whole in the
/// text the redaction sees, before [`cut`] drops what precedes the kept
/// lines. Bytes that are not UTF-8 are replaced, which leaves every
/// secret, itself text, whole for the redaction. Returns the text, the
/// bytes the browser wrote, and whether a cut is due.
fn tail(file: &mut File, path: &Path, reach: usize) -> Result<(String, u64, bool), Failure> {
    let written = file
        .metadata()
        .map_err(|error| persistence(path, &error))?
        .len();
    let truncated = written > BROWSER_LOG_MAX_BYTES;
    let start = written
        .saturating_sub(BROWSER_LOG_MAX_BYTES)
        .saturating_sub(reach as u64);
    file.seek(SeekFrom::Start(start))
        .map_err(|error| persistence(path, &error))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| persistence(path, &error))?;
    Ok((
        String::from_utf8_lossy(&bytes).into_owned(),
        written,
        truncated,
    ))
}

/// The redacted text's last [`BROWSER_LOG_MAX_BYTES`] at most, moved
/// forward to the next line start so no partial line opens it; a window
/// holding no line start keeps nothing.
fn cut(text: String) -> String {
    let cap = usize::try_from(BROWSER_LOG_MAX_BYTES).unwrap_or(usize::MAX);
    let mut from = text.len().saturating_sub(cap);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    match text[from..].find('\n') {
        Some(at) => text[from + at + 1..].to_owned(),
        None => String::new(),
    }
}

/// The text's last non-blank lines, each bounded, oldest first.
fn last_lines(text: &str) -> Vec<String> {
    let mut last: Vec<String> = text
        .lines()
        .rev()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(CRASH_LINES)
        .map(|line| {
            let mut kept: String = line.chars().take(CRASH_LINE_CHARS).collect();
            if kept.len() < line.len() {
                kept.push('…');
            }
            kept
        })
        .collect();
    last.reverse();
    last
}

fn persistence(path: &Path, error: &std::io::Error) -> Failure {
    Failure::coded(
        Code::PersistenceFailed,
        format!("the browser log: {}: {error}", path.display()),
    )
}

fn redaction() -> Failure {
    Failure::coded(
        Code::RedactionFailed,
        "secret bytes survived redaction in the browser log".to_owned(),
    )
}
