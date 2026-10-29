//! The log every `--apply` of a retention verb writes: created
//! exclusively, synced after the decisions and after every deletion.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::contain;
use crate::Failure;

/// A log is named `prune-<unix ms>.ndjson`; a plan counts it, never
/// judges it.
pub(crate) const PREFIX: &str = "prune-";
pub(crate) const SUFFIX: &str = ".ndjson";

pub(crate) struct Log {
    pub(crate) path: PathBuf,
    file: File,
}

impl Log {
    /// Create the log in `dir` and write and sync `header`, the line
    /// naming the verb and its arguments.
    pub(crate) fn create(
        dir: &Path,
        now_ms: u64,
        header: &serde_json::Value,
    ) -> Result<Self, Failure> {
        // Applies are serialized by a lock; two within one millisecond
        // take the next free name instead of colliding.
        let mut at = now_ms;
        let (path, file) = loop {
            let path = dir.join(format!("{PREFIX}{at}{SUFFIX}"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
            {
                Ok(file) => break (path, file),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && at < now_ms + 100 => {
                    at += 1;
                }
                Err(error) => return Err(contain::io_failure(&path, &error)),
            }
        };
        let mut log = Self { path, file };
        log.line(header)?;
        log.sync()?;
        Ok(log)
    }

    pub(crate) fn line(&mut self, value: &serde_json::Value) -> Result<(), Failure> {
        let mut bytes = serde_json::to_vec(value)
            .map_err(|error| Failure::infra(format!("prune log: {error}")))?;
        bytes.push(b'\n');
        self.file
            .write_all(&bytes)
            .map_err(|error| contain::io_failure(&self.path, &error))
    }

    pub(crate) fn sync(&mut self) -> Result<(), Failure> {
        self.file
            .flush()
            .and_then(|()| self.file.sync_all())
            .map_err(|error: io::Error| contain::io_failure(&self.path, &error))
    }

    /// Log `failure` as the apply's last line and name the log in it.
    /// The failure keeps its exit and its code.
    pub(crate) fn fail(&mut self, mut failure: Failure) -> Failure {
        let logged = self
            .line(&serde_json::json!({
                "schemaVersion": 1,
                "event": "failed",
                "error": failure.message,
            }))
            .and_then(|()| self.sync());
        let note = match logged {
            Ok(()) => format!("; logged in {}", self.path.display()),
            Err(also) => format!(
                "; the log {} failed too: {}",
                self.path.display(),
                also.message
            ),
        };
        failure.message.push_str(&note);
        failure
    }
}
