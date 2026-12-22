//! The tier engine: a run directory's age from its id and record, and
//! the tier that age, its exit and its liveness put it in.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;

use webprobe_lease::Ulid;

/// A run finished this recently is fresh: refused unless
/// `--older-than` lowers the window, never below [`FLOOR_MS`].
pub(crate) const FRESH_MS: u64 = 24 * HOUR_MS;
/// The least `--older-than` accepts.
pub(crate) const FLOOR_MS: u64 = HOUR_MS;
/// A failed run this recent is refused unless `--include-failures`.
pub(crate) const RECENT_FAILURE_MS: u64 = 7 * 24 * HOUR_MS;
pub(crate) const HOUR_MS: u64 = 60 * 60 * 1000;

/// The largest `run.json` read; a real record is a few KiB.
const RECORD_MAX_BYTES: u64 = 1 << 20;

/// Where a runs-root entry stands. Only `Reclaimable` is ever deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tier {
    Live,
    Fresh,
    RecentFailure,
    Pinned,
    Reclaimable,
    Unrecorded,
}

impl Tier {
    pub(crate) fn spelling(self) -> &'static str {
        match self {
            Tier::Live => "live",
            Tier::Fresh => "fresh",
            Tier::RecentFailure => "recent-failure",
            Tier::Pinned => "pinned",
            Tier::Reclaimable => "reclaimable",
            Tier::Unrecorded => "unrecorded",
        }
    }

    /// The refusal a tier names; reclaimable and pinned refuse nothing.
    pub(crate) fn refusal(self) -> Option<&'static str> {
        match self {
            Tier::Live => Some("run-live"),
            Tier::Fresh => Some("tier-fresh"),
            Tier::RecentFailure => Some("tier-recent-failure"),
            Tier::Unrecorded => Some("tier-unrecorded"),
            Tier::Pinned | Tier::Reclaimable => None,
        }
    }
}

/// The id a directory name spells, when it is a canonical ULID.
pub(crate) fn ulid_name(name: &str) -> Option<Ulid> {
    Ulid::from_str(name)
        .ok()
        .filter(|id| id.to_string() == name)
}

/// What a run tree's own liveness lock (`run.lock`, held by the run for
/// its lifetime) proved about a run the ledger could not answer for.
/// Only a free lock plus a final record proves death, judged by the
/// caller; everything else stays unknown, never dead.
#[derive(Debug)]
pub(crate) enum RunLock {
    /// The lock is held: the run lives.
    Live,
    /// The lock was free: whoever held it is gone.
    Dead,
    /// The lock could not be probed; why names the failure.
    Unknown(String),
}

/// Probe the run tree's `run.lock` without creating or changing
/// anything. A free lock is released at once, when the probe's own
/// descriptor closes.
pub(crate) fn run_lock(dir: &Path) -> RunLock {
    let path = dir.join("run.lock");
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) => return RunLock::Unknown(format!("{}: {error}", path.display())),
    };
    match file.metadata() {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return RunLock::Unknown(format!("{}: not a regular file", path.display())),
        Err(error) => return RunLock::Unknown(format!("{}: {error}", path.display())),
    }
    // SAFETY: the descriptor is open for the duration of the call.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        RunLock::Dead
    } else {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            RunLock::Live
        } else {
            RunLock::Unknown(format!("{}: {error}", path.display()))
        }
    }
}

/// What a final record says about the run's end.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ended {
    pub(crate) finish_ms: u64,
    pub(crate) exit_code: u8,
}

/// Read the final `run.json` of the run `runid` started at `start_ms`.
/// Any doubt is an error naming it, and the entry is unrecorded: the
/// record is a lookup surface, never an authority over deletion.
pub(crate) fn ended(dir: &Path, runid: &str, start_ms: u64) -> Result<Ended, String> {
    let path = dir.join("run.json");
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|error| format!("run.json: {error}"))?;
    let meta = file
        .metadata()
        .map_err(|error| format!("run.json: {error}"))?;
    if !meta.is_file() {
        return Err("run.json is not a regular file".to_owned());
    }
    let mut bytes = Vec::new();
    file.take(RECORD_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("run.json: {error}"))?;
    if bytes.len() as u64 > RECORD_MAX_BYTES {
        return Err(format!("run.json exceeds {RECORD_MAX_BYTES} bytes"));
    }
    let record: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|error| format!("run.json: {error}"))?;
    if record
        .get("schemaVersion")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        return Err("run.json lacks schemaVersion 1".to_owned());
    }
    if record.get("runid").and_then(serde_json::Value::as_str) != Some(runid) {
        return Err("run.json names another run".to_owned());
    }
    let exit_code = record
        .get("exit_code")
        .and_then(serde_json::Value::as_u64)
        .and_then(|code| u8::try_from(code).ok())
        .ok_or("run.json has no final exit code (an interim record)")?;
    let clock = |key: &str| match record.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        // A number a bound secret equals is written as the redaction
        // marker: that clock is unknown, and the other one stands.
        Some(serde_json::Value::String(text)) if is_marker(text) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("run.json {key} is not a whole number")),
    };
    let finished = clock("finished_at_ms")?;
    let duration = clock("duration_ms")?;
    let finish_ms = finished
        .or_else(|| duration.and_then(|ms| start_ms.checked_add(ms)))
        .ok_or("run.json records neither finished_at_ms nor duration_ms")?;
    // A clock that stepped back never makes a run older than its id.
    Ok(Ended {
        finish_ms: finish_ms.max(start_ms),
        exit_code,
    })
}

/// Whether `text` is the marker a redacted number is written as
/// (`«secret:<name>»`).
fn is_marker(text: &str) -> bool {
    text.starts_with("«secret:") && text.ends_with('»')
}

/// The age thresholds a plan judges by.
pub(crate) struct Policy {
    pub(crate) now_ms: u64,
    pub(crate) fresh_ms: u64,
    pub(crate) include_failures: bool,
}

/// The tier of a recorded run that is proved not live, and why.
pub(crate) fn judged(policy: &Policy, start_ms: u64, ended: Ended) -> (Tier, String) {
    if start_ms > policy.now_ms || ended.finish_ms > policy.now_ms {
        return (
            Tier::Fresh,
            "dated in the future; the clock cannot age it".to_owned(),
        );
    }
    let age = policy.now_ms - ended.finish_ms;
    if age <= policy.fresh_ms {
        return (Tier::Fresh, format!("finished {} ago", spelled(age)));
    }
    if ended.exit_code != 0 && age <= RECENT_FAILURE_MS && !policy.include_failures {
        return (
            Tier::RecentFailure,
            format!("exit {} {} ago", ended.exit_code, spelled(age)),
        );
    }
    (
        Tier::Reclaimable,
        format!("exit {} {} ago", ended.exit_code, spelled(age)),
    )
}

/// An age at a human grain: whole days, else hours, else minutes.
pub(crate) fn spelled(ms: u64) -> String {
    let minutes = ms / 60_000;
    if minutes >= 48 * 60 {
        format!("{}d", minutes / (24 * 60))
    } else if minutes >= 120 {
        format!("{}h", minutes / 60)
    } else {
        format!("{minutes}m")
    }
}
