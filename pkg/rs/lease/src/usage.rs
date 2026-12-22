//! The shared smoothed-CPU history: one versioned line per sample of
//! the parent cgroup's `usage_usec`, with the 8 s EWMA it yields. A
//! waiter reads the latest line instead of paying a two-sample warmup.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde_json::Value;

use crate::Error;
use crate::fence::Fence;
use crate::location::USAGE_HISTORY;
use crate::probe::{digits, read_capped, unreadable};
use crate::record::{self, Fields};

/// The EWMA's effective window (decision 13: inside the 5–10 s band).
pub const WINDOW_MS: u64 = 8_000;

/// A latest entry older than this is stale and the reader samples
/// itself. A live holder appends once a round, so an entry two rounds
/// old has no holder left to refresh it: used any longer, the last busy
/// moment of a run that ended would hold the queue shut on an idle
/// host. The reader's sample folds the old rate in, so it fades over
/// the window rather than ending at once.
pub const STALE_MS: u64 = 2 * crate::HOLDER_POLL_MS;

/// Past this size the history is rewritten down to its newest line.
const COMPACT_AT: u64 = 64 * 1024;

/// One sample of the parent cgroup's cumulative CPU time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UsageEntry {
    pub at_ms: u64,
    /// `cpu.stat` `usage_usec` at `at_ms`.
    pub usage_usec: u64,
    /// The smoothed rate; `None` until two samples span a positive
    /// interval with a non-decreasing counter.
    pub ewma_millicores: Option<u64>,
}

impl UsageEntry {
    /// An entry as a history line would carry it.
    pub fn new(at_ms: u64, usage_usec: u64, ewma_millicores: Option<u64>) -> Self {
        Self {
            at_ms,
            usage_usec,
            ewma_millicores,
        }
    }

    /// A first sample: no rate exists yet.
    pub fn first(at_ms: u64, usage_usec: u64) -> Self {
        Self::new(at_ms, usage_usec, None)
    }

    /// The entry a new sample yields. α = 2 / (N + 1) with
    /// N = window / interval, capped at 1 once the interval spans the
    /// window. A rising rate rounds up and a falling one down, never
    /// below the sample, so smoothing never understates use and an idle
    /// host's rate reaches 0: rounded up, it would stop at 2 and a
    /// request for the whole budget would never fit. A clock or counter that went backwards restarts the series.
    pub fn next(&self, at_ms: u64, usage_usec: u64) -> Self {
        if at_ms <= self.at_ms || usage_usec < self.usage_usec {
            return Self::first(at_ms, usage_usec);
        }
        let dt = u128::from(at_ms - self.at_ms);
        // usec per ms is thousandths of a core.
        let sample = u128::from(usage_usec - self.usage_usec).div_ceil(dt);
        let ewma = match self.ewma_millicores {
            None => sample,
            Some(old) => {
                let w = u128::from(WINDOW_MS);
                let d = dt.min(w);
                let old = u128::from(old);
                let sum = old * (w - d) + sample * 2 * d;
                if sample < old {
                    sum / (w + d)
                } else {
                    sum.div_ceil(w + d)
                }
            }
        };
        Self {
            at_ms,
            usage_usec,
            ewma_millicores: Some(u64::try_from(ewma).unwrap_or(u64::MAX)),
        }
    }

    /// Whether a reader at `now_ms` may use this entry's rate as is:
    /// it has one and is at most [`STALE_MS`] from `now_ms`. An entry
    /// that little ahead is a peer's, taken while this reader waited
    /// for the fence; one further ahead is a clock that went back.
    pub fn usable(&self, now_ms: u64) -> bool {
        self.ewma_millicores.is_some() && self.at_ms.abs_diff(now_ms) <= STALE_MS
    }

    fn to_line(self) -> String {
        record::render(&[
            ("at_ms", Value::from(self.at_ms)),
            ("usage_usec", Value::from(self.usage_usec)),
            ("ewma_millicores", Value::from(self.ewma_millicores)),
        ])
    }
}

impl Fence<'_> {
    /// The newest history entry, or `None` for an empty history. Every
    /// line must validate; a history that does not is refused by name
    /// and left as found.
    pub fn usage_latest(&self) -> Result<Option<UsageEntry>, Error> {
        let path = self.ledger.root().join(USAGE_HISTORY);
        let bytes = fs::read(&path).map_err(|why| Error::Io {
            path: path.clone(),
            why,
        })?;
        let Some(body) = bytes.strip_suffix(b"\n") else {
            if bytes.is_empty() {
                return Ok(None);
            }
            return Err(Error::RecordTruncated { path });
        };
        let mut latest = None;
        for (n, line) in body.split(|&b| b == b'\n').enumerate() {
            latest = Some(entry_line(&path, line).map_err(|e| match e {
                Error::RecordInvalid { path, why } => Error::RecordInvalid {
                    path,
                    why: format!("line {}: {why}", n + 1),
                },
                other => other,
            })?);
        }
        Ok(latest)
    }

    /// Appends one entry, rewriting the history down to that entry
    /// alone once it has grown past its size cap.
    pub fn append_usage(&mut self, entry: &UsageEntry) -> Result<(), Error> {
        let path = self.ledger.root().join(USAGE_HISTORY);
        let io = |why| Error::Io {
            path: path.clone(),
            why,
        };
        let size = fs::symlink_metadata(&path).map_err(io)?.len();
        let mut options = fs::OpenOptions::new();
        if size > COMPACT_AT {
            options.write(true).truncate(true);
        } else {
            options.append(true);
        }
        let mut file = options
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(io)?;
        file.write_all(entry.to_line().as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(io)
    }
}

fn entry_line(path: &Path, line: &[u8]) -> Result<UsageEntry, Error> {
    let mut f = Fields::new(path, record::object(path, line)?);
    let entry = UsageEntry {
        at_ms: f.uint("at_ms")?,
        usage_usec: f.uint("usage_usec")?,
        ewma_millicores: f.opt_uint("ewma_millicores")?,
    };
    f.done()?;
    Ok(entry)
}

/// The `usage_usec` of a cgroup's `cpu.stat`: exactly one such line.
/// A cgroup v1 `cpuacct.usage` holds the same counter in nanoseconds.
pub(crate) fn cpu_usage_usec(path: &Path) -> Result<u64, Error> {
    if path
        .file_name()
        .is_some_and(|name| name == crate::probe::LEGACY_CPU_USAGE)
    {
        let line = crate::probe::single_line(path)?;
        return digits(path, &line).map(|nanoseconds| nanoseconds / 1000);
    }
    let text = read_capped(path)?;
    let mut found = text.lines().filter_map(|l| l.strip_prefix("usage_usec "));
    let (Some(value), None) = (found.next(), found.next()) else {
        return Err(unreadable(path, "expected exactly one usage_usec line"));
    };
    digits(path, value)
}
