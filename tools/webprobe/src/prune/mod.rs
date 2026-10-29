//! `webprobe prune` and `webprobe runs pin`: retention of run
//! directories. Prune deletes only a contained, provably dead,
//! reclaimable run that an explicit selector picks, and only under
//! `--apply`.

mod contain;
mod pin;
mod tier;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use clap::Args;
use webprobe_lease::{Probed, RecordKind};
use webprobe_report::{Emitter, Exit, Format, Level, Secrets, Value, VerdictRecord};

use crate::Failure;
use crate::interrupt::{self, Shared};
use tier::{Policy, Tier};

pub(crate) use pin::{RunsArgs, runs};

/// Above either ceiling a plan says so; nothing is removed for it.
const SOFT_CEILING_BYTES: u64 = 2 << 30;
const SOFT_CEILING_RUNS: usize = 1000;

/// A prune log is named `prune-<unix ms>.ndjson` and is never a run.
const LOG_PREFIX: &str = "prune-";
const LOG_SUFFIX: &str = ".ndjson";

#[derive(Args)]
pub(crate) struct PruneArgs {
    /// Delete what the plan selects; without it nothing is deleted
    #[arg(long)]
    apply: bool,
    /// Select reclaimable runs that finished longer ago than this, a
    /// whole number with `m`, `h` or `d`; at least 1h. Below 24h it
    /// also narrows the fresh window to the same age
    #[arg(long, value_name = "DURATION", value_parser = age_of)]
    older_than: Option<u64>,
    /// Never select the N newest runs
    #[arg(long, value_name = "N")]
    keep_last: Option<usize>,
    /// Select the oldest reclaimable runs until the runs root holds at
    /// most this many bytes
    #[arg(long, value_name = "BYTES")]
    max_bytes: Option<u64>,
    /// Treat failed runs younger than 7 days like any other run
    #[arg(long)]
    include_failures: bool,
    /// The output encoding
    #[arg(long, value_parser = crate::format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
}

/// An `--older-than` spelling in milliseconds, at or above the floor.
fn age_of(word: &str) -> Result<u64, String> {
    let split = word
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(word.len());
    let (digits, unit) = word.split_at(split);
    let scale = match unit {
        "m" => 60_000,
        "h" => tier::HOUR_MS,
        "d" => 24 * tier::HOUR_MS,
        _ => {
            return Err(format!(
                "invalid value `{word}`: expected a whole number and m, h or d"
            ));
        }
    };
    let ms = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .ok_or_else(|| format!("invalid value `{word}`: expected a whole number and m, h or d"))?;
    if ms < tier::FLOOR_MS {
        return Err(format!(
            "invalid value `{word}`: below the 1h floor; a run that young is never reclaimed"
        ));
    }
    Ok(ms)
}

pub(crate) fn prune(args: PruneArgs, shared: &Shared) -> Exit {
    let emitter = terminal(args.format);
    let outcome = planned(&args, shared).map(|verdict| crate::Vetted {
        events: Vec::new(),
        verdict: verdict.with_field("verb", Value::str("prune")),
    });
    finish(emitter, outcome, shared)
}

fn terminal(format: Format) -> crate::Terminal {
    Emitter::new(
        format,
        Level::DEFAULT,
        std::io::stdout(),
        std::io::stderr(),
        Secrets::new(),
    )
}

fn finish(
    emitter: crate::Terminal,
    outcome: Result<crate::Vetted, Failure>,
    shared: &Shared,
) -> Exit {
    let (events, mut said) = crate::decide(outcome, shared);
    for message in said.drain(..) {
        eprintln!("webprobe: {message}");
    }
    crate::deliver(emitter, events, said, shared)
}

/// One runs-root or pinned entry and what the plan decided for it.
struct Entry {
    name: String,
    path: PathBuf,
    tier: Tier,
    why: String,
    bytes: u64,
    /// The start the id carries; `None` for a name that is no id.
    start_ms: Option<u64>,
    /// The finish the record gives, for a judged run.
    finish_ms: Option<u64>,
    selected: bool,
}

impl Entry {
    fn value(&self, deleted: Option<bool>) -> Value {
        let action = match (self.selected, deleted) {
            (false, _) => "keep",
            (true, None) => "delete",
            (true, Some(true)) => "deleted",
            (true, Some(false)) => "not-deleted",
        };
        Value::Map(vec![
            ("name".to_owned(), Value::str(&self.name)),
            ("tier".to_owned(), Value::str(self.tier.spelling())),
            ("refusal".to_owned(), Value::opt_str(self.tier.refusal())),
            ("action".to_owned(), Value::str(action)),
            ("bytes".to_owned(), Value::int(clamp(self.bytes))),
            ("why".to_owned(), Value::str(&self.why)),
        ])
    }

    fn line(&self, apply: bool) -> String {
        let action = match (self.selected, apply) {
            (false, _) => self.tier.refusal().unwrap_or("keep"),
            (true, false) => "would-delete",
            (true, true) => "delete",
        };
        format!(
            "{} {} {action} {} bytes; {}",
            self.name,
            self.tier.spelling(),
            self.bytes,
            self.why
        )
    }

    fn log_line(&self) -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 1,
            "event": "decision",
            "name": self.name,
            "tier": self.tier.spelling(),
            "refusal": self.tier.refusal(),
            "selected": self.selected,
            "bytes": self.bytes,
            "start_ms": self.start_ms,
            "finish_ms": self.finish_ms,
            "why": self.why,
        })
    }
}

fn clamp(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Build the plan, then act on it under `--apply`. Every apply opens
/// its log before anything else is judged, so a refused plan is logged
/// as surely as a completed one.
fn planned(args: &PruneArgs, shared: &Shared) -> Result<VerdictRecord, Failure> {
    let trees = contain::trees()?;
    // The lock goes first under --apply, so the plan it acts on is the
    // plan it saw.
    let _lock = if args.apply {
        Some(trees.lock()?)
    } else {
        None
    };
    let now_ms = webprobe_lease::now_ms().map_err(crate::lease::lease_failure)?;
    let runs_real = match contain::real_dir(&trees.runs)? {
        Some(real) => Some(real),
        None if args.apply => {
            contain::make_dir(&trees.runs)?;
            contain::real_dir(&trees.runs)?
        }
        None => None,
    };
    let mut log = match (&runs_real, args.apply) {
        (Some(root), true) => Some(Log::create(root, now_ms, args)?),
        _ => None,
    };
    let outcome = acted(
        args,
        shared,
        &trees,
        runs_real.as_deref(),
        now_ms,
        log.as_mut(),
    );
    match (outcome, log) {
        (Ok(verdict), _) => Ok(verdict),
        (Err(failure), None) => Err(failure),
        (Err(mut failure), Some(mut log)) => {
            let logged = log
                .line(&serde_json::json!({
                    "schemaVersion": 1,
                    "event": "failed",
                    "error": failure.message,
                }))
                .and_then(|()| log.sync());
            let note = match logged {
                Ok(()) => format!("; logged in {}", log.path.display()),
                Err(also) => format!(
                    "; the log {} failed too: {}",
                    log.path.display(),
                    also.message
                ),
            };
            // The failure keeps its exit and its code; only the log's
            // whereabouts are added.
            failure.message.push_str(&note);
            Err(failure)
        }
    }
}

fn acted(
    args: &PruneArgs,
    shared: &Shared,
    trees: &contain::Trees,
    runs_real: Option<&Path>,
    now_ms: u64,
    mut log: Option<&mut Log>,
) -> Result<VerdictRecord, Failure> {
    let policy = Policy {
        now_ms,
        fresh_ms: args
            .older_than
            .map_or(tier::FRESH_MS, |ms| ms.min(tier::FRESH_MS)),
        include_failures: args.include_failures,
    };
    let pinned_real = contain::real_dir(&trees.pinned)?;
    if let (Some(runs), Some(pinned)) = (runs_real, &pinned_real)
        && (contain::at_or_under(pinned, runs) || contain::at_or_under(runs, pinned))
    {
        return Err(Failure::infra(format!(
            "prune: the runs root {} and the pinned tree {} overlap",
            runs.display(),
            pinned.display()
        )));
    }
    let (mut entries, logs) = match runs_real {
        Some(root) => scan(root)?,
        None => (Vec::new(), 0),
    };
    // Liveness is proved before any tier, and through the ledger only:
    // no usable ledger, no plan.
    let ledger = crate::lease::ledger().map_err(crate::lease::lease_failure)?;
    ledger
        .fence("prune", |_| Ok(()))
        .map_err(crate::lease::lease_failure)?;
    judge(&mut entries, ledger, &policy);
    let pinned = match &pinned_real {
        Some(root) => pinned_entries(root)?,
        None => Vec::new(),
    };
    let selectors =
        args.older_than.is_some() || args.keep_last.is_some() || args.max_bytes.is_some();
    let total: u64 = entries.iter().map(|entry| entry.bytes).sum();
    let over = select(&mut entries, args, &policy, total);

    let mut deleted = Vec::new();
    if let (Some(root), Some(log)) = (runs_real, log.as_deref_mut()) {
        log.line(&serde_json::json!({
            "schemaVersion": 1,
            "event": "plan",
            "selectors": selectors,
            "total_bytes": total,
            "entries": entries.len(),
        }))?;
        for entry in &entries {
            log.line(&entry.log_line())?;
        }
        log.sync()?;
        for entry in entries.iter().filter(|entry| entry.selected) {
            if let Err(why) = delete(root, entry, shared) {
                log.line(&serde_json::json!({
                    "schemaVersion": 1,
                    "event": "delete-failed",
                    "name": entry.name,
                    "error": why,
                }))?;
                log.sync()?;
                return Err(Failure::infra(format!(
                    "prune: {why}; {} deleted before it",
                    deleted.len()
                )));
            }
            log.line(&serde_json::json!({
                "schemaVersion": 1,
                "event": "deleted",
                "name": entry.name,
                "bytes": entry.bytes,
            }))?;
            log.sync()?;
            deleted.push(entry.name.clone());
        }
    }
    Ok(verdict(VerdictParts {
        args,
        runs: runs_real.unwrap_or(&trees.runs),
        entries: &entries,
        pinned: &pinned,
        logs,
        total,
        over,
        selectors,
        log: log.map(|log| log.path.as_path()),
        deleted: &deleted,
    }))
}

/// Every runs-root entry, contained. A single escape fails the whole
/// plan before anything is judged, so nothing is ever deleted beside
/// it. Prune logs are counted, never entries.
fn scan(root: &Path) -> Result<(Vec<Entry>, usize), Failure> {
    let mut entries = Vec::new();
    let mut escapes = Vec::new();
    let mut logs = 0;
    for item in fs::read_dir(root).map_err(|error| contain::io_failure(root, &error))? {
        let item = item.map_err(|error| contain::io_failure(root, &error))?;
        let name_os = item.file_name();
        let path = match contain::contained(root, &name_os) {
            Ok(path) => path,
            Err(why) => {
                escapes.push(why);
                continue;
            }
        };
        let name = String::from_utf8_lossy(name_os.as_bytes()).into_owned();
        let meta =
            fs::symlink_metadata(&path).map_err(|error| contain::io_failure(&path, &error))?;
        if meta.is_file() && name.starts_with(LOG_PREFIX) && name.ends_with(LOG_SUFFIX) {
            logs += 1;
            continue;
        }
        let bytes = contain::size(&path)?;
        let (tier, why) = if !meta.is_dir() {
            (Tier::Unrecorded, "not a directory".to_owned())
        } else if name_os.to_str().is_none() {
            (Tier::Unrecorded, "the name is not UTF-8".to_owned())
        } else if tier::ulid_name(&name).is_none() {
            (
                Tier::Unrecorded,
                "the name is no run id, so its liveness cannot be probed".to_owned(),
            )
        } else {
            // Judged below, once liveness is known.
            (Tier::Live, String::new())
        };
        entries.push(Entry {
            start_ms: tier::ulid_name(&name).map(webprobe_lease::Ulid::unix_ms),
            name,
            path,
            tier,
            why,
            bytes,
            finish_ms: None,
            selected: false,
        });
    }
    if !escapes.is_empty() {
        escapes.sort();
        return Err(Failure::infra(format!(
            "prune: containment failed, so nothing is deleted: {}",
            escapes.join("; ")
        )));
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((entries, logs))
}

/// Probe every run id in one fence hold, then tier each entry.
fn judge(entries: &mut [Entry], ledger: &webprobe_lease::Ledger, policy: &Policy) {
    let pending: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.tier == Tier::Live && entry.why.is_empty())
        .map(|(index, _)| index)
        .collect();
    let ids: Vec<&str> = pending.iter().map(|&i| entries[i].name.as_str()).collect();
    let probed = ledger.probe(RecordKind::Grant, &ids);
    let answers: Vec<Probed> = probed;
    for (&index, answer) in pending.iter().zip(answers) {
        let entry = &mut entries[index];
        match answer {
            Probed::Live => {
                entry.why = "its grant is held".to_owned();
            }
            Probed::Unknown { why } => {
                entry.why = format!("liveness unknown: {why}");
            }
            Probed::Dead => {
                let start = entry.start_ms.unwrap_or(0);
                match tier::ended(&entry.path, &entry.name, start) {
                    Ok(ended) => {
                        entry.finish_ms = Some(ended.finish_ms);
                        let (tier, why) = tier::judged(policy, start, ended);
                        entry.tier = tier;
                        entry.why = why;
                    }
                    Err(why) if start > policy.now_ms => {
                        entry.tier = Tier::Fresh;
                        entry.why = format!("dated in the future; {why}");
                    }
                    Err(why) => {
                        entry.tier = Tier::Unrecorded;
                        entry.why = why;
                    }
                }
            }
            // An answer this build does not know never proves free.
            _ => {
                entry.why = "liveness unprovable".to_owned();
            }
        }
    }
}

/// The pinned tree, listed so an operator sees it; never candidates
/// and never counted against `--max-bytes`.
fn pinned_entries(root: &Path) -> Result<Vec<Entry>, Failure> {
    let mut entries = Vec::new();
    for item in fs::read_dir(root).map_err(|error| contain::io_failure(root, &error))? {
        let item = item.map_err(|error| contain::io_failure(root, &error))?;
        let name = item.file_name().to_string_lossy().into_owned();
        let Some(id) = tier::ulid_name(&name) else {
            continue;
        };
        let path = root.join(&name);
        entries.push(Entry {
            bytes: contain::size(&path)?,
            name,
            path,
            tier: Tier::Pinned,
            why: "copied out by `runs pin`; prune never touches it".to_owned(),
            start_ms: Some(id.unix_ms()),
            finish_ms: None,
            selected: false,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Apply the selectors to the reclaimable runs; every given selector
/// must pick a run for it to be selected. Returns the bytes still over
/// `--max-bytes` once every eligible run is selected.
fn select(entries: &mut [Entry], args: &PruneArgs, policy: &Policy, total: u64) -> u64 {
    if args.older_than.is_none() && args.keep_last.is_none() && args.max_bytes.is_none() {
        return 0;
    }
    let kept: Vec<String> = match args.keep_last {
        Some(n) => {
            let mut ids: Vec<&str> = entries
                .iter()
                .filter(|entry| entry.start_ms.is_some())
                .map(|entry| entry.name.as_str())
                .collect();
            ids.sort_unstable_by(|a, b| b.cmp(a));
            ids.into_iter().take(n).map(str::to_owned).collect()
        }
        None => Vec::new(),
    };
    for entry in entries.iter_mut() {
        let old_enough = args.older_than.is_none_or(|older| {
            entry
                .finish_ms
                .is_some_and(|finish| policy.now_ms.saturating_sub(finish) > older)
        });
        entry.selected =
            entry.tier == Tier::Reclaimable && old_enough && !kept.contains(&entry.name);
    }
    let Some(max) = args.max_bytes else {
        return 0;
    };
    // Oldest first: entries are sorted by name, and run ids sort by
    // their start.
    let mut left = total;
    for entry in entries.iter_mut() {
        if !entry.selected {
            continue;
        }
        if left <= max {
            entry.selected = false;
            continue;
        }
        left = left.saturating_sub(entry.bytes);
    }
    left.saturating_sub(max)
}

/// Delete one selected run, re-proving its containment first. The
/// run lock is held across the removal, so a signal waits for it.
fn delete(root: &Path, entry: &Entry, shared: &Shared) -> Result<(), String> {
    let path = contain::contained(root, std::ffi::OsStr::from_bytes(entry.name.as_bytes()))?;
    if path != entry.path {
        return Err(format!("{} moved since the plan", entry.path.display()));
    }
    let _run = interrupt::lock(shared);
    fs::remove_dir_all(&path).map_err(|error| format!("deleting {}: {error}", path.display()))?;
    contain::sync_dir(root).map_err(|failure| failure.message)
}

/// The prune log of one apply: created exclusively, synced after the
/// decisions and after every deletion.
struct Log {
    path: PathBuf,
    file: File,
}

impl Log {
    fn create(root: &Path, now_ms: u64, args: &PruneArgs) -> Result<Self, Failure> {
        // Applies are serialized by the retention lock; two within one
        // millisecond take the next free name instead of colliding.
        let mut at = now_ms;
        let (path, file) = loop {
            let path = root.join(format!("{LOG_PREFIX}{at}{LOG_SUFFIX}"));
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
        log.line(&serde_json::json!({
            "schemaVersion": 1,
            "event": "prune",
            "at_ms": now_ms,
            "runs_root": root,
            "older_than_ms": args.older_than,
            "keep_last": args.keep_last,
            "max_bytes": args.max_bytes,
            "include_failures": args.include_failures,
        }))?;
        log.sync()?;
        Ok(log)
    }

    fn line(&mut self, value: &serde_json::Value) -> Result<(), Failure> {
        let mut bytes = serde_json::to_vec(value)
            .map_err(|error| Failure::infra(format!("prune log: {error}")))?;
        bytes.push(b'\n');
        self.file
            .write_all(&bytes)
            .map_err(|error| contain::io_failure(&self.path, &error))
    }

    fn sync(&mut self) -> Result<(), Failure> {
        self.file
            .flush()
            .and_then(|()| self.file.sync_all())
            .map_err(|error: io::Error| contain::io_failure(&self.path, &error))
    }
}

struct VerdictParts<'a> {
    args: &'a PruneArgs,
    runs: &'a Path,
    entries: &'a [Entry],
    pinned: &'a [Entry],
    logs: usize,
    total: u64,
    over: u64,
    selectors: bool,
    log: Option<&'a Path>,
    deleted: &'a [String],
}

fn verdict(parts: VerdictParts<'_>) -> VerdictRecord {
    let VerdictParts {
        args,
        runs,
        entries,
        pinned,
        logs,
        total,
        over,
        selectors,
        log,
        deleted,
    } = parts;
    let selected: Vec<&Entry> = entries.iter().filter(|entry| entry.selected).collect();
    let selected_bytes: u64 = selected.iter().map(|entry| entry.bytes).sum();
    let refused = entries
        .iter()
        .filter(|entry| entry.tier.refusal().is_some())
        .count();
    let mode = if args.apply { "apply" } else { "dry run" };
    let reason = if !selectors {
        format!(
            "{mode}: no selector, so nothing is deleted; {} entries, {refused} refused",
            entries.len()
        )
    } else if args.apply {
        format!(
            "{mode}: deleted {} of {} entries ({selected_bytes} bytes); {refused} refused",
            deleted.len(),
            entries.len()
        )
    } else {
        format!(
            "{mode}: would delete {} of {} entries ({selected_bytes} bytes); {refused} refused",
            selected.len(),
            entries.len()
        )
    };
    let advisory = (total > SOFT_CEILING_BYTES || entries.len() > SOFT_CEILING_RUNS).then(|| {
        format!(
            "advisory: the runs root holds {total} bytes in {} entries, above the soft ceiling \
             of {SOFT_CEILING_BYTES} bytes or {SOFT_CEILING_RUNS} runs; nothing is removed \
             for that",
            entries.len()
        )
    });
    let mut record = VerdictRecord::new(Exit::Pass)
        .with_reason(reason)
        .with_field("runs_root", Value::str(runs.to_string_lossy()))
        .with_field("apply", Value::Bool(args.apply))
        .with_field("selectors", Value::Bool(selectors))
        .with_field("total_bytes", Value::int(clamp(total)))
        .with_field("selected", Value::int(selected.len() as i64))
        .with_field("deleted", Value::int(deleted.len() as i64))
        .with_field("logs", Value::int(logs as i64))
        .with_field(
            "entries",
            Value::List(
                entries
                    .iter()
                    .map(|entry| entry.value(args.apply.then(|| deleted.contains(&entry.name))))
                    .collect(),
            ),
        )
        .with_field(
            "pinned",
            Value::List(pinned.iter().map(|entry| entry.value(None)).collect()),
        )
        .with_field(
            "log",
            Value::opt_str(log.map(|path| path.to_string_lossy()).as_deref()),
        )
        .with_field("advisory", Value::opt_str(advisory.as_deref()));
    for entry in entries {
        record = record.with_line(entry.line(args.apply));
    }
    for entry in pinned {
        record = record.with_line(format!(
            "{} pinned keep {} bytes; {}",
            entry.name, entry.bytes, entry.why
        ));
    }
    if over > 0 {
        record = record.with_line(format!(
            "--max-bytes: still {over} bytes over once every eligible run is selected"
        ));
    }
    if let Some(path) = log {
        record = record.with_line(format!("log {}", path.display()));
    }
    if let Some(advisory) = advisory {
        record = record.with_line(advisory);
    }
    record
}
