//! `webprobe browsers prune`: reclaim installed browser versions. Only a
//! contained, recorded version that is neither `current` nor in use,
//! and that `--keep-last` selects, is deleted, and only under `--apply`.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use clap::Args;
use webprobe_report::{Code, Exit, Format, Value, VerdictRecord};

use super::info::Info;
use super::{CURRENT, resolve, root};
use crate::Failure;
use crate::interrupt::Shared;
use crate::manifest::Kind;
use crate::prune::contain;
use crate::prune::log::Log;

#[derive(Args)]
pub(crate) struct PruneArgs {
    /// Delete what the plan selects; without it nothing is deleted
    #[arg(long)]
    apply: bool,
    /// Plan only this kind: chromium, headless-shell or lightpanda
    #[arg(long, value_name = "KIND", value_parser = kind_of)]
    kind: Option<Kind>,
    /// Select every reclaimable version of a kind except its N most
    /// recently installed; `current` is never one of them and never
    /// selected
    #[arg(long, value_name = "N")]
    keep_last: Option<usize>,
    /// The output encoding
    #[arg(long, value_parser = crate::format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
}

fn kind_of(word: &str) -> Result<Kind, String> {
    Kind::ALL
        .into_iter()
        .find(|kind| kind.spelling() == word)
        .ok_or_else(|| {
            format!(
                "invalid value `{word}`: expected chromium, headless-shell, lightpanda, firefox \
                 or webkit"
            )
        })
}

pub(crate) fn prune(args: &PruneArgs, shared: &Shared) -> Exit {
    let emitter = crate::prune::terminal(args.format);
    let outcome = planned(args, shared).map(|verdict| crate::Vetted {
        events: Vec::new(),
        verdict: verdict.with_field("verb", Value::str("browsers prune")),
    });
    crate::prune::finish(emitter, outcome, shared)
}

/// Why a version is kept whatever the selector says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Current,
    InUse,
    Unrecorded,
}

impl Refusal {
    fn spelling(self) -> &'static str {
        match self {
            Refusal::Current => "version-current",
            Refusal::InUse => "version-in-use",
            Refusal::Unrecorded => "version-unrecorded",
        }
    }
}

/// One installed version and what the plan decided for it.
struct Version {
    kind: Kind,
    name: String,
    /// The version directory's canonical path.
    path: PathBuf,
    /// The kind directory's canonical path.
    kind_dir: PathBuf,
    bytes: u64,
    installed_at_ms: Option<u64>,
    refusal: Option<Refusal>,
    why: String,
    selected: bool,
    /// The in-use lock, held exclusively from the check until this
    /// version is deleted; released at once for a version that stays.
    held: Option<File>,
}

impl Version {
    fn label(&self) -> String {
        format!("{}/{}", self.kind.spelling(), self.name)
    }

    fn value(&self, deleted: Option<bool>) -> Value {
        let action = match (self.selected, deleted) {
            (false, _) => "keep",
            (true, None) => "delete",
            (true, Some(true)) => "deleted",
            (true, Some(false)) => "not-deleted",
        };
        Value::Map(vec![
            ("kind".to_owned(), Value::str(self.kind.spelling())),
            ("version".to_owned(), Value::str(&self.name)),
            (
                "refusal".to_owned(),
                Value::opt_str(self.refusal.map(Refusal::spelling)),
            ),
            ("action".to_owned(), Value::str(action)),
            (
                "bytes".to_owned(),
                Value::int(crate::prune::clamp(self.bytes)),
            ),
            (
                "installed_at_ms".to_owned(),
                self.installed_at_ms
                    .map_or(Value::Null, |ms| Value::int(crate::prune::clamp(ms))),
            ),
            ("why".to_owned(), Value::str(&self.why)),
        ])
    }

    fn line(&self, apply: bool) -> String {
        let action = match (self.selected, apply) {
            (false, _) => self.refusal.map_or("keep", Refusal::spelling),
            (true, false) => "would-delete",
            (true, true) => "delete",
        };
        format!(
            "{} {action} {} bytes; {}",
            self.label(),
            self.bytes,
            self.why
        )
    }

    fn log_line(&self) -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 1,
            "event": "decision",
            "kind": self.kind.spelling(),
            "version": self.name,
            "refusal": self.refusal.map(Refusal::spelling),
            "selected": self.selected,
            "bytes": self.bytes,
            "installed_at_ms": self.installed_at_ms,
            "why": self.why,
        })
    }
}

/// Build the plan, then act on it under `--apply`: the install lock
/// first, so no install moves `current` meanwhile, then the log, so a
/// refused plan is logged as surely as a completed one.
fn planned(args: &PruneArgs, shared: &Shared) -> Result<VerdictRecord, Failure> {
    let root = root::install_root()?;
    root::refuse_shared(&root)?;
    if args.apply {
        root::make_dirs(&root)?;
    }
    let Some(root_real) = contain::real_dir(&root)? else {
        return Ok(verdict(args, &root, &[], None, &[]));
    };
    let _lock = if args.apply {
        Some(root::lock(&root_real)?)
    } else {
        None
    };
    let mut log = if args.apply {
        let now_ms = webprobe_lease::now_ms().map_err(crate::lease::lease_failure)?;
        Some(Log::create(
            &root_real,
            now_ms,
            &serde_json::json!({
                "schemaVersion": 1,
                "event": "prune",
                "verb": "browsers prune",
                "at_ms": now_ms,
                "install_root": root_real,
                "kind": args.kind.map(Kind::spelling),
                "keep_last": args.keep_last,
            }),
        )?)
    } else {
        None
    };
    match acted(args, shared, &root_real, log.as_mut()) {
        Ok(verdict) => Ok(verdict),
        Err(failure) => match log.as_mut() {
            Some(log) => Err(log.fail(failure)),
            None => Err(failure),
        },
    }
}

fn acted(
    args: &PruneArgs,
    shared: &Shared,
    root_real: &Path,
    log: Option<&mut Log>,
) -> Result<VerdictRecord, Failure> {
    let mut versions = scan(root_real, args.kind)?;
    check_inuse(&mut versions, args.apply);
    if let Some(keep) = args.keep_last {
        select(&mut versions, keep);
    }
    // Only a version about to be deleted keeps its exclusive lock.
    for version in &mut versions {
        if !(args.apply && version.selected) {
            version.held = None;
        }
    }
    let mut deleted = Vec::new();
    if let Some(log) = log {
        log.line(&serde_json::json!({
            "schemaVersion": 1,
            "event": "plan",
            "selectors": args.keep_last.is_some(),
            "entries": versions.len(),
        }))?;
        for version in &versions {
            log.line(&version.log_line())?;
        }
        log.sync()?;
        for version in versions.iter_mut().filter(|version| version.selected) {
            let name = OsStr::from_bytes(version.name.as_bytes());
            let removed = contain::remove(&version.kind_dir, name, &version.path, shared);
            version.held = None;
            if let Err(why) = removed {
                log.line(&serde_json::json!({
                    "schemaVersion": 1,
                    "event": "delete-failed",
                    "kind": version.kind.spelling(),
                    "version": version.name,
                    "error": why,
                }))?;
                log.sync()?;
                return Err(Failure::infra(format!(
                    "browsers prune: {why}; {} deleted before it",
                    deleted.len()
                )));
            }
            log.line(&serde_json::json!({
                "schemaVersion": 1,
                "event": "deleted",
                "kind": version.kind.spelling(),
                "version": version.name,
                "bytes": version.bytes,
            }))?;
            log.sync()?;
            deleted.push(version.label());
        }
        return Ok(verdict(
            args,
            root_real,
            &versions,
            Some(&log.path),
            &deleted,
        ));
    }
    Ok(verdict(args, root_real, &versions, None, &deleted))
}

/// Every installed version of the kinds in scope, contained, with
/// `current` refused. A single escape, or a `current` that names no
/// installed version, fails the whole plan before anything is judged.
fn scan(root_real: &Path, only: Option<Kind>) -> Result<Vec<Version>, Failure> {
    let mut versions = Vec::new();
    let mut escapes = Vec::new();
    for kind in Kind::ALL {
        if only.is_some_and(|wanted| wanted != kind) {
            continue;
        }
        let name = OsStr::new(kind.spelling());
        match fs::symlink_metadata(root_real.join(name)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(contain::io_failure(&root_real.join(name), &error)),
            Ok(_) => {}
        }
        let kind_dir = match contain::contained(root_real, name) {
            Ok(path) if path.is_dir() => path,
            Ok(path) => {
                escapes.push(format!("{} is not a directory", path.display()));
                continue;
            }
            Err(why) => {
                escapes.push(why);
                continue;
            }
        };
        let mut found = Vec::new();
        let mut has_current = false;
        for item in
            fs::read_dir(&kind_dir).map_err(|error| contain::io_failure(&kind_dir, &error))?
        {
            let item = item.map_err(|error| contain::io_failure(&kind_dir, &error))?;
            let name_os = item.file_name();
            let bytes = name_os.as_bytes();
            if bytes == CURRENT.as_bytes() {
                has_current = true;
                continue;
            }
            // A version's in-use lock sits beside it, never inside it.
            if bytes.starts_with(b".") || bytes.ends_with(resolve::INUSE_SUFFIX.as_bytes()) {
                continue;
            }
            let path = match contain::contained(&kind_dir, &name_os) {
                Ok(path) => path,
                Err(why) => {
                    escapes.push(why);
                    continue;
                }
            };
            found.push(judged(kind, &kind_dir, &name_os, path)?);
        }
        // An escape fails the plan by name before `current` is judged.
        if !escapes.is_empty() {
            continue;
        }
        let current = current_of(kind, &kind_dir, has_current, &found)?;
        for mut version in found {
            if current.as_deref() == Some(version.name.as_str()) {
                version.refusal = Some(Refusal::Current);
                version.why = format!("{}/{CURRENT} points at it", kind.spelling());
            }
            versions.push(version);
        }
    }
    if !escapes.is_empty() {
        escapes.sort();
        return Err(Failure::infra(format!(
            "browsers prune: containment failed, so nothing is deleted: {}",
            escapes.join("; ")
        )));
    }
    versions.sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));
    Ok(versions)
}

/// One contained kind-directory entry, sized and checked against its
/// record. Anything the record does not vouch for is never a candidate.
fn judged(kind: Kind, kind_dir: &Path, name_os: &OsStr, path: PathBuf) -> Result<Version, Failure> {
    let name = String::from_utf8_lossy(name_os.as_bytes()).into_owned();
    let bytes = contain::size(&path)?;
    let mut version = Version {
        kind,
        name,
        kind_dir: kind_dir.to_path_buf(),
        bytes,
        installed_at_ms: None,
        refusal: Some(Refusal::Unrecorded),
        why: String::new(),
        selected: false,
        held: None,
        path,
    };
    let is_dir = fs::symlink_metadata(&version.path).is_ok_and(|meta| meta.is_dir());
    if !is_dir {
        version.why = "not a directory".to_owned();
    } else if name_os.to_str().is_none() {
        version.why = "the name is not UTF-8".to_owned();
    } else {
        match Info::read(&version.path) {
            Ok(info) if info.kind == kind.spelling() && info.version == version.name => {
                version.installed_at_ms = Some(info.installed_at_ms);
                version.refusal = None;
                version.why = format!("installed at {} ms", info.installed_at_ms);
            }
            Ok(info) => {
                version.why = format!("its record names {} {}", info.kind, info.version);
            }
            Err(failure) => version.why = failure.message,
        }
    }
    Ok(version)
}

/// The version `current` resolves to. A kind with versions needs a
/// `current` symlink naming one of them; anything else is refused, so a
/// broken link never reads as "nothing is current".
fn current_of(
    kind: Kind,
    kind_dir: &Path,
    has_current: bool,
    found: &[Version],
) -> Result<Option<String>, Failure> {
    let link = kind_dir.join(CURRENT);
    if !has_current {
        if found.is_empty() {
            return Ok(None);
        }
        return Err(Failure::coded(
            Code::BrowserInstallMissing,
            format!(
                "{} has installed versions but no `{CURRENT}`, so which one is in service \
                 cannot be proved; nothing is deleted",
                kind_dir.display()
            ),
        ));
    }
    let meta = fs::symlink_metadata(&link).map_err(|error| contain::io_failure(&link, &error))?;
    if !meta.file_type().is_symlink() {
        return Err(Failure::coded(
            Code::BrowserInstallUnverifiable,
            format!("{} is not a symlink; nothing is deleted", link.display()),
        ));
    }
    let target = fs::read_link(&link).map_err(|error| contain::io_failure(&link, &error))?;
    let named = target
        .to_str()
        .filter(|name| !name.is_empty() && !name.contains('/') && !name.starts_with('.'))
        .and_then(|name| {
            found
                .iter()
                .find(|version| version.name == name && version.path.is_dir())
        });
    match named {
        Some(version) => Ok(Some(version.name.clone())),
        None => Err(Failure::coded(
            Code::BrowserInstallMissing,
            format!(
                "{}/{CURRENT} points at `{}`, which is no installed version; nothing is deleted",
                kind.spelling(),
                target.display()
            ),
        )),
    }
}

/// Take every candidate's in-use lock exclusively without waiting; a
/// run holds it shared, so a lock not taken or not opened keeps the
/// version. A dry run creates no lock: an absent one is held by nobody.
fn check_inuse(versions: &mut [Version], apply: bool) {
    for version in versions
        .iter_mut()
        .filter(|version| version.refusal.is_none())
    {
        let path = version
            .kind_dir
            .join(format!("{}{}", version.name, resolve::INUSE_SUFFIX));
        match take_exclusive(&path, apply) {
            Ok(file) => version.held = file,
            Err(why) => {
                version.refusal = Some(Refusal::InUse);
                version.why = why;
            }
        }
    }
}

fn take_exclusive(path: &Path, create: bool) -> Result<Option<File>, String> {
    let opened = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path);
    let file = match opened {
        Ok(file) => file,
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "its in-use lock {} cannot be opened: {error}",
                path.display()
            ));
        }
    };
    // SAFETY: a valid open descriptor and a constant operation.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(file));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Err(format!("a run holds {}", path.display()));
    }
    Err(format!(
        "its in-use lock {} cannot be taken: {error}",
        path.display()
    ))
}

/// Per kind, keep the `keep` most recently installed versions that
/// passed every check, newest by recorded install time, then by name
/// descending; select the rest. Refused versions are never selected and
/// never fill a slot.
fn select(versions: &mut [Version], keep: usize) {
    for kind in Kind::ALL {
        let mut ranked: Vec<usize> = (0..versions.len())
            .filter(|&i| versions[i].kind == kind && versions[i].refusal.is_none())
            .collect();
        ranked.sort_by(|&a, &b| {
            (versions[b].installed_at_ms, &versions[b].name)
                .cmp(&(versions[a].installed_at_ms, &versions[a].name))
        });
        for &index in ranked.iter().skip(keep) {
            versions[index].selected = true;
        }
    }
}

fn verdict(
    args: &PruneArgs,
    root: &Path,
    versions: &[Version],
    log: Option<&Path>,
    deleted: &[String],
) -> VerdictRecord {
    let selected: Vec<&Version> = versions.iter().filter(|version| version.selected).collect();
    let selected_bytes: u64 = selected.iter().map(|version| version.bytes).sum();
    let refused = versions
        .iter()
        .filter(|version| version.refusal.is_some())
        .count();
    let mode = if args.apply { "apply" } else { "dry run" };
    let count = versions.len();
    let reason = match (args.keep_last.is_some(), args.apply) {
        (false, _) => format!(
            "{mode}: no selector, so nothing is deleted; {count} versions, {refused} refused"
        ),
        (true, true) => format!(
            "{mode}: deleted {} of {count} versions ({selected_bytes} bytes); {refused} refused",
            deleted.len()
        ),
        (true, false) => format!(
            "{mode}: would delete {} of {count} versions ({selected_bytes} bytes); {refused} \
             refused",
            selected.len()
        ),
    };
    let mut record = VerdictRecord::new(Exit::Pass)
        .with_reason(reason)
        .with_field("install_root", Value::str(root.to_string_lossy()))
        .with_field("apply", Value::Bool(args.apply))
        .with_field("selectors", Value::Bool(args.keep_last.is_some()))
        .with_field("kind", Value::opt_str(args.kind.map(Kind::spelling)))
        .with_field("selected", Value::int(selected.len() as i64))
        .with_field("deleted", Value::int(deleted.len() as i64))
        .with_field(
            "entries",
            Value::List(
                versions
                    .iter()
                    .map(|version| {
                        version.value(args.apply.then(|| deleted.contains(&version.label())))
                    })
                    .collect(),
            ),
        )
        .with_field(
            "log",
            Value::opt_str(log.map(|path| path.to_string_lossy()).as_deref()),
        );
    for version in versions {
        record = record.with_line(version.line(args.apply));
    }
    if let Some(path) = log {
        record = record.with_line(format!("log {}", path.display()));
    }
    record
}
