//! `webprobe runs pin <runid>`: copy a finished run out of the runs
//! root into `pinned/<runid>/`, verified byte for byte before it is
//! published by an exclusive rename, and recorded in `pins.ndjson`.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use clap::{Args, Subcommand};
use sha2::{Digest, Sha256};
use webprobe_lease::{Probed, RecordKind};
use webprobe_report::{Code, Exit, Format, Value, VerdictRecord};

use super::{contain, tier};
use crate::Failure;
use crate::interrupt::{self, Shared};

const PINS_LOG: &str = "pins.ndjson";
const STAGED_PREFIX: &str = ".pin-";

#[derive(Args)]
pub(crate) struct RunsArgs {
    #[command(subcommand)]
    command: RunsCommand,
}

#[derive(Subcommand)]
enum RunsCommand {
    /// Copy a finished run into the pinned tree, which prune never
    /// touches; the run itself stays where it is
    Pin(PinArgs),
    /// Remove exactly one run directory, by id, from the runs root;
    /// refused for a run still held and for anything that is no run
    Rm(RmArgs),
}

#[derive(Args)]
struct RmArgs {
    /// The run id: the run directory's name, a canonical ULID
    runid: String,
    /// The output encoding
    #[arg(long, value_parser = crate::format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
}

#[derive(Args)]
struct PinArgs {
    /// The run id: the run directory's name, a canonical ULID
    runid: String,
    /// The output encoding
    #[arg(long, value_parser = crate::format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
}

pub(crate) fn runs(args: RunsArgs, shared: &Shared) -> Exit {
    let pin_args = match args.command {
        RunsCommand::Pin(pin_args) => pin_args,
        RunsCommand::Rm(rm_args) => {
            let emitter = super::terminal(rm_args.format);
            let outcome = removed(&rm_args.runid, shared).map(|verdict| crate::Vetted {
                events: Vec::new(),
                verdict: verdict.with_field("verb", Value::str("runs rm")),
            });
            return super::finish(emitter, outcome, shared);
        }
    };
    let emitter = super::terminal(pin_args.format);
    let outcome = pinned(&pin_args.runid, shared).map(|verdict| crate::Vetted {
        events: Vec::new(),
        verdict: verdict.with_field("verb", Value::str("runs pin")),
    });
    super::finish(emitter, outcome, shared)
}

/// `runs rm`: remove one run directory. The id must be a canonical
/// ULID (so it can hold no separator or `..`), the entry must be a real
/// directory contained in the canonical runs root (a symlink is never
/// followed or removed), and its grant must provably be dead.
fn removed(runid: &str, shared: &Shared) -> Result<VerdictRecord, Failure> {
    if tier::ulid_name(runid).is_none() {
        return Err(Failure::usage(format!(
            "runs rm: {runid:?} is not a run id: expected a canonical ULID"
        )));
    }
    let trees = contain::trees()?;
    let runs_real = contain::real_dir(&trees.runs)?.ok_or_else(|| {
        Failure::infra(format!(
            "runs rm: no runs root at {}, so no run {runid}",
            trees.runs.display()
        ))
    })?;
    let planned = runs_real.join(runid);
    let meta = fs::symlink_metadata(&planned).map_err(|_| {
        Failure::infra(format!(
            "runs rm: no run {runid} under {}",
            runs_real.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(Failure::infra(format!(
            "runs rm: {} is not a run directory",
            planned.display()
        )));
    }
    let _lock = trees.lock()?;
    let ledger = crate::lease::ledger().map_err(crate::lease::lease_failure)?;
    ledger
        .fence("runs rm", |_| Ok(()))
        .map_err(crate::lease::lease_failure)?;
    let live = |why: String| Failure::coded(Code::RunLive, format!("run {runid}: {why}"));
    match ledger.probe(RecordKind::Grant, &[runid]).first() {
        Some(Probed::Dead) => {
            if let tier::RunLock::Live = tier::run_lock(&planned) {
                return Err(live("its run lock is held".to_owned()));
            }
        }
        Some(Probed::Live) => {
            return Err(live(
                "its grant is held; it is still being written".to_owned(),
            ));
        }
        // A vet holds no grant, and a restart clears the ledger: the
        // run holds `run.lock` while it lives, so a free one proves it
        // dead. A killed run has no verdict, and goes when it is named.
        Some(Probed::Unknown { why }) => match tier::run_lock(&planned) {
            tier::RunLock::Live => return Err(live("its run lock is held".to_owned())),
            tier::RunLock::Unknown(lock) => {
                return Err(live(format!("liveness unknown: {why}; run.lock: {lock}")));
            }
            tier::RunLock::Dead => {}
        },
        _ => return Err(live("the ledger gave no provable answer".to_owned())),
    }
    let bytes = contain::size(&planned)?;
    contain::remove(&runs_real, runid.as_ref(), &planned, shared)
        .map_err(|why| Failure::infra(format!("runs rm: {why}")))?;
    Ok(VerdictRecord::new(Exit::Pass)
        .with_reason(format!("removed {runid}: {bytes} bytes"))
        .with_field("runid", Value::str(runid))
        .with_field("removed", Value::str(planned.to_string_lossy()))
        .with_field("bytes", Value::int(super::clamp(bytes)))
        .with_line(format!("removed {}", planned.display())))
}

/// One entry of the source tree, planned before anything is written.
enum Item {
    Dir { rel: PathBuf, mode: u32 },
    File { rel: PathBuf, mode: u32 },
    Link { rel: PathBuf, target: OsString },
}

fn pinned(runid: &str, shared: &Shared) -> Result<VerdictRecord, Failure> {
    if tier::ulid_name(runid).is_none() {
        return Err(Failure::usage(format!(
            "runs pin: {runid:?} is not a run id: expected a canonical ULID"
        )));
    }
    let trees = contain::trees()?;
    let runs_real = contain::real_dir(&trees.runs)?.ok_or_else(|| {
        Failure::infra(format!(
            "runs pin: no runs root at {}, so no run {runid}",
            trees.runs.display()
        ))
    })?;
    if fs::symlink_metadata(runs_real.join(runid)).is_err() {
        return Err(Failure::infra(format!(
            "runs pin: no run {runid} under {}",
            runs_real.display()
        )));
    }
    let source = contain::contained(&runs_real, runid.as_ref())
        .map_err(|why| Failure::infra(format!("runs pin: {why}")))?;
    let meta =
        fs::symlink_metadata(&source).map_err(|error| contain::io_failure(&source, &error))?;
    if !meta.is_dir() {
        return Err(Failure::infra(format!(
            "runs pin: {} is not a run directory",
            source.display()
        )));
    }
    // Held to the end, from before the probe: no prune deletes the
    // source mid-copy, and no second pin races this one.
    let _lock = trees.lock()?;
    // A run is never copied while it is being written.
    let ledger = crate::lease::ledger().map_err(crate::lease::lease_failure)?;
    ledger
        .fence("runs pin", |_| Ok(()))
        .map_err(crate::lease::lease_failure)?;
    let probed = ledger.probe(RecordKind::Grant, &[runid]);
    // A run gives its grant back before it writes its last record.
    let writing = matches!(tier::run_lock(&source), tier::RunLock::Live);
    match probed.first() {
        Some(Probed::Dead) if !writing => {}
        Some(Probed::Live | Probed::Dead) => {
            return Err(Failure::coded(
                Code::RunLive,
                format!("run {runid}: it is still being written"),
            ));
        }
        // The ledger may be gone; the run's own lock and its verdict are
        // not, as prune judges it.
        Some(Probed::Unknown { why }) => {
            let start = tier::ulid_name(runid).map_or(0, webprobe_lease::Ulid::unix_ms);
            let over = matches!(tier::run_lock(&source), tier::RunLock::Dead)
                && tier::ended(&source, runid, start).is_ok();
            if !over {
                return Err(Failure::coded(
                    Code::RunLive,
                    format!("run {runid}: liveness unknown: {why}"),
                ));
            }
        }
        // No answer, or one this build does not know, never proves free.
        _ => {
            return Err(Failure::coded(
                Code::RunLive,
                format!("run {runid}: the ledger gave no provable answer"),
            ));
        }
    }
    let items = plan(&source)?;
    let pinned_dir = trees
        .pinned_for_write()
        .map_err(|failure| Failure::infra(format!("runs pin: {}", failure.message)))?;
    contain::make_dir(pinned_dir)?;
    let pinned_real = contain::real_dir(pinned_dir)?
        .ok_or_else(|| Failure::infra(format!("runs pin: {} vanished", pinned_dir.display())))?;
    if contain::at_or_under(&pinned_real, &runs_real)
        || contain::at_or_under(&runs_real, &pinned_real)
    {
        return Err(Failure::infra(format!(
            "runs pin: the pinned tree {} and the runs root {} overlap",
            pinned_real.display(),
            runs_real.display()
        )));
    }
    let dest = pinned_real.join(runid);
    if fs::symlink_metadata(&dest).is_ok() {
        return Err(Failure::coded(
            Code::PinExists,
            format!("{} already exists and is never overwritten", dest.display()),
        ));
    }
    // Under the lock no other pin runs, so a leftover is only a killed
    // pin's unpublished copy.
    let staged = pinned_real.join(format!("{STAGED_PREFIX}{runid}"));
    remove_staged(&staged)?;
    interrupt::lock(shared).staged.push(staged.clone());
    let copied = copy_and_verify(&source, &staged, &items).and_then(|copied| {
        contain::sync_dir(&pinned_real)?;
        publish(&staged, &dest, shared)?;
        contain::sync_dir(&pinned_real)?;
        Ok(copied)
    });
    let copied = match copied {
        Ok(copied) => copied,
        Err(failure) => {
            let _ = remove_staged(&staged);
            return Err(failure);
        }
    };
    interrupt::lock(shared)
        .staged
        .retain(|path| path != &staged);
    let at_ms = webprobe_lease::now_ms().map_err(crate::lease::lease_failure)?;
    record(&pinned_real, runid, &source, &dest, &copied, at_ms)?;
    Ok(VerdictRecord::new(Exit::Pass)
        .with_reason(format!(
            "pinned {runid}: {} files, {} bytes, each re-hashed against its source",
            copied.files, copied.bytes
        ))
        .with_field("runid", Value::str(runid))
        .with_field("source", Value::str(source.to_string_lossy()))
        .with_field("pinned", Value::str(dest.to_string_lossy()))
        .with_field("files", Value::int(copied.files as i64))
        .with_field("bytes", Value::int(super::clamp(copied.bytes)))
        .with_field("tree_sha256", Value::str(&copied.tree_sha256))
        .with_line(format!("{} -> {}", source.display(), dest.display()))
        .with_line("the run stays in the runs root; prune may still reclaim it there".to_owned()))
}

/// Walk the run tree without following any symlink and plan every
/// entry. A symlink whose target leaves the run tree, or anything that
/// is neither a directory, a file nor a link, refuses the whole pin
/// before anything is written.
fn plan(source: &Path) -> Result<Vec<Item>, Failure> {
    let mut items = Vec::new();
    let mut refused = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = source.join(&rel);
        let mut names: Vec<OsString> = fs::read_dir(&dir)
            .map_err(|error| contain::io_failure(&dir, &error))?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<_, _>>()
            .map_err(|error| contain::io_failure(&dir, &error))?;
        names.sort();
        for name in names {
            let rel = rel.join(&name);
            let path = source.join(&rel);
            let meta =
                fs::symlink_metadata(&path).map_err(|error| contain::io_failure(&path, &error))?;
            let mode = meta.permissions().mode() & 0o777;
            let kind = meta.file_type();
            if kind.is_symlink() {
                let target =
                    fs::read_link(&path).map_err(|error| contain::io_failure(&path, &error))?;
                match inside(source, &rel, &target) {
                    Ok(()) => items.push(Item::Link {
                        rel,
                        target: target.into_os_string(),
                    }),
                    Err(why) => refused.push(why),
                }
            } else if kind.is_dir() {
                items.push(Item::Dir {
                    rel: rel.clone(),
                    mode,
                });
                stack.push(rel);
            } else if kind.is_file() {
                items.push(Item::File { rel, mode });
            } else {
                refused.push(format!(
                    "{} is neither a file, a directory nor a symlink",
                    path.display()
                ));
            }
        }
    }
    if !refused.is_empty() {
        return Err(Failure::infra(format!(
            "runs pin: refused, nothing is copied: {}",
            refused.join("; ")
        )));
    }
    items.sort_by(|a, b| rel_of(a).cmp(rel_of(b)));
    Ok(items)
}

fn rel_of(item: &Item) -> &Path {
    match item {
        Item::Dir { rel, .. } | Item::File { rel, .. } | Item::Link { rel, .. } => rel,
    }
}

/// Whether a link at `rel` stays inside the run tree, judged on its
/// text: an absolute target, or a `..` above the tree root, escapes.
/// The link is copied as a link, never followed.
fn inside(source: &Path, rel: &Path, target: &Path) -> Result<(), String> {
    let escape = || {
        format!(
            "{} links to {}, outside the run",
            source.join(rel).display(),
            target.display()
        )
    };
    if target.is_absolute() {
        return Err(escape());
    }
    let mut depth: usize = rel.components().count().saturating_sub(1);
    for part in target.components() {
        match part {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => depth = depth.checked_sub(1).ok_or_else(escape)?,
            Component::RootDir | Component::Prefix(_) => return Err(escape()),
        }
    }
    Ok(())
}

struct Copied {
    files: usize,
    bytes: u64,
    tree_sha256: String,
}

/// Copy every planned entry into `staged`, then re-hash each copied
/// file and its source: all three digests must agree.
fn copy_and_verify(source: &Path, staged: &Path, items: &[Item]) -> Result<Copied, Failure> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(staged)
        .map_err(|error| contain::io_failure(staged, &error))?;
    let mut digests = Vec::new();
    let mut bytes = 0u64;
    for item in items {
        match item {
            Item::Dir { rel, .. } => {
                let to = staged.join(rel);
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&to)
                    .map_err(|error| contain::io_failure(&to, &error))?;
            }
            Item::File { rel, mode } => {
                let (size, digest) = copy_file(&source.join(rel), &staged.join(rel), *mode)?;
                bytes = bytes.saturating_add(size);
                digests.push((rel.clone(), digest));
            }
            Item::Link { rel, target } => {
                let to = staged.join(rel);
                symlink(target, &to).map_err(|error| contain::io_failure(&to, &error))?;
            }
        }
    }
    for (rel, digest) in &digests {
        for path in [source.join(rel), staged.join(rel)] {
            let again = hash(&path)?;
            if &again != digest {
                return Err(Failure::infra(format!(
                    "runs pin: {} hashes to {again}, not {digest}; the copy is discarded",
                    path.display()
                )));
            }
        }
    }
    // Directory modes are restored last, so a read-only one never
    // blocks its own copy.
    for item in items.iter().rev() {
        let to = staged.join(rel_of(item));
        match item {
            Item::Dir { mode, .. } => {
                fs::set_permissions(&to, fs::Permissions::from_mode(*mode))
                    .map_err(|error| contain::io_failure(&to, &error))?;
                contain::sync_dir(&to)?;
            }
            Item::File { .. } | Item::Link { .. } => {}
        }
    }
    contain::sync_dir(staged)?;
    let mut tree = Sha256::new();
    for (rel, digest) in &digests {
        tree.update(rel.as_os_str().as_bytes());
        tree.update([0]);
        tree.update(digest.as_bytes());
        tree.update(b"\n");
    }
    Ok(Copied {
        files: digests.len(),
        bytes,
        tree_sha256: hex(&tree.finalize()),
    })
}

/// Copy one regular file without following a final symlink, syncing
/// the copy; returns its size and the digest of the bytes copied.
fn copy_file(from: &Path, to: &Path, mode: u32) -> Result<(u64, String), Failure> {
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(from)
        .map_err(|error| contain::io_failure(from, &error))?;
    if !input
        .metadata()
        .map_err(|error| contain::io_failure(from, &error))?
        .is_file()
    {
        return Err(Failure::infra(format!(
            "runs pin: {} is no longer a regular file",
            from.display()
        )));
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(to)
        .map_err(|error| contain::io_failure(to, &error))?;
    let mut digest = Sha256::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let read = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(contain::io_failure(from, &error)),
        };
        digest.update(&buf[..read]);
        output
            .write_all(&buf[..read])
            .map_err(|error| contain::io_failure(to, &error))?;
        size += read as u64;
    }
    output
        .set_permissions(fs::Permissions::from_mode(mode))
        .and_then(|()| output.sync_all())
        .map_err(|error| contain::io_failure(to, &error))?;
    Ok((size, hex(&digest.finalize())))
}

fn hash(path: &Path) -> Result<String, Failure> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| contain::io_failure(path, &error))?;
    let mut digest = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => digest.update(&buf[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(contain::io_failure(path, &error)),
        }
    }
    Ok(hex(&digest.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Rename the verified copy into place, refusing to replace anything
/// that appeared there. Under the run lock, so a signal's cleanup
/// never empties a copy mid-publication.
fn publish(staged: &Path, dest: &Path, shared: &Shared) -> Result<(), Failure> {
    let mut run = interrupt::lock(shared);
    rename_exclusive(staged, dest).map_err(|error| match error.raw_os_error() {
        Some(libc::EEXIST) | Some(libc::ENOTEMPTY) => Failure::coded(
            Code::PinExists,
            format!("{} appeared during the pin", dest.display()),
        ),
        _ => contain::io_failure(dest, &error),
    })?;
    run.staged.retain(|path| path != staged);
    Ok(())
}

#[cfg(target_os = "linux")]
fn rename_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    let from = std::ffi::CString::new(from.as_os_str().as_bytes())?;
    let to = std::ffi::CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn rename_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    let from = std::ffi::CString::new(from.as_os_str().as_bytes())?;
    let to = std::ffi::CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn remove_staged(path: &Path) -> Result<(), Failure> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(contain::io_failure(path, &error)),
    }
}

/// Append the pin to `pins.ndjson` and sync it. The copy is already in
/// place, so a failure here says so rather than undoing it.
fn record(
    pinned: &Path,
    runid: &str,
    source: &Path,
    dest: &Path,
    copied: &Copied,
    at_ms: u64,
) -> Result<(), Failure> {
    let path = pinned.join(PINS_LOG);
    let line = serde_json::json!({
        "schemaVersion": 1,
        "event": "pin",
        "runid": runid,
        "at_ms": at_ms,
        "source": source,
        "pinned": dest,
        "files": copied.files,
        "bytes": copied.bytes,
        "tree_sha256": copied.tree_sha256,
    });
    let mut bytes =
        serde_json::to_vec(&line).map_err(|error| Failure::infra(format!("runs pin: {error}")))?;
    bytes.push(b'\n');
    let unrecorded = |error: io::Error| {
        Failure::infra(format!(
            "runs pin: {} is pinned, but {} could not record it: {error}",
            dest.display(),
            path.display()
        ))
    };
    let mut file: File = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(unrecorded)?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(unrecorded)
}
