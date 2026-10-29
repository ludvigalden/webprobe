//! Safe extraction into a staging directory: plain relative paths only,
//! symlinks created last and contained, nothing written through one.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use webprobe_report::Code;

use crate::Failure;

/// Bounds a hostile archive cannot exceed, whatever its headers claim.
const MAX_ENTRIES: usize = 100_000;
const MAX_TOTAL_BYTES: u64 = 4 << 30;
const MAX_LINK_BYTES: u64 = 4096;

/// Extract `archive` into `into`, which must exist and be empty.
pub(crate) fn unzip(archive: &Path, into: &Path) -> Result<(), Failure> {
    let file = File::open(archive).map_err(|error| io_failure(archive, &error))?;
    let mut zip = zip::ZipArchive::new(file)
        .map_err(|error| unsafe_archive(format!("not a readable zip archive: {error}")))?;
    if zip.len() > MAX_ENTRIES {
        return Err(unsafe_archive(format!(
            "{} entries exceed the limit of {MAX_ENTRIES}",
            zip.len()
        )));
    }
    let mut seen = BTreeSet::new();
    let mut members = BTreeSet::new();
    let mut links: Vec<(PathBuf, String)> = Vec::new();
    let mut total = 0u64;
    for index in 0..zip.len() {
        let mut entry = zip
            .by_index(index)
            .map_err(|error| unsafe_archive(format!("entry {index}: {error}")))?;
        let name = entry.name().to_owned();
        let relative = plain(&name)?;
        if !seen.insert(relative.clone()) {
            return Err(unsafe_archive(format!("entry `{name}` appears twice")));
        }
        if entry.is_symlink() {
            if entry.size() > MAX_LINK_BYTES {
                return Err(unsafe_archive(format!(
                    "symlink `{name}` has an oversized target"
                )));
            }
            let mut target = String::new();
            entry
                .read_to_string(&mut target)
                .map_err(|error| unsafe_archive(format!("symlink `{name}`: {error}")))?;
            links.push((relative, target));
            continue;
        }
        members.insert(relative.clone());
        let path = into.join(&relative);
        if entry.is_dir() {
            make_dir(&path)?;
            continue;
        }
        if let Some(parent) = path.parent() {
            make_dir(parent)?;
        }
        let executable = entry.unix_mode().is_some_and(|mode| mode & 0o111 != 0);
        let mode = if executable { 0o755 } else { 0o644 };
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|error| io_failure(&path, &error))?;
        let budget = MAX_TOTAL_BYTES.saturating_sub(total);
        let written = copy_bounded(&mut entry, &mut out, budget)
            .map_err(|error| unsafe_archive(format!("entry `{name}`: {error}")))?;
        if written != entry.size() {
            return Err(unsafe_archive(format!(
                "entry `{name}` holds {written} bytes, its header says {}",
                entry.size()
            )));
        }
        total += written;
        out.sync_all().map_err(|error| io_failure(&path, &error))?;
    }
    let link_paths: BTreeSet<PathBuf> = links.iter().map(|(path, _)| path.clone()).collect();
    for (relative, target) in &links {
        if members.iter().any(|member| member.starts_with(relative)) {
            return Err(unsafe_archive(format!(
                "a member sits at or below symlink `{}`",
                relative.display()
            )));
        }
        if relative
            .ancestors()
            .skip(1)
            .any(|up| link_paths.contains(up))
        {
            return Err(unsafe_archive(format!(
                "symlink `{}` sits below another symlink",
                relative.display()
            )));
        }
        inside(relative, target, &link_paths)?;
        let path = into.join(relative);
        if let Some(parent) = path.parent() {
            make_dir(parent)?;
        }
        std::os::unix::fs::symlink(target, &path).map_err(|error| io_failure(&path, &error))?;
    }
    Ok(())
}

/// An entry name as a relative path of normal components only.
fn plain(name: &str) -> Result<PathBuf, Failure> {
    let trimmed = name.strip_suffix('/').unwrap_or(name);
    let path = Path::new(trimmed);
    let ok = !trimmed.is_empty()
        && !name.contains('\\')
        && !name.contains('\0')
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
    if ok {
        Ok(path.to_path_buf())
    } else {
        Err(unsafe_archive(format!(
            "entry `{name}` is not a plain relative path (absolute, `..` or `.`)"
        )))
    }
}

/// A symlink target, resolved lexically from the link's directory, must
/// stay inside the tree and never step through another symlink: a `..`
/// after a symlink would be resolved by the kernel from wherever that
/// symlink points.
fn inside(link: &Path, target: &str, links: &BTreeSet<PathBuf>) -> Result<(), Failure> {
    let refuse = |why: &str| {
        Err(unsafe_archive(format!(
            "symlink `{}` -> `{target}` {why}",
            link.display()
        )))
    };
    let target_path = Path::new(target);
    if target.is_empty() || target_path.is_absolute() {
        return refuse("is absolute or empty");
    }
    let mut at: Vec<&std::ffi::OsStr> = link
        .parent()
        .map(|parent| parent.iter().collect())
        .unwrap_or_default();
    for part in target_path.components() {
        match part {
            Component::Normal(name) => {
                at.push(name);
                if links.contains(&at.iter().collect::<PathBuf>()) {
                    return refuse("passes through another symlink");
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if at.pop().is_none() {
                    return refuse("resolves outside the extraction directory");
                }
            }
            Component::RootDir | Component::Prefix(_) => return refuse("is absolute"),
        }
    }
    Ok(())
}

fn copy_bounded(from: &mut impl Read, to: &mut impl Write, budget: u64) -> io::Result<u64> {
    let mut buffer = vec![0u8; 1 << 16];
    let mut written = 0u64;
    loop {
        let read = from.read(&mut buffer)?;
        if read == 0 {
            return Ok(written);
        }
        written += read as u64;
        if written > budget {
            return Err(io::Error::other(format!(
                "the archive expands beyond {MAX_TOTAL_BYTES} bytes"
            )));
        }
        to.write_all(&buffer[..read])?;
    }
}

fn make_dir(path: &Path) -> Result<(), Failure> {
    // An existing non-directory (a file or a symlink) refuses: nothing
    // is written through it.
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(unsafe_archive(format!(
                "{} is both a file and a directory",
                path.display()
            )));
        }
        Err(_) => {}
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)
        .map_err(|error| io_failure(path, &error))
}

fn unsafe_archive(why: String) -> Failure {
    Failure::coded(
        Code::BrowserInstallUnverifiable,
        format!("the archive is refused: {why}"),
    )
}

fn io_failure(path: &Path, error: &io::Error) -> Failure {
    Failure::infra(format!("browsers: {}: {error}", path.display()))
}
