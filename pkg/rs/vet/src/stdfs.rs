//! The native filesystem: symlinks followed, the execute bit read.

use std::path::{Path, PathBuf};

/// The host's own filesystem through `std`: canonicalisation follows
/// symlinks, so containment under the document root is judged on the
/// real path; an executable is a regular file with an execute bit.
#[derive(Clone, Copy, Debug, Default)]
pub struct StdFs;

impl webprobe_plan::HostFs for StdFs {
    fn canonicalize(&self, path: &Path) -> Option<PathBuf> {
        path.canonicalize().ok()
    }

    fn resolves_links(&self) -> bool {
        true
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn is_executable(&self, path: &Path) -> bool {
        path.is_file() && std::fs::metadata(path).is_ok_and(|meta| executable(&meta))
    }

    fn read(&self, path: &Path) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    fn list(&self, path: &Path) -> Option<Vec<(String, PathBuf)>> {
        let entries = std::fs::read_dir(path).ok()?;
        Some(
            entries
                .flatten()
                .map(|entry| {
                    (
                        entry.file_name().to_string_lossy().into_owned(),
                        entry.path(),
                    )
                })
                .collect(),
        )
    }
}

/// Whether any execute bit is set.
#[cfg(unix)]
fn executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

/// A target without mode bits has no execute permission to read, so
/// nothing on it is executable: a `serve command=` refuses there rather
/// than running a file nobody marked.
#[cfg(not(unix))]
fn executable(_: &std::fs::Metadata) -> bool {
    false
}
