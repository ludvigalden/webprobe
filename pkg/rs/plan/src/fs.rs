//! The host filesystem as vet sees it: one trait every filesystem use of
//! lowering and of the host reads goes through, so a host without a
//! native filesystem (a WASI embedder, a host that allows no reads)
//! supplies its own and the rules stay the same.

use std::path::{Component, Path, PathBuf};

/// The host filesystem vet reads through. Paths are host paths: the
/// document root joined with what the document wrote. Containment under
/// the root is judged by the caller on what [`HostFs::canonicalize`]
/// answers.
///
/// Whenever [`HostFs::resolves_links`] is `true`, `canonicalize` must
/// follow every symlink, so the path it answers is where `read`,
/// `list`, `is_dir` and the rest really go. A host that cannot answers
/// `false`, canonicalises lexically, and vet then refuses every
/// `import`, `serve` and host path as `policy-denied`, since a lexical
/// path cannot show a symlink leaving the root.
pub trait HostFs {
    /// `path` with every symlink followed, when it resolves; `None`
    /// when it does not exist.
    fn canonicalize(&self, path: &Path) -> Option<PathBuf>;

    /// Whether [`HostFs::canonicalize`] follows symlinks, so a path it
    /// answers is where the file really is. When `false`, documents may
    /// not import, serve or name a host path.
    fn resolves_links(&self) -> bool;

    /// Whether `path` is a directory, symlinks followed.
    fn is_dir(&self, path: &Path) -> bool;

    /// Whether `path` is a regular file, symlinks followed.
    fn is_file(&self, path: &Path) -> bool;

    /// Whether `path` is a regular file the host may execute.
    fn is_executable(&self, path: &Path) -> bool;

    /// The whole content of the file at `path`, or `None` when it cannot
    /// be read.
    fn read(&self, path: &Path) -> Option<Vec<u8>>;

    /// The entries of the directory at `path`, each as its name in text
    /// and its own path, in no particular order; `None` when it cannot
    /// be listed.
    fn list(&self, path: &Path) -> Option<Vec<(String, PathBuf)>>;
}

/// A host that reads nothing: every path resolves lexically and exists
/// as neither a file nor a directory. It resolves no links, so vet
/// refuses a document that imports, serves or names a host path as
/// `policy-denied`, and one that does none of these vets as it would
/// anywhere. Lowering over it never panics.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoFs;

impl HostFs for NoFs {
    fn canonicalize(&self, path: &Path) -> Option<PathBuf> {
        Some(lexical(path))
    }

    fn resolves_links(&self) -> bool {
        false
    }

    fn is_dir(&self, _: &Path) -> bool {
        false
    }

    fn is_file(&self, _: &Path) -> bool {
        false
    }

    fn is_executable(&self, _: &Path) -> bool {
        false
    }

    fn read(&self, _: &Path) -> Option<Vec<u8>> {
        None
    }

    fn list(&self, _: &Path) -> Option<Vec<(String, PathBuf)>> {
        None
    }
}

/// `path` normalised without touching a filesystem: `.` dropped, `..`
/// taking the segment before it. For a host that resolves paths
/// lexically; it never follows a symlink.
pub fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}
