//! The per-run artifact tree: one directory per run, written durably,
//! where every declared file is either present or the run failed.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The artifact-tree schema version. It is carried by `run.json`, by
/// every `events.ndjson` line and by the `result.json` document, and it
/// rises additively: fields are added, never renamed or removed.
pub const SCHEMA_VERSION: u8 = 1;

/// The reserved subdirectories of a run tree. They are created empty so
/// the tree every run leaves is the tree the design names; `net` holds
/// the `har` header's opt-in capture.
const SUBDIRS: [&str; 5] = ["shots", "captures", "downloads", "net", "logs"];

/// One run's artifact directory, created exclusively: two runs never
/// share a tree, and there is no cross-run store.
#[derive(Clone, Debug)]
pub struct RunTree {
    id: String,
    path: PathBuf,
}

impl RunTree {
    /// Create `<runs_root>/<id>/` with the reserved subdirectories. A
    /// collision is an error, never a retry.
    pub fn create(runs_root: &Path, id: &str) -> io::Result<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(runs_root)
            .map_err(|error| at(runs_root, error))?;
        let path = runs_root.join(id);
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| at(&path, error))?;
        let tree = Self {
            id: id.to_owned(),
            path,
        };
        for name in SUBDIRS {
            DirBuilder::new()
                .mode(0o700)
                .create(tree.path.join(name))
                .map_err(|error| at(&tree.path.join(name), error))?;
        }
        tree.sync()
            .map_err(|error| at(&tree.path, error))
            .map(|()| tree)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn input_path(&self) -> PathBuf {
        self.path.join("input.kdl")
    }

    /// Write one file through a sibling staging file, flushed to disk
    /// and renamed into place, so a reader never sees a partial file.
    pub fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let path = self.path.join(name);
        let staging = self.path.join(format!("{name}.partial"));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&staging)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&staging, &path)
        })();
        if let Err(error) = result {
            // The staging file is never the artifact; its removal only
            // tidies.
            let _ = fs::remove_file(&staging);
            return Err(at(&path, error));
        }
        self.sync().map_err(|error| at(&self.path, error))
    }

    /// Remove one file; used when a write failed after another landed,
    /// so no tree holds artifacts that claim a verdict the run did not
    /// exit with. A file already absent is fine.
    pub fn remove(&self, name: &str) -> io::Result<()> {
        let path = self.path.join(name);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(at(&path, error)),
        }
    }

    /// The declared names that are not files in the tree: a run whose
    /// declared artifact is absent is never green.
    pub fn absent(&self, names: &[&str]) -> Vec<String> {
        names
            .iter()
            .filter(|name| !self.path.join(name).is_file())
            .map(|name| (*name).to_owned())
            .collect()
    }

    fn sync(&self) -> io::Result<()> {
        File::open(&self.path).and_then(|handle| handle.sync_all())
    }
}

/// An I/O error with the path it failed at.
fn at(path: &Path, error: io::Error) -> io::Error {
    io::Error::other(format!("{}: {error}", path.display()))
}
