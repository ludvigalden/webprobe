//! The library's own [`Reader`]: the request's text read in memory
//! under the built-in schema, with no file written.

use std::path::Path;

use crate::schema::Schema;
use crate::{Read, Reader};

/// Reads the request's text under [`Schema::builtin`], anchored in a
/// directory of the document root as if it were a file there, so the
/// `import`s it holds resolve as they would from that file: from its
/// directory, and never outside the root. The text's sites name
/// [`BuiltinReader::SHOWN`], which vet places in the file the
/// request's origin names.
///
/// The documents it imports are read through kdlith's own host
/// filesystem, not through the request's [`crate::HostFs`]; a host
/// that must not read files refuses `import` by policy
/// ([`crate::VetPolicy::allow_import`]).
pub struct BuiltinReader<'a> {
    root: &'a Path,
    dir: &'a str,
}

impl<'a> BuiltinReader<'a> {
    /// The path the read text carries in its reading's sites.
    pub const SHOWN: &'static str = "<document>";

    /// Read documents anchored at the root of `root`.
    pub fn new(root: &'a Path) -> Self {
        Self { root, dir: "" }
    }

    /// Anchor the document in `dir`, relative to the root; it must
    /// exist there.
    #[must_use]
    pub fn in_dir(mut self, dir: &'a str) -> Self {
        self.dir = dir;
        self
    }
}

impl Reader for BuiltinReader<'_> {
    fn read(&self, source: &str) -> Option<Read> {
        let schema = Schema::builtin().ok()?;
        let reading = schema
            .read_text(source, Self::SHOWN, self.root, self.dir)
            .ok()?;
        Some(Read {
            reading,
            entry: Self::SHOWN.to_owned(),
        })
    }
}
