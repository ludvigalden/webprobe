//! Reading the document through the generated reader: the schema built
//! into the binary, compiled once per process.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use webprobe_kdl::{CheckScope, DiagnosticRecord, Extensions, LAYERED, load, reader};

use crate::Failure;

/// The schema definition documents, by file name. kdlith loads
/// definitions from disk only, so they are written out before loading.
const SCHEMA: [(&str, &str); 14] = [
    ("webprobe.kdl", include_str!("../../../schema/webprobe.kdl")),
    ("header.kdl", include_str!("../../../schema/header.kdl")),
    (
        "structure.kdl",
        include_str!("../../../schema/structure.kdl"),
    ),
    ("values.kdl", include_str!("../../../schema/values.kdl")),
    ("flow.kdl", include_str!("../../../schema/flow.kdl")),
    (
        "navigation.kdl",
        include_str!("../../../schema/navigation.kdl"),
    ),
    (
        "interaction.kdl",
        include_str!("../../../schema/interaction.kdl"),
    ),
    ("waits.kdl", include_str!("../../../schema/waits.kdl")),
    ("reads.kdl", include_str!("../../../schema/reads.kdl")),
    ("checks.kdl", include_str!("../../../schema/checks.kdl")),
    ("capture.kdl", include_str!("../../../schema/capture.kdl")),
    ("network.kdl", include_str!("../../../schema/network.kdl")),
    ("escape.kdl", include_str!("../../../schema/escape.kdl")),
    (
        "providers.kdl",
        include_str!("../../../schema/providers.kdl"),
    ),
];

/// What the reader made of the document.
pub(crate) struct Outcome {
    pub(crate) failed: bool,
    pub(crate) diagnostics: Vec<DiagnosticRecord>,
}

/// Read `entry` and the documents it imports under the built-in schema.
pub(crate) fn read(entry: &Path, run_id: &str) -> Result<Outcome, Failure> {
    let schema = SchemaDir::create(run_id)?;
    let extensions = Extensions::standard().with_resolver(LAYERED);
    let definition = load(
        &[schema.entry().as_path()],
        &extensions,
        CheckScope::Complete,
    )
    .map_err(|records| schema_failure(&records))?;
    let typed = reader(&definition).map_err(|records| schema_failure(&records))?;
    let reading = typed
        .link(CheckScope::Complete)
        .collect(&[entry])
        .map_err(|error| Failure::infra(format!("reader: {error}")))?;
    Ok(Outcome {
        failed: reading.failed(),
        diagnostics: reading.diagnostics().to_vec(),
    })
}

/// A schema the binary carries that does not compile is a broken build.
fn schema_failure(records: &[DiagnosticRecord]) -> Failure {
    let first = records
        .first()
        .map_or("no diagnostic", |record| record.code.as_str());
    Failure::infra(format!(
        "the built-in schema does not compile ({} diagnostics, first {first})",
        records.len()
    ))
}

/// A private directory holding the schema documents for one load.
struct SchemaDir(PathBuf);

impl SchemaDir {
    fn create(run_id: &str) -> Result<Self, Failure> {
        let dir = std::env::temp_dir().join(format!("webprobe-schema-{run_id}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|error| Failure::infra(format!("{}: {error}", dir.display())))?;
        let staged = Self(dir);
        for (name, text) in SCHEMA {
            let path = staged.0.join(name);
            fs::write(&path, text)
                .map_err(|error| Failure::infra(format!("{}: {error}", path.display())))?;
        }
        Ok(staged)
    }

    fn entry(&self) -> PathBuf {
        self.0.join(SCHEMA[0].0)
    }
}

impl Drop for SchemaDir {
    fn drop(&mut self) {
        // A leftover holds only the public schema text; never a failure.
        let _ = fs::remove_dir_all(&self.0);
    }
}
