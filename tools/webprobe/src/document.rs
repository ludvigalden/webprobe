//! Reading the document through the generated reader: the schema built
//! into the binary, compiled once per process.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use webprobe_kdl::{
    CheckScope, DiagnosticRecord, Extensions, Item, LAYERED, Reading, load, reader,
};

use webprobe_plan::policy::{WAIT_CAP_CEILING_MS, WAIT_CAP_DEFAULT_MS};

use crate::Failure;
use crate::interrupt::{self, Shared};

/// The schema definition documents, by file name. kdlith loads
/// definitions from disk only, so they are written out before loading.
pub(crate) const SCHEMA: [(&str, &str); 15] = [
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
    ("audit.kdl", include_str!("../../../schema/audit.kdl")),
];

/// The number written after the first `key` in `text`; 0 when absent.
const fn number_after(text: &str, key: &str) -> u64 {
    let (text, key) = (text.as_bytes(), key.as_bytes());
    let mut at = 0;
    while at + key.len() <= text.len() {
        let mut same = true;
        let mut i = 0;
        while i < key.len() {
            if text[at + i] != key[i] {
                same = false;
                break;
            }
            i += 1;
        }
        if same {
            let mut value = 0;
            let mut digit = at + key.len();
            while digit < text.len() && text[digit].is_ascii_digit() {
                value = value * 10 + (text[digit] - b'0') as u64;
                digit += 1;
            }
            return value;
        }
        at += 1;
    }
    0
}

// The schema bounds the wait cap and the duration wait too; both must
// agree with the policy table, which the plan enforces again.
const _: () = assert!(
    number_after(SCHEMA[1].1, "bound ms min=") == WAIT_CAP_DEFAULT_MS + 1
        && number_after(SCHEMA[1].1, " max=") == WAIT_CAP_CEILING_MS
        && number_after(SCHEMA[7].1, "bound ms max=") == WAIT_CAP_CEILING_MS,
    "the schema's wait bounds must match the policy table"
);

/// Read `entry` and the documents it imports under the built-in schema.
pub(crate) fn read(entry: &Path, run_id: &str, shared: &Shared) -> Result<Reading<Item>, Failure> {
    let schema = SchemaDir::create(run_id, shared)?;
    let extensions = Extensions::standard().with_resolver(LAYERED);
    let definition = load(
        &[schema.entry().as_path()],
        &extensions,
        CheckScope::Complete,
    )
    .map_err(|records| schema_failure(&records))?;
    let typed = reader(&definition).map_err(|records| schema_failure(&records))?;
    typed
        .link(CheckScope::Complete)
        .collect(&[entry])
        .map_err(|error| Failure::infra(format!("reader: {error}")))
}

/// One provider manifest: its declarations, with the line each was
/// written at. The `providers` profile is bound explicitly, so a
/// manifest the flag or environment named is read wherever it lives.
/// A reading that reports diagnostics is a manifest the run refuses,
/// not an infra failure: the messages ride the refusals.
pub(crate) fn read_manifest(
    entry: &Path,
    run_id: &str,
    shared: &Shared,
) -> Result<(Vec<webprobe_provider::manifest::RawDecl>, Vec<String>), Failure> {
    let schema = SchemaDir::create(run_id, shared)?;
    let extensions = Extensions::standard().with_resolver(LAYERED);
    let definition = load(
        &[schema.entry().as_path()],
        &extensions,
        CheckScope::Complete,
    )
    .map_err(|records| schema_failure(&records))?;
    let typed = reader(&definition).map_err(|records| schema_failure(&records))?;
    let reading = typed
        .with_profile("providers")
        .collect(&[entry])
        .map_err(|error| Failure::infra(format!("manifest reader: {error}")))?;
    let mut problems = Vec::new();
    if reading.failed() {
        for diagnostic in reading.diagnostics() {
            problems.push(format!(
                "{}:{}: {}: {}",
                diagnostic.line.unwrap_or(0),
                diagnostic.col.unwrap_or(0),
                diagnostic.code.as_str(),
                diagnostic.message.as_deref().unwrap_or("")
            ));
        }
    }
    let mut decls = Vec::new();
    for item in reading.items() {
        if let webprobe_kdl::TypedItem::Declaration { value, .. } = item
            && let Item::ProviderDecl(decl) = value
        {
            decls.push(webprobe_provider::manifest::RawDecl {
                name: decl.name.as_str().to_owned(),
                command: decl.command.clone(),
                env_pass: decl.env_pass.clone().unwrap_or_default(),
                timeout_ms: decl.timeout_ms,
                secret_ops: decl
                    .secret_ops
                    .clone()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|op| op.as_str().to_owned())
                    .collect(),
                ops: decl
                    .ops
                    .clone()
                    .map(|ops| ops.into_iter().map(|op| op.as_str().to_owned()).collect()),
            });
        }
    }
    Ok((decls, problems))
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

/// A private directory holding the schema documents for one load,
/// listed in the run state while it exists so an interrupt removes it
/// too.
struct SchemaDir {
    path: PathBuf,
    shared: Shared,
}

impl SchemaDir {
    fn create(run_id: &str, shared: &Shared) -> Result<Self, Failure> {
        let path = std::env::temp_dir().join(format!("webprobe-schema-{run_id}"));
        // Created and filled under the run lock, so an interrupt never
        // races a half-written directory.
        let mut run = interrupt::lock(shared);
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| Failure::infra(format!("{}: {error}", path.display())))?;
        let filled = SCHEMA.iter().try_for_each(|(name, text)| {
            let file = path.join(name);
            fs::write(&file, text)
                .map_err(|error| Failure::infra(format!("{}: {error}", file.display())))
        });
        if let Err(failure) = filled {
            // A leftover holds only the public schema text.
            let _ = fs::remove_dir_all(&path);
            return Err(failure);
        }
        run.staged.push(path.clone());
        Ok(Self {
            path,
            shared: Arc::clone(shared),
        })
    }

    fn entry(&self) -> PathBuf {
        self.path.join(SCHEMA[0].0)
    }
}

impl Drop for SchemaDir {
    fn drop(&mut self) {
        let mut run = interrupt::lock(&self.shared);
        run.staged.retain(|dir| *dir != self.path);
        // A leftover holds only the public schema text; never a failure.
        let _ = fs::remove_dir_all(&self.path);
    }
}
