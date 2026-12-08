//! Reading the document through the generated reader: vet's built-in
//! schema, written to a private directory and compiled per read.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use webprobe_kdl::{Item, Reading, reader};
use webprobe_vet::schema::{SCHEMA, Schema};

use crate::Failure;
use crate::interrupt::{self, Shared};

/// Read `entry` and the documents it imports under the built-in schema.
pub(crate) fn read(entry: &Path, run_id: &str, shared: &Shared) -> Result<Reading<Item>, Failure> {
    let dir = SchemaDir::create(run_id, shared)?;
    let schema = Schema::load(&dir.entry()).map_err(Failure::infra)?;
    schema.read_document(entry).map_err(Failure::infra)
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
    let dir = SchemaDir::create(run_id, shared)?;
    let schema = Schema::load(&dir.entry()).map_err(Failure::infra)?;
    let typed = reader(schema.definition())
        .map_err(|records| Failure::infra(webprobe_vet::schema::failure(&records)))?;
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
