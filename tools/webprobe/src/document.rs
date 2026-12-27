//! Reading the document through the generated reader: vet's built-in
//! schema, compiled once per process from the tree the library embeds.
//! Nothing is written to disk to read a document.

use std::path::Path;

use webprobe_kdl::{Item, Reading, reader};
use webprobe_vet::schema::Schema;

use crate::Failure;

/// Read the stdin document `text`, held in memory, as a file of the
/// root `root`, shown as `shown` in its sites.
pub(crate) fn read_text(text: &str, shown: &str, root: &Path) -> Result<Reading<Item>, Failure> {
    let schema = Schema::builtin().map_err(Failure::infra)?;
    schema
        .read_text(text, shown, root, "")
        .map_err(Failure::infra)
}

/// One provider manifest as the reading produced it: every declaration
/// with the line it was written at (the sites come later, from the
/// typed values), and the diagnostics of a manifest the run refuses.
pub(crate) struct ManifestRead {
    pub(crate) decls: Vec<webprobe_provider::manifest::RawDecl>,
    pub(crate) sources: Vec<webprobe_provider::manifest::RawSource>,
    pub(crate) problems: Vec<String>,
}

/// One provider manifest: its declarations, both kinds. The
/// `providers` profile is bound explicitly, so a manifest the flag or
/// environment named is read wherever it lives. A reading that reports
/// diagnostics is a manifest the run refuses, not an infra failure:
/// the messages ride the refusals.
pub(crate) fn read_manifest(entry: &Path) -> Result<ManifestRead, Failure> {
    let schema = Schema::builtin().map_err(Failure::infra)?;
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
                "{}:{}: {}: {}{}",
                diagnostic.line.unwrap_or(0),
                diagnostic.col.unwrap_or(0),
                diagnostic.code.as_str(),
                diagnostic.message.as_deref().unwrap_or(""),
                diagnostic
                    .labels
                    .iter()
                    .map(|label| format!(" (note: {})", label.message))
                    .collect::<String>()
            ));
        }
    }
    // A manifest is never lowered, so its cut URLs are looked for here.
    // A file that cannot be read was already refused by its reading.
    if let Ok(text) = std::fs::read_to_string(entry) {
        for (line, column) in webprobe_plan::cut_values(&entry.to_string_lossy(), &text) {
            problems.push(format!(
                "{line}:{column}: {}: {}",
                webprobe_plan::Code::ValueCutByComment.spelling(),
                webprobe_plan::VALUE_CUT
            ));
        }
    }
    let mut decls = Vec::new();
    let mut sources = Vec::new();
    for item in reading.items() {
        if let webprobe_kdl::TypedItem::Declaration { value, .. } = item {
            match value {
                Item::ProviderDecl(decl) => decls.push(webprobe_provider::manifest::RawDecl {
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
                }),
                Item::SecretSourceDecl(source) => {
                    sources.push(webprobe_provider::manifest::RawSource {
                        name: source.name.as_str().to_owned(),
                        command: source.command.clone(),
                        env_pass: source.env_pass.clone().unwrap_or_default(),
                        timeout_ms: source.timeout_ms,
                    });
                }
                _ => {}
            }
        }
    }
    Ok(ManifestRead {
        decls,
        sources,
        problems,
    })
}
