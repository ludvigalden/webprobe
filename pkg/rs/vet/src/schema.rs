//! The built-in schema: its documents, its digest, and compiling it.
//! Compiling reads the documents from a directory the caller wrote
//! them to, since the pinned kdlith loads definitions from disk only;
//! reading a document goes through the compiled [`Schema`].

use std::path::Path;

use webprobe_kdl::{CheckScope, Definition, DiagnosticRecord, Extensions, Item, LAYERED, Reading};
use webprobe_plan::policy::{WAIT_CAP_CEILING_MS, WAIT_CAP_DEFAULT_MS};

/// The schema definition documents, by file name. kdlith loads
/// definitions from disk only, so they are written out before loading.
pub const SCHEMA: [(&str, &str); 15] = [
    (
        "webprobe.kdl",
        include_str!("../../../../schema/webprobe.kdl"),
    ),
    ("header.kdl", include_str!("../../../../schema/header.kdl")),
    (
        "structure.kdl",
        include_str!("../../../../schema/structure.kdl"),
    ),
    ("values.kdl", include_str!("../../../../schema/values.kdl")),
    ("flow.kdl", include_str!("../../../../schema/flow.kdl")),
    (
        "navigation.kdl",
        include_str!("../../../../schema/navigation.kdl"),
    ),
    (
        "interaction.kdl",
        include_str!("../../../../schema/interaction.kdl"),
    ),
    ("waits.kdl", include_str!("../../../../schema/waits.kdl")),
    ("reads.kdl", include_str!("../../../../schema/reads.kdl")),
    ("checks.kdl", include_str!("../../../../schema/checks.kdl")),
    (
        "capture.kdl",
        include_str!("../../../../schema/capture.kdl"),
    ),
    (
        "network.kdl",
        include_str!("../../../../schema/network.kdl"),
    ),
    ("escape.kdl", include_str!("../../../../schema/escape.kdl")),
    (
        "providers.kdl",
        include_str!("../../../../schema/providers.kdl"),
    ),
    ("audit.kdl", include_str!("../../../../schema/audit.kdl")),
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

/// The digest of the built-in schema: every document's name and text,
/// each followed by a NUL, in table order. A document vetted under one
/// digest vets the same under it again.
pub fn digest() -> String {
    let mut all = Vec::new();
    for (name, text) in SCHEMA {
        all.extend_from_slice(name.as_bytes());
        all.push(0);
        all.extend_from_slice(text.as_bytes());
        all.push(0);
    }
    crate::sha256(&all)
}

/// The compiled built-in schema.
pub struct Schema {
    definition: Definition,
}

impl Schema {
    /// Compile the schema whose entry document `entry` names, its
    /// siblings beside it. A schema that does not compile is a broken
    /// build; the error says so in one line.
    pub fn load(entry: &Path) -> Result<Self, String> {
        let extensions = Extensions::standard().with_resolver(LAYERED);
        let definition = webprobe_kdl::load(&[entry], &extensions, CheckScope::Complete)
            .map_err(|records| failure(&records))?;
        Ok(Self { definition })
    }

    /// The compiled definition, for a reader of another profile.
    pub fn definition(&self) -> &Definition {
        &self.definition
    }

    /// Read the probe document at `entry` and the documents it imports.
    pub fn read_document(&self, entry: &Path) -> Result<Reading<Item>, String> {
        let typed = webprobe_kdl::reader(&self.definition).map_err(|records| failure(&records))?;
        typed
            .link(CheckScope::Complete)
            .collect(&[entry])
            .map_err(|error| format!("reader: {error}"))
    }
}

/// A schema the binary carries that does not compile, in one line.
pub fn failure(records: &[DiagnosticRecord]) -> String {
    let first = records
        .first()
        .map_or("no diagnostic", |record| record.code.as_str());
    format!(
        "the built-in schema does not compile ({} diagnostics, first {first})",
        records.len()
    )
}
