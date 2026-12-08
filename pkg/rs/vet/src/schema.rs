//! The built-in schema: its documents, its version and digest, and its
//! compiled form. The documents are one tree whose imports are written
//! from the tree's root (`import "/header.kdl"`), so the same tree
//! resolves from a directory `webprobe schema --out` wrote, from a
//! named kdlith source, or from the embedded copy this module compiles
//! without touching the disk. Reading a document goes through the
//! compiled [`Schema`].

use std::path::Path;
use std::sync::OnceLock;

use kdlith_engine::{NormPath, SourceHome};
use webprobe_kdl::{
    CheckScope, Definition, DiagnosticRecord, Extensions, Item, LAYERED, ReadOptions, Reading,
    Source, SourceTree, load_sources_with, reader,
};
use webprobe_plan::policy::{WAIT_CAP_CEILING_MS, WAIT_CAP_DEFAULT_MS};

/// The name the built-in tree is registered under, and the one a host
/// gives `--source` to resolve the written-out tree beside its own.
pub const SOURCE: &str = "webprobe";

/// The schema definition documents, by file name; the first is the
/// entry.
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

/// The schema's own version: the N of `schema webprobe version="N"`,
/// which changes only on a breaking schema change (see the
/// compatibility policy in `context.internal/reference/20_kdlith_integration.md`).
pub const VERSION: u64 = number_after(SCHEMA[0].1, "schema webprobe version=\"");

/// Every document of the tree names the same version, and it is a real
/// one.
const fn same_version() -> bool {
    let mut at = 0;
    while at < SCHEMA.len() {
        if number_after(SCHEMA[at].1, "schema webprobe version=\"") != VERSION {
            return false;
        }
        at += 1;
    }
    VERSION > 0
}

const _: () = assert!(
    same_version(),
    "every schema document must carry the one schema version"
);

/// The digest of the built-in schema: kdlith's canonical tree digest,
/// `sha256:<hex>`, over the documents as `webprobe schema --out` writes
/// them. One line per file, `<hex sha256 of its bytes>  <name>\n`, in
/// the byte order of the names, hashed again; it is the value `kdlith
/// sources` computes over the written-out directory. Every place that
/// states the schema's digest states this one.
pub fn digest() -> String {
    let mut lines: Vec<(&str, String)> = SCHEMA
        .iter()
        .map(|(name, text)| (*name, crate::sha256(text.as_bytes())))
        .collect();
    lines.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut all = Vec::new();
    for (name, hex) in lines {
        all.extend_from_slice(hex.as_bytes());
        all.extend_from_slice(b"  ");
        all.extend_from_slice(name.as_bytes());
        all.push(b'\n');
    }
    format!("sha256:{}", crate::sha256(&all))
}

/// The compiled built-in schema.
pub struct Schema {
    definition: Definition,
}

impl Schema {
    /// The built-in schema, compiled once per process from the embedded
    /// tree, with no file written or read. A schema that does not
    /// compile is a broken build; the error says so in one line.
    pub fn builtin() -> Result<&'static Self, String> {
        static COMPILED: OnceLock<Result<Schema, String>> = OnceLock::new();
        COMPILED
            .get_or_init(Self::compile)
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Compile the embedded tree as the named source [`SOURCE`], its
    /// entry anchored at the source's root so the documents' `/`
    /// imports resolve inside it.
    fn compile() -> Result<Self, String> {
        let extensions = Extensions::standard().with_resolver(LAYERED);
        let tree = SourceTree::embedded(SCHEMA.iter().map(|(name, text)| (*name, *text)));
        let entry = Source::new(SCHEMA[0].0, SCHEMA[0].1).at(SourceHome::Named {
            source: SOURCE.to_owned(),
            dir: NormPath::root(),
        });
        let options = ReadOptions::new().with_source(SOURCE, tree);
        let definition = load_sources_with(&[entry], &extensions, CheckScope::Complete, options)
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

    /// Read `text`, held in memory, as the file `shown` of the
    /// directory `dir` under `root`: its relative `import`s resolve
    /// from `dir` and may reach anything under `root` and nothing
    /// outside it, as for a file there, and its sites name `shown`.
    /// `dir` is relative to `root`, `""` for the root itself, and must
    /// exist there.
    pub fn read_text(
        &self,
        text: &str,
        shown: &str,
        root: &Path,
        dir: &str,
    ) -> Result<Reading<Item>, String> {
        let dir = NormPath::parse(dir).map_err(|error| format!("{dir:?}: {error}"))?;
        let typed = reader(&self.definition).map_err(|records| failure(&records))?;
        let source = Source::new(shown, text).at(SourceHome::LocalAt { dir });
        typed
            .with_options(ReadOptions::new().with_root(root))
            .link(CheckScope::Complete)
            .collect_sources(&[source])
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
