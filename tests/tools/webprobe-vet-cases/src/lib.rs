//! The library cases of the vet fixture suite, run through the
//! `webprobe-vet` crate in process, as one function the native harness
//! and the WASI runner share, so the two cannot drift apart.
//!
//! A case is a row of the corpus directory's `expect.txt`; the options
//! that shape the run are `fs=none|std`, `origin=<label>:<line>:<column>`,
//! `deny=<item>+…` and `max-reserve=<MiB>:<millicores>`. [`observe`]
//! runs one document and [`Observation`] renders everything the run
//! shows, the verdict, each refusal with its site and message and the
//! host reads, as one line that carries no path of the machine it ran
//! on. The runner prints that line for each case; the corpus's
//! committed golden holds the lines, and a run on any target must
//! reproduce them.

pub mod corpus;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use webprobe_vet::{
    BuiltinReader, HostFs, NoFs, ReserveCap, SiteOrigin, StdFs, VetPolicy, VetRequest, lexical,
};

/// What a run of one document showed.
pub struct Observation {
    /// 0 accepted, 2 refused, 4 a fault.
    pub exit: i32,
    /// Each refusal as (code, source, line, column, message).
    pub refusals: Vec<(String, String, u32, u32, String)>,
    /// Each host read as `verb:path`.
    pub needs: Vec<String>,
}

impl Observation {
    /// The refusal codes, sorted and without repeats.
    #[must_use]
    pub fn codes(&self) -> Vec<String> {
        let mut codes: Vec<String> = self.refusals.iter().map(|r| r.0.clone()).collect();
        codes.sort();
        codes.dedup();
        codes
    }

    /// The refusals' sites as `source:line:column`, in order.
    #[must_use]
    pub fn sites(&self) -> Vec<String> {
        self.refusals
            .iter()
            .map(|r| format!("{}:{}:{}", r.1, r.2, r.3))
            .collect()
    }

    /// The line the golden holds for the case `id`: every refusal in
    /// order with its message, the root made `<root>`, and the needs.
    #[must_use]
    pub fn line(&self, id: &str, root: &Path) -> String {
        let root = root.to_string_lossy();
        let mut line = format!("{id} exit={}", self.exit);
        for (code, source, row, column, message) in &self.refusals {
            let message = message.replace(root.as_ref(), "<root>");
            let _ = write!(
                line,
                " | {code} {source}:{row}:{column} {}",
                message.escape_debug()
            );
        }
        let _ = write!(line, " | needs [{}]", self.needs.join(","));
        line
    }
}

/// The filesystem a host without `canonicalize` supplies: the target's
/// own reads, with a path resolved lexically when it exists. `std`
/// cannot canonicalise on WASI, and the corpus holds no symlink, so
/// `resolves_links` stays `true` and the cases meet the same rules as
/// on the native filesystem.
pub struct LexicalFs;

impl HostFs for LexicalFs {
    fn canonicalize(&self, path: &Path) -> Option<PathBuf> {
        fs::metadata(path).ok().map(|_| lexical(path))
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

    fn is_executable(&self, _: &Path) -> bool {
        false
    }

    fn read(&self, path: &Path) -> Option<Vec<u8>> {
        fs::read(path).ok()
    }

    fn list(&self, path: &Path) -> Option<Vec<(String, PathBuf)>> {
        let entries = fs::read_dir(path).ok()?;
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

/// Run the document `id` under `root`, the options as `option` gives
/// them. `std_fs` is the filesystem the `fs=std` default means: the
/// native one, or [`LexicalFs`] where `std` cannot canonicalise.
///
/// # Errors
///
/// An option that is not understood, or a document that cannot be read.
pub fn observe(
    root: &Path,
    id: &str,
    option: &dyn Fn(&str) -> Option<String>,
    std_fs: &dyn HostFs,
) -> Result<Observation, String> {
    let source = fs::read_to_string(root.join(id)).map_err(|error| format!("{id}: {error}"))?;
    let reader = BuiltinReader::new(root);
    let fs: &dyn HostFs = match option("fs").as_deref() {
        None | Some("std") => std_fs,
        Some("none") => &NoFs,
        Some(other) => return Err(format!("fs={other} is not `none` or `std`")),
    };
    let request = VetRequest::new(&source, &reader, root, fs)
        .with_origin(origin(option("origin").as_deref())?)
        .with_policy(policy(option)?);
    Ok(match webprobe_vet::vet(&request) {
        Ok(report) => observation_of(&report),
        Err(_) => Observation {
            exit: 4,
            refusals: Vec::new(),
            needs: Vec::new(),
        },
    })
}

/// What a vet's report shows: the exit (0 accepted, 2 refused), each
/// refusal and each host read.
#[must_use]
pub fn observation_of(report: &webprobe_vet::VetReport) -> Observation {
    Observation {
        exit: if report.accepted.is_some() { 0 } else { 2 },
        refusals: report
            .refusals
            .iter()
            .map(|r| {
                (
                    r.code.clone(),
                    r.source.clone(),
                    r.line,
                    r.column,
                    r.message.clone(),
                )
            })
            .collect(),
        needs: report
            .host_reads
            .iter()
            .map(|need| format!("{}:{}", need.verb, need.path))
            .collect(),
    }
}

/// The native filesystem, for the harness.
#[must_use]
pub fn native_fs() -> &'static dyn HostFs {
    &StdFs
}

/// The filesystem `fs=std` means on the target this is built for.
#[must_use]
pub fn target_fs() -> &'static dyn HostFs {
    if cfg!(target_os = "wasi") {
        &LexicalFs
    } else {
        &StdFs
    }
}

/// The origin an `origin=` option names, else the document itself.
fn origin(option: Option<&str>) -> Result<SiteOrigin, String> {
    let Some(option) = option else {
        return Ok(SiteOrigin::file("<stdin>"));
    };
    let mut parts = option.rsplitn(3, ':');
    let (Some(column), Some(line), Some(label)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!("origin={option} is not <label>:<line>:<column>"));
    };
    let number = |text: &str| {
        text.parse::<u32>()
            .map_err(|_| format!("origin={option}: {text:?} is not a number"))
    };
    Ok(SiteOrigin::embedded(label, number(line)?, number(column)?))
}

/// The policy the `deny=` and `max-reserve=` options make.
fn policy(option: &dyn Fn(&str) -> Option<String>) -> Result<VetPolicy, String> {
    let mut policy = VetPolicy::ALLOW_ALL;
    if let Some(items) = option("deny") {
        for item in items.split('+') {
            match item {
                "host-reads" => policy.allow_host_reads = false,
                "serve" => policy.allow_serve = false,
                "import" => policy.allow_import = false,
                "eval" => policy.allow_eval = false,
                "har" => policy.allow_har = false,
                other => return Err(format!("deny={other} names no policy item")),
            }
        }
    }
    if let Some(cap) = option("max-reserve") {
        let (memory, cores) = cap
            .split_once(':')
            .ok_or_else(|| format!("max-reserve={cap} is not <MiB>:<millicores>"))?;
        let number = |text: &str| {
            text.parse::<u64>()
                .map_err(|_| format!("max-reserve={cap}: {text:?} is not a number"))
        };
        policy = policy.with_max_reserve(ReserveCap::new(number(memory)?, number(cores)?));
    }
    Ok(policy)
}

/// One row of a manifest: the document and its options.
pub struct Row {
    /// The document, relative to the corpus directory.
    pub id: String,
    /// The `key=value` options of the row.
    pub options: Vec<(String, String)>,
}

impl Row {
    /// The value of option `key`.
    #[must_use]
    pub fn option(&self, key: &str) -> Option<String> {
        self.options
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    }
}

/// The rows of `expect.txt` text: `case exit codes options…`, a `#` line
/// a comment. Quoted option values are not read; a row that has one is
/// refused rather than read wrongly.
///
/// # Errors
///
/// A row of fewer than three fields, or an option without `=`.
pub fn rows(text: &str) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains('"') {
            return Err(format!("{line}: quoted options are not read here"));
        }
        let mut fields = line.split_whitespace();
        let (Some(id), Some(_exit), Some(_codes)) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(format!("{line}: a row is `case exit codes options`"));
        };
        let mut options = Vec::new();
        for field in fields {
            let (key, value) = field
                .split_once('=')
                .ok_or_else(|| format!("{line}: option {field:?} has no `=`"))?;
            options.push((key.to_owned(), value.to_owned()));
        }
        rows.push(Row {
            id: id.to_owned(),
            options,
        });
    }
    Ok(rows)
}
