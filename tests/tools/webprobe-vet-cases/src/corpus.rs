//! The whole vet corpus (`tests/fixtures/vet`, and the compatibility
//! corpus as its `accept` category) through the `webprobe-vet` library,
//! as one function the native run and the WASI run share.
//!
//! Each row of an `expect.txt` says what the `webprobe` **binary** does
//! with a document. [`observe_row`] builds from the row the request the
//! binary builds (`tools/webprobe/src/lib.rs`, `vet_document`): the
//! document as `<stdin>`, the row's root, `--set` params, `--class`,
//! `--engine`, [`VetPolicy::ALLOW_ALL`], a budget and a provider check.
//! It runs the library and returns what the run showed, or says why the
//! library cannot stand in for the binary on that row ([`Outcome::Elided`]).
//!
//! How a row maps:
//!
//! - `verb=vet` (the default) and `args="vet …"`: the row's exit and
//!   codes are the library's, compared exactly.
//! - `verb=run` and `args="run …"`: the binary vets first, then leases
//!   and launches. A row that exits 2 was refused by vet and is compared
//!   exactly; every other row got past vet, so the library must accept
//!   the document (exit 0, no codes) and the rest of the row's exit is
//!   the lease's, the launch's or the run's, which is not judged here.
//! - the `library` category's own rows run through the same code the
//!   library cases use, with their `fs=`, `deny=`, `max-reserve=` and
//!   `origin=` options.
//!
//! Flags that only shape the binary's output or its lease (`--format`,
//! `--level`, `--lease-timeout`, `--map-host`, `--tls-host`) are read and ignored; a flag the
//! library has no part in is an elision, and so is every row whose
//! subject is the binary itself (usage errors, the run tree, signals,
//! faults). The reasons are in [`elided`].

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use kdlith_parse::{Event, Parser, Value};
use webprobe_kdl::{Item, TypedItem};
use webprobe_plan::{Class, Site};
use webprobe_vet::schema::Schema;
use webprobe_vet::{
    Budget, BuiltinReader, Engine, HostFs, ProviderCheck, Refusal, SiteOrigin, VetRequest, lexical,
};

use crate::{Observation, observation_of, observe};

/// The stdin cap of the binary, in bytes: a larger document never
/// reaches the library.
const STDIN_CAP: usize = 1_048_576;

/// The budget every row is vetted against, in place of the binary's
/// probe of the host: the corpus's `reserve` rows are host-independent
/// (a value far above any budget, a value under the class default), so
/// a fixed figure answers them as the probe does.
const BUDGET: Budget = Budget {
    memory_bytes: 8 * 1024 * 1024 * 1024,
    millicores: 4000,
};

/// One row of a manifest.
#[derive(Debug)]
pub struct Row {
    /// `<category>/<id>`.
    pub name: String,
    pub category: String,
    pub id: String,
    /// The manifest's directory: where the row's documents are.
    pub dir: PathBuf,
    /// The tree the row belongs to, whose path no golden line holds:
    /// `<corpus>` for the vet corpus, `<compat>` for the compatibility
    /// corpus.
    pub base: (PathBuf, &'static str),
    /// The exit the binary is expected to return.
    pub exit: i32,
    /// The expected diagnostic codes, sorted.
    pub codes: Vec<String>,
    pub options: BTreeMap<String, String>,
}

impl Row {
    fn option(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(String::as_str)
    }
}

/// What a row showed.
#[derive(Debug)]
pub enum Outcome {
    /// The library's observation: the golden's line, the exit and codes.
    Observed {
        line: String,
        exit: i32,
        codes: Vec<String>,
    },
    /// The library cannot stand in for the binary on this row.
    Elided(String),
    /// A WASI-only divergence: the golden holds the native observation,
    /// and this target refuses where it accepts (the execute bit, which
    /// its `std` cannot read). It carries what this target showed; the run
    /// compares it with the golden's native line, which it may equal.
    WasiRefuses {
        line: String,
        exit: i32,
        codes: Vec<String>,
    },
}

/// The rows of every `expect.txt` under `corpus`, in path order, and,
/// as the `accept` category, those of `compat`'s own.
///
/// # Errors
///
/// A manifest that cannot be read or a row that is malformed.
pub fn read_rows(corpus: &Path, compat: Option<&Path>) -> Result<Vec<Row>, String> {
    let mut manifests = Vec::new();
    collect(corpus, &mut manifests)?;
    manifests.sort();
    let mut rows = Vec::new();
    for manifest in manifests {
        let dir = manifest.parent().unwrap_or(corpus).to_path_buf();
        let category = dir
            .strip_prefix(corpus)
            .map_err(|_| format!("{} is outside the corpus", manifest.display()))?
            .to_string_lossy()
            .into_owned();
        read_manifest_rows(
            &manifest,
            &(corpus.to_path_buf(), "<corpus>"),
            &category,
            &mut rows,
        )?;
    }
    if let Some(compat) = compat {
        let base = (compat.to_path_buf(), "<compat>");
        read_manifest_rows(&compat.join("expect.txt"), &base, "accept", &mut rows)?;
    }
    // A name names one row: the golden is keyed by it.
    let mut seen = BTreeSet::new();
    for row in &rows {
        if !seen.insert(row.name.as_str()) {
            return Err(format!("{}: two rows have this name", row.name));
        }
    }
    Ok(rows)
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", dir.display()))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|error| format!("{}: {error}", path.display()))?;
        if kind.is_dir() {
            collect(&path, out)?;
        } else if kind.is_file() && entry.file_name() == "expect.txt" {
            out.push(path);
        }
    }
    Ok(())
}

fn read_manifest_rows(
    manifest: &Path,
    base: &(PathBuf, &'static str),
    category: &str,
    rows: &mut Vec<Row>,
) -> Result<(), String> {
    let text =
        fs::read_to_string(manifest).map_err(|error| format!("{}: {error}", manifest.display()))?;
    let dir = manifest.parent().unwrap_or(Path::new("/")).to_path_buf();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = format!("{}:{}", manifest.display(), index + 1);
        let fields = split(line).map_err(|why| format!("{at}: {why}"))?;
        let [id, exit, codes, rest @ ..] = fields.as_slice() else {
            return Err(format!("{at}: expected `case exit codes [options]`"));
        };
        let exit = exit
            .parse()
            .map_err(|_| format!("{at}: exit {exit:?} is not a number"))?;
        let mut codes: Vec<String> = if codes == "-" {
            Vec::new()
        } else {
            codes.split(',').map(str::to_owned).collect()
        };
        codes.sort();
        let mut options = BTreeMap::new();
        for option in rest {
            let (key, value) = option
                .split_once('=')
                .ok_or_else(|| format!("{at}: option {option:?} is not key=value"))?;
            options.insert(key.to_owned(), value.to_owned());
        }
        rows.push(Row {
            name: format!("{category}/{id}"),
            category: category.to_owned(),
            id: id.clone(),
            dir: dir.clone(),
            base: base.clone(),
            exit,
            codes,
            options,
        });
    }
    Ok(())
}

/// Whitespace-separated fields; a `"…"` span keeps its spaces and loses
/// its quotes.
fn split(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut open = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                open = true;
            }
            c if c.is_whitespace() && !quoted => {
                if open {
                    fields.push(std::mem::take(&mut field));
                    open = false;
                }
            }
            c => {
                field.push(c);
                open = true;
            }
        }
    }
    if quoted {
        return Err("a quoted value is not closed".to_owned());
    }
    if open {
        fields.push(field);
    }
    Ok(fields)
}

/// A filesystem for a host whose `std` cannot canonicalise (WASI): every
/// link on the way to a path is read and followed here, component by
/// component, so a path it answers is where `read` really goes and
/// containment is judged on it, as on the native filesystem.
pub struct LinkFs;

/// The most links one path resolves through, as Linux bounds a chain.
const MAX_HOPS: usize = 40;

impl HostFs for LinkFs {
    fn canonicalize(&self, path: &Path) -> Option<PathBuf> {
        if !path.is_absolute() {
            return None;
        }
        let mut pending: VecDeque<OsString> = segments(path).collect();
        // `out` holds no link, so a `..` is a plain pop, as the kernel
        // takes it after the links before it are resolved.
        let mut out = PathBuf::from("/");
        let mut hops = 0;
        while let Some(segment) = pending.pop_front() {
            if segment == ".." {
                // As the kernel: the component before a `..` must be a
                // directory (`f/..` with `f` a file is `ENOTDIR`).
                if !out.is_dir() {
                    return None;
                }
                out.pop();
                continue;
            }
            out.push(&segment);
            if !fs::symlink_metadata(&out).ok()?.file_type().is_symlink() {
                continue;
            }
            hops += 1;
            if hops > MAX_HOPS {
                return None;
            }
            let target = fs::read_link(&out).ok()?;
            out.pop();
            // An absolute target is a path of the guest: on WASI the
            // preopens' own names (`/corpus/…`), not the host's.
            if target.has_root() {
                out = PathBuf::from("/");
            }
            for part in segments(&target).collect::<Vec<_>>().into_iter().rev() {
                pending.push_front(part);
            }
        }
        Some(out)
    }

    fn resolves_links(&self) -> bool {
        true
    }

    fn is_dir(&self, path: &Path) -> bool {
        self.canonicalize(path).is_some_and(|real| real.is_dir())
    }

    fn is_file(&self, path: &Path) -> bool {
        self.canonicalize(path).is_some_and(|real| real.is_file())
    }

    fn is_executable(&self, _: &Path) -> bool {
        false
    }

    fn read(&self, path: &Path) -> Option<Vec<u8>> {
        fs::read(self.canonicalize(path)?).ok()
    }

    fn list(&self, path: &Path) -> Option<Vec<(String, PathBuf)>> {
        let real = self.canonicalize(path)?;
        let entries = fs::read_dir(real).ok()?;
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

/// The names and `..`s of a path, the root and `.` left out.
fn segments(path: &Path) -> impl Iterator<Item = OsString> + '_ {
    path.components().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_owned()),
        Component::ParentDir => Some(OsString::from("..")),
        _ => None,
    })
}

/// The filesystem a row is vetted over, noting whether the verdict asked
/// for an execute bit: WASI's `std` cannot read one, so a row whose
/// verdict turns on it is not one the two targets can agree on.
struct Noting<'a> {
    inner: &'a dyn HostFs,
    executable: Cell<bool>,
}

impl HostFs for Noting<'_> {
    fn canonicalize(&self, path: &Path) -> Option<PathBuf> {
        self.inner.canonicalize(path)
    }

    fn resolves_links(&self) -> bool {
        self.inner.resolves_links()
    }

    fn is_dir(&self, path: &Path) -> bool {
        self.inner.is_dir(path)
    }

    fn is_file(&self, path: &Path) -> bool {
        self.inner.is_file(path)
    }

    fn is_executable(&self, path: &Path) -> bool {
        self.executable.set(true);
        self.inner.is_executable(path)
    }

    fn read(&self, path: &Path) -> Option<Vec<u8>> {
        self.inner.read(path)
    }

    fn list(&self, path: &Path) -> Option<Vec<(String, PathBuf)>> {
        self.inner.list(path)
    }
}

/// Run one row. `std_fs` is the filesystem the vet reads the host
/// through: the native one, or [`LinkFs`] where `std` cannot canonicalise.
///
/// # Errors
///
/// A document or option the runner cannot read at all.
pub fn observe_row(row: &Row, std_fs: &dyn HostFs) -> Result<Outcome, String> {
    if let Some(why) = elided(row) {
        return Ok(Outcome::Elided(why));
    }
    let setup = match setup(row) {
        Ok(setup) => setup,
        Err(why) => return Ok(Outcome::Elided(why)),
    };
    let doc = row.dir.join(row.option("doc").unwrap_or(&row.id));
    let bytes = fs::read(&doc).map_err(|error| format!("{}: {error}", doc.display()))?;
    let Ok(mut text) = String::from_utf8(bytes) else {
        return Ok(Outcome::Elided(
            "the document is not UTF-8: the binary reads its bytes, the library takes text"
                .to_owned(),
        ));
    };
    if let Some(size) = row.option("stdin-size") {
        let size: usize = size
            .parse()
            .map_err(|_| format!("{}: stdin-size={size} is not a number", row.name))?;
        if size > STDIN_CAP {
            return Ok(Outcome::Elided(
                "stdin over the binary's 1 MiB input cap: refused before the library".to_owned(),
            ));
        }
        if size < text.len() {
            return Err(format!(
                "{}: stdin-size={size} is under the document",
                row.name
            ));
        }
        while text.len() < size {
            text.push('\n');
        }
    }
    let mut root = match (&setup.root_flag, row.option("root")) {
        (Some(flag), _) => lexical(&row.dir.join(flag)),
        (None, Some("none") | None) => row.dir.clone(),
        (None, Some(root)) => lexical(&row.dir.join(root)),
    };
    // With no root flag the binary reads the root from the header, else
    // it is the directory it starts in: a row given by `root=none`, or
    // by an `args=` without `--root`.
    let header = setup.root_flag.is_none()
        && (row.option("root") == Some("none") || row.option("args").is_some());
    if header {
        match header_root(&text) {
            Ok(None) => {}
            Ok(Some(written)) => {
                let joined = lexical(&row.dir.join(&written));
                if !std_fs.is_dir(&joined) {
                    return Ok(Outcome::Elided(
                        "the header's root names no directory: a refusal the binary raises \
                         (input.rs), uncoded"
                            .to_owned(),
                    ));
                }
                root = joined;
            }
            Err(()) => {
                return Ok(Outcome::Elided(
                    "the header declares two roots: a refusal the binary raises (input.rs), \
                     uncoded"
                        .to_owned(),
                ));
            }
        }
    }
    let noting = Noting {
        inner: std_fs,
        executable: Cell::new(false),
    };
    let observation = if row.category == "library" {
        observe_library(row, &root, &noting)?
    } else {
        observe_document(&setup, &text, &root, &noting, row)?
    };
    let mut line = observation.line(&row.name, &root);
    line = line.replace(row.base.0.to_string_lossy().as_ref(), row.base.1);
    if noting.executable.get() && cfg!(target_os = "wasi") {
        return Ok(Outcome::WasiRefuses {
            line,
            exit: observation.exit,
            codes: observation.codes(),
        });
    }
    Ok(Outcome::Observed {
        exit: observation.exit,
        codes: observation.codes(),
        line,
    })
}

/// A library row, run as the library cases run it.
fn observe_library(row: &Row, root: &Path, std_fs: &dyn HostFs) -> Result<Observation, String> {
    let option = |key: &str| row.option(key).map(str::to_owned);
    observe(root, &row.id, &option, std_fs)
}

/// The string argument of `probe`'s `root` child, read with the parser
/// the binary reads it with (`header_root` in
/// `tools/webprobe/src/input.rs`, of which this is the same walk); `Err`
/// when the header declares two.
fn header_root(text: &str) -> Result<Option<String>, ()> {
    let mut parser = Parser::new(text);
    let mut open: Vec<Cow<'_, str>> = Vec::new();
    let mut found = None;
    let mut awaiting = false;
    while let Ok(Some(event)) = parser.next_event() {
        match event.item {
            Event::Node { name, .. } => {
                open.push(name);
                awaiting = open.len() == 2 && open[0] == "probe" && open[1] == "root";
            }
            Event::Entry(entry) if awaiting && entry.name.is_none() => {
                awaiting = false;
                if let Value::String(path) = entry.value {
                    if found.is_some() {
                        return Err(());
                    }
                    found = Some(path.into_owned());
                }
            }
            Event::Children => awaiting = false,
            Event::End => {
                awaiting = false;
                open.pop();
            }
            _ => {}
        }
    }
    Ok(found)
}

/// What the row's options and arguments make of the request.
struct Setup {
    class: Option<Class>,
    engine: Engine,
    params: Vec<(String, String)>,
    providers_flag: Option<String>,
    /// `--root`, relative to the directory the binary starts in (the
    /// manifest's).
    root_flag: Option<String>,
}

/// The reason the library cannot stand in for the binary on `row`, when
/// the row's subject is the binary itself.
#[must_use]
pub fn elided(row: &Row) -> Option<String> {
    let reason = |text: &str| Some(text.to_owned());
    match row.category.as_str() {
        "contract" => {
            return reason(
                "not a vet row: compares the build's own code tables with the committed lists",
            );
        }
        "jar" => {
            return reason("not a vet row: validates a cookie jar against the published schema");
        }
        "publication" => {
            return reason("not a vet row: checks the schema the binary writes out, with kdlith");
        }
        "session" => {
            return reason(
                "not a document row: an NDJSON command stream for `webprobe session`, run \
                 against a browser stand-in",
            );
        }
        _ => {}
    }
    if row.option("verb") == Some("session") {
        return reason(
            "not a document row: an NDJSON command stream for `webprobe session`, run \
             against a browser stand-in",
        );
    }
    if row.option("signal").is_some() {
        return reason("a signal sent to the binary at an observed point: no library surface");
    }
    if row.option("fault").is_some() {
        return reason(
            "an infrastructure fault injected into the binary's run id mint: raised before \
             the document is read",
        );
    }
    if row.option("probe-broken").is_some() {
        return reason(
            "the binary's reservation probe failing in a private mount namespace: the \
             library takes its budget from the host",
        );
    }
    if row.option("fsize").is_some() && row.exit != 0 && row.exit != 2 {
        return reason(
            "a file-size limit on the binary's run tree: persistence failure, after the \
             document was judged",
        );
    }
    if row.option("cwd-byte").is_some() {
        return reason(
            "a working directory whose name is not UTF-8: the binary's run record cannot \
             hold it, and the library takes a text path",
        );
    }
    if row.option("state").is_some() {
        return reason(
            "a broken state directory: the binary persists the input before reading it, \
             so the verdict is the binary's persistence failure",
        );
    }
    let verb = verb_of(row);
    // Exit 6 is the binary's own: a usage error. It is a vet verdict on
    // no row, but a `run` row that shows the binary read the document
    // (it names a position in it, or the class vet derived) got past
    // vet first, and the library must accept it as for any run row.
    if row.exit == 6 && !(verb == "run" && past_vet(row)) {
        return reason(
            "a usage error: the binary's argument parser or a check in the binary refuses \
             before or around vet, with no library surface",
        );
    }
    if verb == "run" && row.option("ledger").is_some() {
        return reason("the run's ledger: minted by the binary before the document is read");
    }
    if verb == "vet" && row.exit != 0 && row.exit != 2 && row.category != "library" {
        return reason(
            "an exit the binary raises outside vet's verdict (persistence, input or mint \
             failure)",
        );
    }
    None
}

/// Whether an exit-6 `run` row's own `stderr=` shows the binary got past
/// vet: the refusal names the class vet derived, a position in the
/// document, or the secret a `--set-env` bound for a param the vet
/// accepted. A row with no such mark may have failed before the
/// document was read, and stays elided.
fn past_vet(row: &Row) -> bool {
    row.option("stderr").is_some_and(|text| {
        ["runs on class", "<stdin>:", "binds a secret of"]
            .iter()
            .any(|mark| text.contains(mark))
    })
}

/// `vet` or `run`, from `args=` else `verb=`.
fn verb_of(row: &Row) -> &str {
    match row.option("args") {
        Some(args) => args.split_whitespace().next().unwrap_or(""),
        None => row.option("verb").unwrap_or("vet"),
    }
}

/// The request's parts from the row's arguments.
fn setup(row: &Row) -> Result<Setup, String> {
    let mut setup = Setup {
        class: None,
        engine: Engine::default(),
        params: Vec::new(),
        providers_flag: None,
        root_flag: None,
    };
    let Some(args) = row.option("args") else {
        return Ok(setup);
    };
    let mut words = args.split_whitespace();
    let verb = words.next().unwrap_or("");
    if verb != "vet" && verb != "run" {
        return Err(format!(
            "`{verb}` is not a verb the binary knows: a usage case"
        ));
    }
    while let Some(word) = words.next() {
        let mut value = |flag: &str| {
            words
                .next()
                .map(str::to_owned)
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match word {
            "--engine" => {
                setup.engine = match value("--engine")?.as_str() {
                    "chromium" => Engine::Chromium,
                    "firefox" => Engine::Firefox,
                    "webkit" => Engine::Webkit,
                    other => {
                        return Err(format!("--engine {other}: refused by the binary's parser"));
                    }
                };
            }
            "--class" => {
                setup.class = Some(match value("--class")?.as_str() {
                    "light" => Class::Light,
                    "full" => Class::Full,
                    other => {
                        return Err(format!("--class {other}: refused by the binary's parser"));
                    }
                });
            }
            "--set" => {
                let pair = value("--set")?;
                let (name, text) = pair
                    .split_once('=')
                    .ok_or_else(|| format!("--set {pair}: not NAME=VALUE"))?;
                setup.params.push((name.to_owned(), text.to_owned()));
            }
            "--set-env" => {
                let pair = value("--set-env")?;
                let (name, var) = pair
                    .split_once('=')
                    .ok_or_else(|| format!("--set-env {pair}: not NAME=VAR"))?;
                // The binary reads the variable from its environment and
                // binds it beside the `--set`s; the row names its value.
                let env = row.option("env").and_then(|env| env.split_once('='));
                match env {
                    Some((set, text)) if set == var => {
                        setup.params.push((name.to_owned(), text.to_owned()));
                    }
                    _ => return Err(format!("--set-env {pair}: the variable is not set")),
                }
            }
            "--providers" => setup.providers_flag = Some(value("--providers")?),
            "--root" => setup.root_flag = Some(value("--root")?),
            "--format" | "--level" | "--lease-timeout" | "--map-host" | "--tls-host" => {
                // Shapes the output, the queue or the run's network, not
                // vet's verdict. The binary refuses a malformed value as
                // a usage error (exit 6), a row that is elided before it
                // gets here.
                value(word)?;
            }
            other => {
                return Err(format!(
                    "{other}: a flag with no part in the library (a usage case, or the \
                     binary's own mapping or lease)"
                ));
            }
        }
    }
    Ok(setup)
}

/// A document row: vetted as the binary vets it.
fn observe_document(
    setup: &Setup,
    text: &str,
    root: &Path,
    std_fs: &dyn HostFs,
    row: &Row,
) -> Result<Observation, String> {
    let reader = BuiltinReader::new(root);
    let flag = setup
        .providers_flag
        .as_ref()
        .map(|flag| lexical(&root.join(flag)));
    let env = row.option("providers-env").map(|file| row.dir.join(file));
    let providers = Providers {
        flag,
        env,
        root,
        fs: std_fs,
        judgement: std::cell::RefCell::new(None),
    };
    let request = VetRequest::new(text, &reader, root, std_fs)
        .with_origin(SiteOrigin::file("<stdin>"))
        .with_params(&setup.params)
        .with_class(setup.class)
        .with_engine(setup.engine)
        .with_policy(webprobe_vet::VetPolicy::ALLOW_ALL)
        .with_budget(&BUDGET)
        .with_providers(&providers);
    Ok(match webprobe_vet::vet(&request) {
        Ok(report) => observation_of(&report),
        Err(_) => Observation {
            exit: 4,
            refusals: Vec::new(),
            needs: Vec::new(),
        },
    })
}

/// The binary's provider check (`vet_providers`), over the filesystem
/// the vet reads: the manifest found as the binary finds it (the flag,
/// then `WEBPROBE_PROVIDERS`, then the root's own file), read through
/// the generated reader, each command held to the containment rules.
/// The part of the binary's validation that is the host's, that a bare
/// command word is on `PATH` and a command file has an execute bit, is
/// not judged: neither can be read on every target.
struct Providers<'a> {
    flag: Option<PathBuf>,
    env: Option<PathBuf>,
    root: &'a Path,
    fs: &'a dyn HostFs,
    /// What the manifest holds, judged once: its declarations, or the
    /// one refusal an unusable manifest earns, which a later check
    /// repeats rather than piles a second cause under, as in the binary.
    judgement: std::cell::RefCell<Option<Result<Names, Refusal>>>,
}

/// What one manifest declares, by kind.
#[derive(Clone, Default)]
struct Names {
    providers: Vec<String>,
    sources: Vec<String>,
}

impl ProviderCheck for Providers<'_> {
    fn check(&self, calls: &[(String, Site)]) -> Option<Vec<Refusal>> {
        match self.judgement(!calls.is_empty()) {
            Err(refusal) => Some(vec![refusal]),
            Ok(names) => Some(undeclared(
                calls.iter().map(|(name, site)| (name, site)),
                &names.providers,
                webprobe_plan::Code::ProviderUndeclared.spelling(),
                |name| format!("`provider {name}` names a provider no manifest entry declares"),
            )),
        }
    }

    fn sources(&self, sources: &[(String, String, Site)]) -> Option<Vec<Refusal>> {
        if sources.is_empty() {
            return Some(Vec::new());
        }
        match self.judgement(true) {
            Err(refusal) => Some(vec![refusal]),
            Ok(names) => Some(undeclared(
                sources.iter().map(|(name, _, site)| (name, site)),
                &names.sources,
                webprobe_plan::Code::SecretSourceUndeclared.spelling(),
                |name| {
                    format!(
                        "`secret` names the command source `{name}`, which no manifest entry \
                             declares"
                    )
                },
            )),
        }
    }
}

/// The refusals for names no manifest declares.
fn undeclared<'a>(
    asked: impl Iterator<Item = (&'a String, &'a Site)>,
    declared: &[String],
    code: &'static str,
    message: impl Fn(&str) -> String,
) -> Vec<Refusal> {
    asked
        .filter(|(name, _)| !declared.iter().any(|declared| declared == *name))
        .map(|(name, site)| {
            Refusal::new(
                site.path.clone(),
                site.line,
                site.column,
                code,
                message(name),
            )
        })
        .collect()
}

impl Providers<'_> {
    /// The manifest's judgement: a manifest is read when a check wants
    /// one or a flag or the environment named one, and none standing
    /// declares nothing. What a read decided is this row's for good; a
    /// manifest no check has wanted yet is read when one does.
    fn judgement(&self, wanted: bool) -> Result<Names, Refusal> {
        if let Some(judged) = self.judgement.borrow().as_ref() {
            return judged.clone();
        }
        let (judged, settled) = self.read(wanted);
        if settled {
            *self.judgement.borrow_mut() = Some(judged.clone());
        }
        judged
    }

    /// The manifest found as the binary finds it (the flag, then
    /// `WEBPROBE_PROVIDERS`, then the root's own file), read or
    /// refused; and whether that is settled (no manifest stands, one
    /// was named, or one was read) or a root manifest still waits to
    /// be wanted.
    fn read(&self, wanted: bool) -> (Result<Names, Refusal>, bool) {
        let own = self.root.join("webprobe-providers.kdl");
        let (path, explicit) = if let Some(flag) = &self.flag {
            (Some(flag.clone()), true)
        } else if let Some(env) = &self.env {
            (Some(env.clone()), true)
        } else if self.fs.is_file(&own) {
            (Some(own), false)
        } else {
            (None, false)
        };
        let Some(path) = &path else {
            return (Ok(Names::default()), true);
        };
        if !(wanted || explicit) {
            return (Ok(Names::default()), false);
        }
        (
            self.load(path).map_err(|why| {
                Refusal::new(
                    path.to_string_lossy(),
                    0,
                    0,
                    webprobe_plan::Code::ProviderManifestInvalid.spelling(),
                    why,
                )
            }),
            true,
        )
    }

    /// The names a manifest declares, or why it is unusable.
    fn load(&self, path: &Path) -> Result<Names, String> {
        let shown = path.to_string_lossy();
        let schema = Schema::builtin()?;
        let typed = webprobe_kdl::reader(schema.definition())
            .map_err(|records| webprobe_vet::schema::failure(&records))?;
        let reading = typed
            .with_profile("providers")
            .collect(&[path])
            .map_err(|error| format!("{shown}: the manifest reader failed: {error}"))?;
        if reading.failed() {
            let problems: Vec<String> = reading
                .diagnostics()
                .iter()
                .map(|d| {
                    format!(
                        "{}:{}: {}",
                        d.line.unwrap_or(0),
                        d.col.unwrap_or(0),
                        d.code.as_str()
                    )
                })
                .collect();
            return Err(format!("{shown}: {}", problems.join("; ")));
        }
        let text = fs::read_to_string(path).map_err(|error| format!("{shown}: {error}"))?;
        let cut: Vec<String> = webprobe_plan::cut_values(&shown, &text)
            .into_iter()
            .map(|(line, column)| {
                let code = webprobe_plan::Code::ValueCutByComment.spelling();
                format!("{line}:{column}: {code}")
            })
            .collect();
        if !cut.is_empty() {
            return Err(format!("{shown}: {}", cut.join("; ")));
        }
        let mut decls: Vec<(String, Vec<String>)> = Vec::new();
        let mut sources: Vec<(String, Vec<String>)> = Vec::new();
        for item in reading.items() {
            if let TypedItem::Declaration { value, .. } = item {
                match value {
                    Item::ProviderDecl(decl) => {
                        decls.push((decl.name.as_str().to_owned(), decl.command.clone()));
                    }
                    Item::SecretSourceDecl(source) => {
                        sources.push((source.name.as_str().to_owned(), source.command.clone()));
                    }
                    _ => {}
                }
            }
        }
        if decls.is_empty() && sources.is_empty() {
            return Err(format!(
                "{shown}: the manifest declares neither a provider nor a secret source"
            ));
        }
        let root_real = self
            .fs
            .canonicalize(self.root)
            .unwrap_or_else(|| self.root.to_path_buf());
        let dir = path
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let mut problems = Vec::new();
        let mut names = Names::default();
        for (name, command) in decls {
            let Some(first) = command.first() else {
                problems.push(format!("provider `{name}` declares an empty command"));
                continue;
            };
            if names.providers.contains(&name) {
                problems.push(format!(
                    "provider `{name}` is declared twice; a name names one program"
                ));
                continue;
            }
            match self.program_of(&root_real, &dir, first) {
                Ok(()) => names.providers.push(name),
                Err(why) => problems.push(format!("provider `{name}`: {why}")),
            }
        }
        for (name, command) in sources {
            let Some(first) = command.first() else {
                problems.push(format!("secret source `{name}` declares an empty command"));
                continue;
            };
            // The placeholder rule and the reserved names are the
            // provider library's; they are spelled here, since this
            // runner links no crate that starts a process.
            const PLACEHOLDER: &str = "{secret}";
            const RESERVED: [&str; 2] = ["op", "env"];
            let places = command[1..]
                .iter()
                .filter(|word| word.as_str() == PLACEHOLDER)
                .count();
            if RESERVED.contains(&name.as_str()) {
                problems.push(format!(
                    "secret source `{name}` takes the name of a built-in source; a reference of \
                     that name never reaches it"
                ));
                continue;
            }
            if places != 1 {
                problems.push(format!(
                    "secret source `{name}` names the `{{secret}}` word {places} times; exactly \
                     one word receives the key a `secret` reference names"
                ));
                continue;
            }
            if names.sources.contains(&name) {
                problems.push(format!(
                    "secret source `{name}` is declared twice; a name names one program"
                ));
                continue;
            }
            match self.program_of(&root_real, &dir, first) {
                Ok(()) => names.sources.push(name),
                Err(why) => problems.push(format!("secret source `{name}`: {why}")),
            }
        }
        if problems.is_empty() {
            names.providers.sort();
            names.sources.sort();
            Ok(names)
        } else {
            Err(format!("{shown}: {}", problems.join("; ")))
        }
    }

    /// The first word of a command: not absolute; a file beside the
    /// manifest, or a slashed path to one, resolves inside the root.
    fn program_of(&self, root_real: &Path, dir: &Path, spelled: &str) -> Result<(), String> {
        let word = Path::new(spelled);
        if word.is_absolute() {
            return Err(format!("`{spelled}` is an absolute path"));
        }
        let joined = dir.join(word);
        if !spelled.contains('/') && !self.fs.is_file(&joined) {
            // A bare word not beside the manifest is found on `PATH`.
            return Ok(());
        }
        if !self.fs.is_file(&joined) {
            return Err(format!("`{spelled}` names no file"));
        }
        let real = self
            .fs
            .canonicalize(&joined)
            .ok_or_else(|| format!("`{spelled}` names no file"))?;
        if real.starts_with(root_real) {
            Ok(())
        } else {
            Err(format!("`{spelled}` resolves outside the document root"))
        }
    }
}

/// The (exit, codes) a golden line holds: `exit=N` and the code that
/// opens each refusal segment, sorted and without repeats.
#[must_use]
pub fn pair_of(line: &str) -> Option<(i32, Vec<String>)> {
    let mut parts = line.split(" | ");
    let head = parts.next()?;
    let exit = head.rsplit_once(" exit=")?.1.trim().parse().ok()?;
    let mut codes: Vec<String> = Vec::new();
    for part in parts {
        if part.starts_with("needs [") {
            continue;
        }
        let code = part.split_whitespace().next()?;
        codes.push(code.to_owned());
    }
    codes.sort();
    codes.dedup();
    Some((exit, codes))
}

/// Whether the binary's expectation for `row` agrees with the pair the
/// golden holds for it; the reason when it does not.
///
/// A row the binary refused in vet (exit 2), and every `vet` row, is
/// compared on exit and codes. A `run` row that exits anything else
/// got past vet: the golden must hold an accepted document.
#[must_use]
pub fn disagrees(row: &Row, exit: i32, codes: &[String]) -> Option<String> {
    let compared = verb_of(row) != "run" || row.exit == 2;
    let (want_exit, want_codes) = if compared {
        (row.exit, row.codes.clone())
    } else {
        (0, Vec::new())
    };
    if exit == want_exit && codes == want_codes.as_slice() {
        return None;
    }
    let how = if compared {
        "the binary's row"
    } else {
        "the binary got past vet on this run row, so vet must accept"
    };
    Some(format!(
        "golden has exit {exit} codes [{}], {how} says exit {want_exit} codes [{}]",
        codes.join(","),
        want_codes.join(",")
    ))
}
