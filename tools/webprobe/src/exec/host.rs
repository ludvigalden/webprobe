//! The host reads — `const-from`, `read-file`, `glob`, and the files of
//! `upload`, `body-file`, `init-script file=` and `load-cookies` —
//! resolved and read before the lease; the interpreter uses only what was
//! read here.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use webprobe_kdl::Value as KdlValue;
use webprobe_plan::{Code, Program, Site, Step};

use super::{
    Row, Scalar, Val, cells, children_of, file_value, json_select, next_reference, regex_group,
    wildcard_match,
};

/// One file a host read took in: its path under the root and its digest.
#[derive(Clone, Debug)]
pub(crate) struct HostFile {
    pub(crate) path: String,
    pub(crate) sha256: String,
}

/// One host read as it was read before the lease.
#[derive(Clone, Debug)]
pub(crate) struct HostRead {
    pub(crate) site: Site,
    pub(crate) verb: &'static str,
    pub(crate) files: Vec<HostFile>,
    taken: Taken,
}

/// What a host read hands the interpreter.
#[derive(Clone, Debug)]
enum Taken {
    /// The bound value of a values read.
    Value(Val),
    /// The bytes a `body-file` or `init-script file=` delivers.
    Bytes(Vec<u8>),
    /// An `upload` file, handed to the browser by path; its digest is
    /// what the interpreter checks the file against.
    Upload,
}

/// Every host read of a document, keyed by its site and its path as
/// rendered, so a read whose path a matrix axis varies is one read per
/// distinct path.
#[derive(Clone, Debug, Default)]
pub(crate) struct HostReads(BTreeMap<(Site, String), HostRead>);

impl HostReads {
    /// The value the read at `site` took from `path`, when it was read.
    pub(super) fn value(&self, site: &Site, path: &str) -> Option<&Val> {
        match &self.get(site, path)?.taken {
            Taken::Value(value) => Some(value),
            _ => None,
        }
    }

    /// The bytes the read at `site` took from `path`, when it was read.
    pub(super) fn bytes(&self, site: &Site, path: &str) -> Option<&[u8]> {
        match &self.get(site, path)?.taken {
            Taken::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The digest the `upload` at `site` took of `path`, when it was read.
    pub(super) fn upload_digest(&self, site: &Site, path: &str) -> Option<&str> {
        let read = self.get(site, path)?;
        match (&read.taken, read.files.as_slice()) {
            (Taken::Upload, [file]) => Some(&file.sha256),
            _ => None,
        }
    }

    fn get(&self, site: &Site, path: &str) -> Option<&HostRead> {
        self.0.get(&(site.clone(), path.to_owned()))
    }

    pub(crate) fn reads(&self) -> impl Iterator<Item = &HostRead> {
        self.0.values()
    }

    /// A session's inline jar as the reads of every `load-cookies` in
    /// `steps` that names `path`: the bytes come off the wire, never
    /// off disk, so the read names no file and nothing lands in
    /// `host_files`. The jar was decoded before this is called.
    pub(crate) fn inline_jar(steps: &[Step], path: &str, bytes: &[u8]) -> Self {
        let mut reads = Self::default();
        reads.collect_jar(steps, path, bytes);
        reads
    }

    fn collect_jar(&mut self, steps: &[Step], path: &str, bytes: &[u8]) {
        for step in steps {
            match step {
                Step::LoadCookies { site, path: at, .. } if at == path => {
                    self.0.insert(
                        (site.clone(), path.to_owned()),
                        HostRead {
                            site: site.clone(),
                            verb: "load-cookies",
                            files: Vec::new(),
                            taken: Taken::Bytes(bytes.to_vec()),
                        },
                    );
                }
                other => {
                    if let Some(children) = children_of(other) {
                        self.collect_jar(children, path, bytes);
                    }
                }
            }
        }
    }
}

/// Why one host read refused the document.
pub(crate) struct HostRefusal {
    pub(crate) site: Site,
    pub(crate) code: Code,
    pub(crate) message: String,
}

/// The names a host path may interpolate: each one's rendered value, or
/// `None` when it is bound but only known once the run executes.
type Known = BTreeMap<String, Option<String>>;

/// Resolve and read every host read `program` holds under `root`.
/// `sets` are the values bound to the document's params before the
/// first step; a param with neither a set nor a default, and a secret
/// one, is not known before the lease.
pub(crate) fn read(
    program: &Program,
    root: &Path,
    sets: &[(String, String)],
) -> Result<HostReads, Vec<HostRefusal>> {
    let mut pass = Pass {
        root: root.canonicalize().unwrap_or_else(|_| root.to_path_buf()),
        reads: HostReads::default(),
        refusals: Vec::new(),
    };
    let mut known = Known::new();
    for param in &program.params {
        let value = sets
            .iter()
            .find(|(name, _)| name == &param.name)
            .map(|(_, value)| value.clone())
            .or_else(|| param.default.as_ref().and_then(literal));
        known.insert(param.name.clone(), value.filter(|_| !param.secret));
    }
    pass.walk(&program.body, &mut known);
    if pass.refusals.is_empty() {
        Ok(pass.reads)
    } else {
        Err(pass.refusals)
    }
}

struct Pass {
    root: PathBuf,
    reads: HostReads,
    refusals: Vec<HostRefusal>,
}

impl Pass {
    fn walk(&mut self, steps: &[Step], known: &mut Known) {
        for step in steps {
            match step {
                Step::Let {
                    name,
                    value,
                    secret,
                    ..
                } => {
                    let rendered = literal(value)
                        .filter(|_| !*secret)
                        .and_then(|text| render(&text, known).ok());
                    known.insert(name.clone(), rendered);
                }
                Step::ConstFrom { into, .. }
                | Step::ReadFile { into, .. }
                | Step::Glob { into, .. } => {
                    self.host(step, known);
                    known.insert(into.clone(), None);
                }
                Step::If {
                    then, otherwise, ..
                } => {
                    let mut taken = known.clone();
                    self.walk(then, &mut taken);
                    let mut untaken = known.clone();
                    self.walk(otherwise, &mut untaken);
                    // A name both branches bound to one value keeps it;
                    // anything else is known only once the run decides.
                    for (name, value) in taken.iter().chain(untaken.iter()) {
                        let same = taken.get(name) == untaken.get(name);
                        known.insert(name.clone(), value.clone().filter(|_| same));
                    }
                }
                Step::Matrix { axes, children, .. } => {
                    for cell in cells(axes) {
                        let mut inner = known.clone();
                        for (name, value) in cell {
                            inner.insert(name, Some(value));
                        }
                        self.walk(children, &mut inner);
                    }
                }
                Step::Include {
                    inputs,
                    export,
                    children,
                    ..
                } => {
                    // A fragment sees its inputs, nothing else.
                    let mut inner: Known = inputs
                        .iter()
                        .map(|(name, value)| {
                            let rendered =
                                literal(value).and_then(|text| render(&text, known).ok());
                            (name.clone(), rendered)
                        })
                        .collect();
                    self.walk(children, &mut inner);
                    if let Some(export) = export {
                        known.insert(export.clone(), None);
                    }
                }
                Step::Each {
                    item,
                    index,
                    children,
                    ..
                } => {
                    let mut inner = known.clone();
                    inner.insert(item.clone(), None);
                    if let Some(index) = index {
                        inner.insert(index.clone(), None);
                    }
                    self.walk(children, &mut inner);
                }
                Step::Repeat {
                    index, children, ..
                } => {
                    let mut inner = known.clone();
                    if let Some(index) = index {
                        inner.insert(index.clone(), None);
                    }
                    self.walk(children, &mut inner);
                }
                Step::Upload { .. }
                | Step::Route { .. }
                | Step::Http { .. }
                | Step::InitScript { .. }
                | Step::LoadCookies { .. } => self.files(step, known),
                other => {
                    if let Some(children) = children_of(other) {
                        self.walk(children, known);
                    }
                }
            }
        }
    }

    /// Read the files one `upload`, `route`, `http` or `init-script`
    /// delivers, or refuse them.
    fn files(&mut self, step: &Step, known: &Known) {
        match step {
            Step::Upload { site, files, .. } => {
                for path in files {
                    self.deliver(site, "upload", path, known, |_| Ok(Taken::Upload));
                }
            }
            Step::Route {
                site,
                body_file: Some(path),
                ..
            } => self.deliver(site, "route", path, known, |bytes| Ok(Taken::Bytes(bytes))),
            Step::Http {
                site,
                body: None,
                body_file: Some(path),
                ..
            } => self.deliver(site, "http", path, known, |bytes| Ok(Taken::Bytes(bytes))),
            Step::LoadCookies { site, path, .. } => {
                self.deliver(site, "load-cookies", path, known, |bytes| {
                    super::jar::decode(&bytes)
                        .map(|_| Taken::Bytes(bytes))
                        .map_err(|why| format!("it is not a cookie jar: {why}"))
                });
            }
            Step::InitScript {
                site,
                script: None,
                file,
                ..
            } => {
                match file {
                    Some(path) => self.deliver(site, "init-script", path, known, |bytes| {
                        match std::str::from_utf8(&bytes) {
                            Ok(_) => Ok(Taken::Bytes(bytes)),
                            Err(_) => Err("it is not utf-8 script text".to_owned()),
                        }
                    }),
                    None => self.refuse(
                        site,
                        Code::HostFileMissing,
                        "the `init-script` names neither script text nor a `file=`".to_owned(),
                    ),
                }
            }
            _ => {}
        }
    }

    /// Read one delivered file whole, kept as `take` makes of its bytes.
    fn deliver(
        &mut self,
        site: &Site,
        verb: &'static str,
        path: &str,
        known: &Known,
        take: impl FnOnce(Vec<u8>) -> Result<Taken, String>,
    ) {
        let Some((key, rendered)) = self.resolve(site, verb, path, known) else {
            return;
        };
        let read = self.file(&rendered).and_then(|(bytes, file)| {
            take(bytes)
                .map(|taken| (taken, vec![file]))
                .map_err(|why| (Code::HostReadUnmatched, format!("{rendered:?}: {why}")))
        });
        match read {
            Ok((taken, files)) => {
                self.reads.0.insert(
                    key,
                    HostRead {
                        site: site.clone(),
                        verb,
                        files,
                        taken,
                    },
                );
            }
            Err((code, why)) => self.refuse(site, code, format!("`{verb}`: {why}")),
        }
    }

    /// One host path rendered and checked to stay a relative path, with
    /// its read key; `None` when it was refused or was already read.
    fn resolve(
        &mut self,
        site: &Site,
        verb: &str,
        path: &str,
        known: &Known,
    ) -> Option<((Site, String), String)> {
        let rendered = match render(path, known) {
            Ok(rendered) => rendered,
            Err(reference) => {
                self.refuse(
                    site,
                    Code::HostPathUnresolved,
                    format!(
                        "`{verb} {path:?}` interpolates `{reference}`, known only once the run \
                         executes; a host path may use literals, params, plain `let` values and \
                         matrix axes, all read before the lease"
                    ),
                );
                return None;
            }
        };
        let key = (site.clone(), rendered.clone());
        if self.reads.0.contains_key(&key) {
            return None;
        }
        // An interpolated value may spell what the schema refuses in a
        // written path.
        if Path::new(&rendered)
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        {
            self.refuse(
                site,
                Code::PathEscapesRoot,
                format!("`{verb} {path:?}` renders {rendered:?}, which leaves the document root"),
            );
            return None;
        }
        Some((key, rendered))
    }

    /// Read one host read, or refuse it.
    fn host(&mut self, step: &Step, known: &Known) {
        let (site, verb, path) = match step {
            Step::ConstFrom { site, path, .. } => (site, "const-from", path),
            Step::ReadFile { site, path, .. } => (site, "read-file", path),
            Step::Glob { site, pattern, .. } => (site, "glob", pattern),
            _ => return,
        };
        let Some((key, rendered)) = self.resolve(site, verb, path, known) else {
            return;
        };
        let read = match step {
            Step::ReadFile { format, .. } => self.file(&rendered).and_then(|(bytes, file)| {
                file_value(&bytes, *format)
                    .map(|value| (value, vec![file]))
                    .map_err(|why| (Code::HostReadUnmatched, format!("{rendered:?}: {why}")))
            }),
            Step::ConstFrom {
                json_path,
                pattern,
                group,
                ..
            } => self.file(&rendered).and_then(|(bytes, file)| {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let value = match (json_path, pattern) {
                    (Some(json_path), _) => json_select(&text, json_path),
                    (_, Some(pattern)) => regex_group(&text, pattern, *group)
                        .map(|found| Val::Scalar(Scalar::Str(found))),
                    _ => Err("it names neither json-path nor pattern".to_owned()),
                };
                value
                    .map(|value| (value, vec![file]))
                    .map_err(|why| (Code::HostReadUnmatched, format!("{rendered:?}: {why}")))
            }),
            _ => self.glob(&rendered),
        };
        match read {
            Ok((value, files)) => {
                self.reads.0.insert(
                    key,
                    HostRead {
                        site: site.clone(),
                        verb,
                        files,
                        taken: Taken::Value(value),
                    },
                );
            }
            Err((code, why)) => self.refuse(site, code, format!("`{verb}`: {why}")),
        }
    }

    /// One file under the root, read whole, with its digest.
    fn file(&self, path: &str) -> Result<(Vec<u8>, HostFile), (Code, String)> {
        let real = self.root.join(path).canonicalize().map_err(|_| {
            (
                Code::HostFileMissing,
                format!("{path:?} does not exist under the document root"),
            )
        })?;
        if !real.starts_with(&self.root) {
            return Err((
                Code::PathEscapesRoot,
                format!("{path:?} resolves outside the document root"),
            ));
        }
        let bytes = std::fs::read(&real)
            .map_err(|_| (Code::HostFileMissing, format!("{path:?} cannot be read")))?;
        let file = HostFile {
            path: path.to_owned(),
            sha256: crate::input::sha256(&bytes),
        };
        Ok((bytes, file))
    }

    /// One glob walk under the root — `*` and `?` within a segment, `**`
    /// across segments — in sorted order, every match read for its
    /// digest. A walk matching no file selects nothing.
    fn glob(&self, pattern: &str) -> Result<(Val, Vec<HostFile>), (Code, String)> {
        let mut found = Vec::new();
        let parts: Vec<&str> = pattern.split('/').collect();
        walk(&self.root, &parts, "", &mut found);
        found.sort();
        if found.is_empty() {
            return Err((
                Code::HostReadUnmatched,
                format!("{pattern:?} matches no file under the document root"),
            ));
        }
        let mut files = Vec::new();
        for path in &found {
            files.push(self.file(path)?.1);
        }
        let value = Val::List(
            found
                .into_iter()
                .map(|path| Row::Item(Scalar::Str(path)))
                .collect(),
        );
        Ok((value, files))
    }

    fn refuse(&mut self, site: &Site, code: Code, message: String) {
        self.refusals.push(HostRefusal {
            site: site.clone(),
            code,
            message,
        });
    }
}

fn walk(dir: &Path, parts: &[&str], prefix: &str, found: &mut Vec<String>) {
    let Some(part) = parts.first() else {
        if dir.is_file() {
            found.push(prefix.to_owned());
        }
        return;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    if *part == "**" {
        walk(dir, &parts[1..], prefix, found);
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = prefix.to_owned() + &entry.file_name().to_string_lossy() + "/";
                walk(&path, parts, &name, found);
            }
        }
        return;
    }
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !wildcard_match(part, &name) {
            continue;
        }
        let path = entry.path();
        let spelled = format!("{prefix}{name}");
        if parts.len() == 1 {
            if path.is_file() {
                found.push(spelled);
            }
        } else if path.is_dir() {
            walk(&path, &parts[1..], &format!("{spelled}/"), found);
        }
    }
}

/// A literal value as the interpreter renders it; a list or map has no
/// one rendering.
fn literal(value: &KdlValue) -> Option<String> {
    match value {
        KdlValue::String(text) => Some(text.clone()),
        KdlValue::Number(spelled) => Some(spelled.clone()),
        KdlValue::Bool(flag) => Some(flag.to_string()),
        KdlValue::Null => Some("null".to_owned()),
        _ => None,
    }
}

/// `text` with every `${name}` reference rendered from `known`, as the
/// interpreter would render it; the error is the first reference no
/// value before the lease completes.
fn render(text: &str, known: &Known) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(reference) = next_reference(text, at) {
        let written = &text[reference.open..reference.close];
        let value = known
            .get(reference.name)
            .cloned()
            .flatten()
            .filter(|_| reference.path.is_empty())
            .ok_or_else(|| written.to_owned())?;
        out.push_str(&text[at..reference.open]);
        match reference.filter {
            None => out.push_str(&value),
            Some("url") => out.push_str(&webprobe_report::url_encode(&value)),
            Some(_) => return Err(written.to_owned()),
        }
        at = reference.close;
    }
    if text[at..].contains("${") {
        return Err(text[at..].to_owned());
    }
    out.push_str(&text[at..]);
    Ok(out)
}
