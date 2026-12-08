//! The host reads — `const-from`, `read-file`, `glob`, and the files of
//! `upload`, `body-file`, `init-script file=` and `load-cookies` —
//! resolved and read through the host's filesystem before the lease;
//! the interpreter uses only what was read here.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use webprobe_kdl::Value as KdlValue;
use webprobe_plan::{Code, HostFs, Program, Site, Step, cells, next_interpolation};

/// One file a host read took in: its path under the root and its digest.
#[derive(Clone, Debug)]
pub struct HostFile {
    pub path: String,
    pub sha256: String,
}

/// One host read as it was read before the lease.
#[derive(Clone, Debug)]
pub struct HostRead {
    pub site: Site,
    pub verb: &'static str,
    pub files: Vec<HostFile>,
    taken: Taken,
}

/// The value a values read binds, before the interpreter makes it one
/// of its own.
///
/// Its `Debug` shows the kind and size only, never the content: a host
/// file can hold secrets, and a report or a log may print it.
#[derive(Clone, PartialEq)]
pub enum HostValue {
    /// One string: a `read-file` as text (lossy UTF-8), a `const-from`
    /// pattern's group.
    Text(String),
    /// The non-blank lines of a `read-file` as lines.
    Lines(Vec<String>),
    /// A `read-file` json document, or what a `const-from` json-path
    /// selected.
    Json(serde_json::Value),
    /// The paths a `glob` matched under the root, sorted.
    Paths(Vec<String>),
}

impl std::fmt::Debug for HostValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HostValue::Text(text) => write!(f, "Text({} bytes)", text.len()),
            HostValue::Lines(lines) => write!(f, "Lines({} lines)", lines.len()),
            HostValue::Json(value) => {
                let size = serde_json::to_vec(value).map_or(0, |bytes| bytes.len());
                write!(f, "Json({size} bytes)")
            }
            HostValue::Paths(paths) => write!(f, "Paths({} paths)", paths.len()),
        }
    }
}

/// What a host read hands the interpreter. Its `Debug` shows the kind
/// and size only, as [`HostValue`]'s does.
#[derive(Clone)]
enum Taken {
    /// The bound value of a values read.
    Value(HostValue),
    /// The bytes a `body-file` or `init-script file=` delivers.
    Bytes(Vec<u8>),
    /// An `upload` file, handed to the browser by path; its digest is
    /// what the interpreter checks the file against.
    Upload,
}

impl std::fmt::Debug for Taken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Taken::Value(value) => write!(f, "Value({value:?})"),
            Taken::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            Taken::Upload => f.write_str("Upload"),
        }
    }
}

/// Every host read of a document, keyed by its site and its path as
/// rendered, so a read whose path a matrix axis varies is one read per
/// distinct path.
#[derive(Clone, Debug, Default)]
pub struct HostReads(BTreeMap<(Site, String), HostRead>);

impl HostReads {
    /// The value the read at `site` took from `path`, when it was read.
    pub fn value(&self, site: &Site, path: &str) -> Option<&HostValue> {
        match &self.get(site, path)?.taken {
            Taken::Value(value) => Some(value),
            _ => None,
        }
    }

    /// The bytes the read at `site` took from `path`, when it was read.
    pub fn bytes(&self, site: &Site, path: &str) -> Option<&[u8]> {
        match &self.get(site, path)?.taken {
            Taken::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The digest the `upload` at `site` took of `path`, when it was read.
    pub fn upload_digest(&self, site: &Site, path: &str) -> Option<&str> {
        let read = self.get(site, path)?;
        match (&read.taken, read.files.as_slice()) {
            (Taken::Upload, [file]) => Some(&file.sha256),
            _ => None,
        }
    }

    fn get(&self, site: &Site, path: &str) -> Option<&HostRead> {
        self.0.get(&(site.clone(), path.to_owned()))
    }

    /// Every read, ordered by site and rendered path.
    pub fn reads(&self) -> impl Iterator<Item = &HostRead> {
        self.0.values()
    }

    /// A session's inline jar as the reads of every `load-cookies` in
    /// `steps` that names `path`: the bytes come off the wire, never
    /// off disk, so the read names no file and nothing lands in
    /// `host_files`. The jar was decoded before this is called.
    pub fn inline_jar(steps: &[Step], path: &str, bytes: &[u8]) -> Self {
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
                    if let Some(children) = other.children() {
                        self.collect_jar(children, path, bytes);
                    }
                }
            }
        }
    }
}

/// Why one host read refused the document.
#[derive(Clone, Debug)]
pub struct HostRefusal {
    pub site: Site,
    pub code: Code,
    pub message: String,
}

/// The names a host path may interpolate: each one's rendered value, or
/// `None` when it is bound but only known once the run executes.
type Known = BTreeMap<String, Option<String>>;

/// One host read the document makes: its verb, its site and the path
/// it renders to under the root, whether or not it could be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostNeed {
    pub verb: &'static str,
    pub site: Site,
    pub path: String,
}

/// Everything one pass over a program's host reads found.
#[derive(Clone, Debug, Default)]
pub struct HostPass {
    /// What was read.
    pub reads: HostReads,
    /// Why reads refused the document; empty when every one was read.
    pub refusals: Vec<HostRefusal>,
    /// Every read that rendered to a path under the root, in program
    /// order, once per site and path.
    pub needs: Vec<HostNeed>,
}

/// Resolve and read every host read `program` holds under `root`,
/// through `fs`, as [`pass`] does, keeping only the reads or the
/// refusals.
pub fn read(
    program: &Program,
    root: &Path,
    sets: &[(String, String)],
    fs: &dyn HostFs,
) -> Result<HostReads, Vec<HostRefusal>> {
    let pass = pass(program, root, sets, fs);
    if pass.refusals.is_empty() {
        Ok(pass.reads)
    } else {
        Err(pass.refusals)
    }
}

/// Resolve and read every host read `program` holds under `root`,
/// through `fs`. `sets` are the values bound to the document's params
/// before the first step; a param with neither a set nor a default, and
/// a secret one, is not known before the lease.
pub fn pass(
    program: &Program,
    root: &Path,
    sets: &[(String, String)],
    fs: &dyn HostFs,
) -> HostPass {
    let mut pass = Pass {
        fs,
        root: fs.canonicalize(root).unwrap_or_else(|| root.to_path_buf()),
        found: HostPass::default(),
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
    pass.found
}

struct Pass<'f> {
    fs: &'f dyn HostFs,
    root: PathBuf,
    found: HostPass,
}

impl Pass<'_> {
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
                    if let Some(children) = other.children() {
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
                    crate::jar::decode(&bytes)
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
                self.found.reads.0.insert(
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
        verb: &'static str,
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
        if self.found.reads.0.contains_key(&key) {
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
        let need = HostNeed {
            verb,
            site: site.clone(),
            path: rendered.clone(),
        };
        if !self.found.needs.contains(&need) {
            self.found.needs.push(need);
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
                crate::values::file_value(&bytes, *format)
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
                    (Some(json_path), _) => {
                        crate::values::json_select(&text, json_path).map(HostValue::Json)
                    }
                    (_, Some(pattern)) => {
                        crate::values::regex_group(&text, pattern, *group).map(HostValue::Text)
                    }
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
                self.found.reads.0.insert(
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
        let real = self.fs.canonicalize(&self.root.join(path)).ok_or_else(|| {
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
        let bytes = self
            .fs
            .read(&real)
            .ok_or_else(|| (Code::HostFileMissing, format!("{path:?} cannot be read")))?;
        let file = HostFile {
            path: path.to_owned(),
            sha256: crate::sha256(&bytes),
        };
        Ok((bytes, file))
    }

    /// One glob walk under the root — `*` and `?` within a segment, `**`
    /// across segments — in sorted order, every match read for its
    /// digest. A walk matching no file selects nothing.
    fn glob(&self, pattern: &str) -> Result<(HostValue, Vec<HostFile>), (Code, String)> {
        let mut found = Vec::new();
        let parts: Vec<&str> = pattern.split('/').collect();
        walk(self.fs, &self.root, &parts, "", &mut found);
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
        Ok((HostValue::Paths(found), files))
    }

    fn refuse(&mut self, site: &Site, code: Code, message: String) {
        self.found.refusals.push(HostRefusal {
            site: site.clone(),
            code,
            message,
        });
    }
}

fn walk(fs: &dyn HostFs, dir: &Path, parts: &[&str], prefix: &str, found: &mut Vec<String>) {
    let Some(part) = parts.first() else {
        if fs.is_file(dir) {
            found.push(prefix.to_owned());
        }
        return;
    };
    let Some(entries) = fs.list(dir) else {
        return;
    };
    if *part == "**" {
        walk(fs, dir, &parts[1..], prefix, found);
        for (name, path) in entries {
            if fs.is_dir(&path) {
                let name = prefix.to_owned() + &name + "/";
                walk(fs, &path, parts, &name, found);
            }
        }
        return;
    }
    for (name, path) in entries {
        if !wildcard_match(part, &name) {
            continue;
        }
        let spelled = format!("{prefix}{name}");
        if parts.len() == 1 {
            if fs.is_file(&path) {
                found.push(spelled);
            }
        } else if fs.is_dir(&path) {
            walk(fs, &path, &parts[1..], &format!("{spelled}/"), found);
        }
    }
}

/// Whether a path segment matches a wildcard pattern: `*` any run, `?`
/// any one byte.
fn wildcard_match(pattern: &str, name: &str) -> bool {
    let pattern = pattern.as_bytes();
    let name = name.as_bytes();
    let (mut p, mut n) = (0usize, 0usize);
    let (mut star, mut star_n) = (usize::MAX, 0usize);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = p;
            star_n = n;
            p += 1;
        } else if star != usize::MAX {
            p = star + 1;
            star_n += 1;
            n = star_n;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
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
    while let Some(reference) = next_interpolation(text, at) {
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
