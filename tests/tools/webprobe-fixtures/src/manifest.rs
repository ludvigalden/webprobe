//! The fixture manifests: `expect.txt` per category, `coverage.txt` and
//! `defects.txt` at the suite root, and the refusal-code table they are
//! checked against.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// One expectation row: a case and what the binary must do with it.
pub(crate) struct Case {
    /// `<category>/<id>`, unique across the suite.
    pub(crate) name: String,
    pub(crate) category: String,
    /// The manifest's first column; relative to the manifest's directory.
    pub(crate) id: String,
    pub(crate) exit: i32,
    /// Diagnostic codes, compared as a set; empty means none.
    pub(crate) codes: Vec<String>,
    pub(crate) options: BTreeMap<String, String>,
}

impl Case {
    pub(crate) fn option(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(String::as_str)
    }
}

/// One `coverage.txt` row: a refusal code and the fixture showing it.
pub(crate) struct Coverage {
    pub(crate) code: String,
    /// Suite-relative document path.
    pub(crate) fixture: String,
    /// The earlier-stage code the fixture shows instead, if any.
    pub(crate) via: Option<String>,
    /// The date a retired row stopped being producible, if it did.
    pub(crate) retired: Option<String>,
}

/// One reachability ledger row: an exit row or precedence pair and how
/// it is proven.
pub(crate) struct Reach {
    /// `row=<code>` or `pair=<higher>><lower>`.
    pub(crate) key: String,
    pub(crate) state: String,
    pub(crate) options: BTreeMap<String, String>,
}

/// The reachability ledger, one row per line.
pub(crate) fn ledger(path: &Path) -> Result<Vec<Reach>, String> {
    let mut out = Vec::new();
    for (line, fields) in rows(path)? {
        let at = format!("{}:{line}", path.display());
        let [key, state, rest @ ..] = fields.as_slice() else {
            return Err(format!("{at}: expected `row-or-pair state [key=value]`"));
        };
        let mut options = BTreeMap::new();
        for option in rest {
            let (name, value) = option
                .split_once('=')
                .ok_or_else(|| format!("{at}: option {option:?} is not key=value"))?;
            if options.insert(name.to_owned(), value.to_owned()).is_some() {
                return Err(format!("{at}: option {name} is given twice"));
            }
        }
        out.push(Reach {
            key: key.clone(),
            state: state.clone(),
            options,
        });
    }
    Ok(out)
}

/// Every `expect.txt` under `suite`, in path order.
pub(crate) fn cases(suite: &Path) -> Result<Vec<Case>, String> {
    let mut manifests = Vec::new();
    collect(suite, &mut manifests)?;
    manifests.sort();
    let mut cases = Vec::new();
    for manifest in manifests {
        let dir = manifest.parent().unwrap_or(suite).to_path_buf();
        let category = dir
            .strip_prefix(suite)
            .map_err(|_| format!("{} is outside the suite", manifest.display()))?
            .to_string_lossy()
            .into_owned();
        read_cases(&manifest, &category, &mut cases)?;
    }
    Ok(cases)
}

/// The cases of `suite` and those of the compatibility corpus, whose
/// manifest lives in `compat` and whose category is [`COMPAT_CATEGORY`].
pub(crate) fn cases_with_compat(suite: &Path, compat: &Path) -> Result<Vec<Case>, String> {
    let mut all = cases(suite)?;
    read_cases(&compat.join("expect.txt"), COMPAT_CATEGORY, &mut all)?;
    Ok(all)
}

/// The category the compatibility corpus's cases are listed under, and
/// the directory the harness's suite copy holds it in: the corpus is
/// the single copy of the documents `schema-compat/` holds, beside the schema, read by
/// the vet suite as its `accept` lane.
pub(crate) const COMPAT_CATEGORY: &str = "accept";

fn read_cases(manifest: &Path, category: &str, cases: &mut Vec<Case>) -> Result<(), String> {
    for (line, fields) in rows(manifest)? {
        let at = format!("{}:{line}", manifest.display());
        let [id, exit, codes, rest @ ..] = fields.as_slice() else {
            return Err(format!("{at}: expected `case exit codes [options]`"));
        };
        let exit = exit
            .parse()
            .map_err(|_| format!("{at}: exit {exit:?} is not a number"))?;
        let codes = if codes == "-" {
            Vec::new()
        } else {
            codes.split(',').map(str::to_owned).collect()
        };
        let mut options = BTreeMap::new();
        for option in rest {
            let (key, value) = option
                .split_once('=')
                .ok_or_else(|| format!("{at}: option {option:?} is not key=value"))?;
            if options.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(format!("{at}: option {key} is given twice"));
            }
        }
        cases.push(Case {
            name: format!("{category}/{id}"),
            category: category.to_owned(),
            id: id.clone(),
            exit,
            codes,
            options,
        });
    }
    Ok(())
}

pub(crate) fn coverage(suite: &Path) -> Result<Vec<Coverage>, String> {
    let path = suite.join("coverage.txt");
    let mut out = Vec::new();
    for (line, fields) in rows(&path)? {
        let at = format!("{}:{line}", path.display());
        if let [code, retired] = fields.as_slice()
            && let Some(date) = retired.strip_prefix("retired=")
        {
            if date.is_empty() {
                return Err(format!("{at}: retired= names no date"));
            }
            out.push(Coverage {
                code: code.clone(),
                fixture: String::new(),
                via: None,
                retired: Some(date.to_owned()),
            });
            continue;
        }
        let (code, fixture, via) = match fields.as_slice() {
            [code, fixture] => (code, fixture, None),
            [code, fixture, via] => {
                let via = via
                    .strip_prefix("via=")
                    .ok_or_else(|| format!("{at}: expected via=<code>, found {via:?}"))?;
                (code, fixture, Some(via.to_owned()))
            }
            _ => return Err(format!("{at}: expected `code fixture [via=<code>]`")),
        };
        out.push(Coverage {
            code: code.clone(),
            fixture: fixture.clone(),
            via,
            retired: None,
        });
    }
    Ok(out)
}

/// Known upstream defects by name.
pub(crate) fn defects(suite: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = suite.join("defects.txt");
    let text = read(&path)?;
    let mut out = BTreeMap::new();
    for line in meaningful(&text) {
        let (name, what) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        out.insert(name.to_owned(), what.trim().to_owned());
    }
    Ok(out)
}

/// The refusal codes the plan crate declares, read from its table.
pub(crate) fn refusal_codes(table: &Path) -> Result<Vec<String>, String> {
    let text = read(table)?;
    let start = text
        .find("codes! {")
        .ok_or_else(|| format!("{}: no `codes! {{` table", table.display()))?;
    let mut codes = Vec::new();
    for line in text[start..].lines().skip(1) {
        if line.trim() == "}" {
            break;
        }
        if let Some((_, rest)) = line.split_once("=> \"")
            && let Some((spelling, _)) = rest.split_once('"')
        {
            codes.push(spelling.to_owned());
        }
    }
    if codes.is_empty() {
        return Err(format!("{}: the refusal table is empty", table.display()));
    }
    Ok(codes)
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", dir.display()))?;
        let kind = entry
            .file_type()
            .map_err(|error| format!("{}: {error}", entry.path().display()))?;
        if kind.is_dir() {
            collect(&entry.path(), out)?;
        } else if kind.is_file() && entry.file_name() == "expect.txt" {
            out.push(entry.path());
        }
    }
    Ok(())
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn meaningful(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// Non-comment lines split into fields, with their 1-based line numbers.
pub(crate) fn rows(path: &Path) -> Result<Vec<(usize, Vec<String>)>, String> {
    let text = read(path)?;
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields =
            split(line).map_err(|why| format!("{}:{}: {why}", path.display(), index + 1))?;
        out.push((index + 1, fields));
    }
    Ok(out)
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
