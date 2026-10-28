//! Reservation and learned-peak fixtures: each row plants a learned
//! record, resolves the reservation in one fenced round and compares
//! hand-computed values; fold rows drive the release writer.

use std::fs;
use std::path::{Path, PathBuf};

use webprobe_lease::{
    Class, Declared, FENCESTATS_ENV, Folded, LearnKey, LearnRecord, Learned, Ledger, Origin,
    ProcRoots, Reservation, Sample, Source,
};

use crate::probe_cases::copy_tree;
use crate::{Report, Scratch, child, locate_shape};

const LEARN: &str = "tests/fixtures/lease/learn";
const PROBE_BASE: &str = "tests/fixtures/lease/probe/base";
const LEAF_MEMORY_MAX: &str = "cgroup/host.slice/user.slice/run.scope/memory.max";
const KEY: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const NOW_MS: u64 = 1_800_000_000_000;

const KEYS: &[&str] = &[
    "class", "declared", "learn", "memmax", "mem", "cpu", "mo", "co", "learning", "ignored",
    "samples", "want", "then",
];

struct Row {
    case: String,
    outcome: String,
    pairs: Vec<(String, String)>,
}

impl Row {
    fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn need(&self, key: &str) -> Result<&str, String> {
        self.get(key)
            .ok_or_else(|| format!("{}: no {key}=", self.case))
    }
}

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    let dir = PathBuf::from(LEARN);
    let base = scratch.dir.join("learn");
    match manifest(&dir.join("expect.txt")) {
        Ok(rows) if !rows.is_empty() => {
            report.check("learn-census", census(&rows));
            for row in &rows {
                let tree = base.join(&row.case);
                report.check(&format!("reserve-{}", row.case), one(row, &tree));
            }
        }
        Ok(_) => report.check("learn-manifest", Err("no rows: vacuous".to_string())),
        Err(why) => report.check("learn-manifest", Err(why)),
    }
    match manifest(&dir.join("fold.txt")) {
        Ok(rows) if !rows.is_empty() => {
            for row in &rows {
                let tree = base.join(format!("fold-{}", row.case));
                report.check(&format!("fold-{}", row.case), fold(row, &tree));
            }
        }
        Ok(_) => report.check("fold-manifest", Err("no rows: vacuous".to_string())),
        Err(why) => report.check("fold-manifest", Err(why)),
    }
    report.check("learn-flat-uid", flat_uid(&base.join("flat")));
    report.check("learn-under-fence", under_fence(&base.join("fenced")));
    report.check("learn-key-shape", key_shape());
}

fn manifest(path: &Path) -> Result<Vec<Row>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut rows: Vec<Row> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |why: String| format!("{}:{}: {why}", path.display(), n + 1);
        let mut words = line.split_whitespace();
        let (Some(case), Some(outcome)) = (words.next(), words.next()) else {
            return Err(at("expected `case outcome …`".to_string()));
        };
        let mut pairs = Vec::new();
        for word in words {
            let Some((k, v)) = word.split_once('=') else {
                return Err(at(format!("bad pair {word:?}")));
            };
            if !KEYS.contains(&k) {
                return Err(at(format!("unknown key {k}")));
            }
            pairs.push((k.to_string(), v.to_string()));
        }
        if rows.iter().any(|r| r.case == case) {
            return Err(at(format!("{case} listed twice")));
        }
        rows.push(Row {
            case: case.to_string(),
            outcome: outcome.to_string(),
            pairs,
        });
    }
    Ok(rows)
}

/// Every origin, both classes, the learning window, a declared
/// refusal, and every fixture file under `files/` are witnessed.
fn census(rows: &[Row]) -> Result<(), String> {
    let mut problems = Vec::new();
    let has = |f: &dyn Fn(&Row) -> bool| rows.iter().any(f);
    for origin in ["default", "learned", "clamped", "declared"] {
        for key in ["mo", "co"] {
            if !has(&|r| r.get(key) == Some(origin)) {
                problems.push(format!("no row shows {key}={origin}"));
            }
        }
    }
    for class in ["light", "full"] {
        if !has(&|r| r.get("class") == Some(class)) {
            problems.push(format!("no {class} row"));
        }
    }
    if !has(&|r| r.get("learning").is_some()) {
        problems.push("no row under the run threshold".to_string());
    }
    if !has(&|r| r.outcome == "under-reserve") {
        problems.push("no under-reserve row".to_string());
    }
    for code in [
        "ledger-record-invalid",
        "ledger-record-truncated",
        "ledger-record-version",
        "ledger-io",
    ] {
        if !has(&|r| r.get("ignored") == Some(code)) {
            problems.push(format!("no ignored={code} row"));
        }
    }
    let files = Path::new(LEARN).join("files");
    match fs::read_dir(&files) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let want = format!("file:{name}");
                if !has(&|r| r.get("learn") == Some(want.as_str())) {
                    problems.push(format!("files/{name} is in no row"));
                }
            }
        }
        Err(e) => problems.push(format!("{}: {e}", files.display())),
    }
    if problems.is_empty() {
        println!("  learn census: {} rows", rows.len());
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

fn num(case: &str, word: &str) -> Result<u64, String> {
    word.parse()
        .map_err(|_| format!("{case}: {word:?} is not a number"))
}

fn class(row: &Row) -> Result<Class, String> {
    match row.need("class")? {
        "light" => Ok(Class::Light),
        "full" => Ok(Class::Full),
        other => Err(format!("{}: class {other:?}", row.case)),
    }
}

fn declared(row: &Row) -> Result<Declared, String> {
    let Some(text) = row.get("declared") else {
        return Ok(Declared::default());
    };
    let Some((m, c)) = text.split_once(',') else {
        return Err(format!("{}: declared=<mib|->,<mc|->", row.case));
    };
    let opt = |w: &str| -> Result<Option<u64>, String> {
        if w == "-" {
            Ok(None)
        } else {
            num(&row.case, w).map(Some)
        }
    };
    Ok(Declared {
        mem_mib: opt(m)?,
        millicores: opt(c)?,
    })
}

fn tree_and_ledger(tree: &Path, memmax: Option<&str>) -> Result<(Source, Ledger), String> {
    copy_tree(Path::new(PROBE_BASE), tree)?;
    if let Some(bytes) = memmax {
        let path = tree.join(LEAF_MEMORY_MAX);
        fs::write(&path, format!("{bytes}\n")).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let ledger = locate_shape(&tree.join("ledger").to_string_lossy(), "nested")
        .map_err(|e| e.to_string())?;
    let source = Source::Proc(ProcRoots::at(tree.join("proc"), tree.join("cgroup")));
    Ok((source, ledger))
}

fn plant(row: &Row, ledger: &Ledger, key: &LearnKey) -> Result<(), String> {
    let path = ledger.learn_path(key);
    let write =
        |bytes: &[u8]| fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()));
    match row.need("learn")? {
        "absent" => Ok(()),
        "symlink" => {
            let target = path.with_extension("target");
            let record = record(key, 3, 60, 300);
            fs::write(&target, record.to_bytes()).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(&target, &path).map_err(|e| e.to_string())
        }
        "dir" => fs::create_dir(&path).map_err(|e| e.to_string()),
        "fifo" => {
            let c = std::ffi::CString::new(path.to_string_lossy().as_bytes())
                .map_err(|e| e.to_string())?;
            // SAFETY: `c` is a valid NUL-terminated path.
            if unsafe { libc::mkfifo(c.as_ptr(), 0o644) } != 0 {
                return Err(format!("mkfifo: {}", std::io::Error::last_os_error()));
            }
            Ok(())
        }
        "big" => {
            let mut bytes = record(key, 3, 60, 300).to_bytes();
            bytes.pop();
            bytes.extend(std::iter::repeat_n(b' ', 5000));
            bytes.push(b'\n');
            write(&bytes)
        }
        text => match text.strip_prefix("file:") {
            Some(name) => {
                let from = Path::new(LEARN).join("files").join(name);
                let bytes = fs::read(&from).map_err(|e| format!("{}: {e}", from.display()))?;
                write(&bytes)
            }
            None => {
                let parts: Vec<&str> = text.split(',').collect();
                let [runs, mib, mc] = parts[..] else {
                    return Err(format!("{}: learn={text}", row.case));
                };
                let r = record(
                    key,
                    num(&row.case, runs)?,
                    num(&row.case, mib)?,
                    num(&row.case, mc)?,
                );
                write(&r.to_bytes())
            }
        },
    }
}

fn record(key: &LearnKey, runs: u64, mib: u64, mc: u64) -> LearnRecord {
    LearnRecord {
        input_sha256: key.input_sha256().to_string(),
        class: key.class(),
        runs,
        mem_peak_mib: mib,
        cpu_millicores: mc,
        updated_at_ms: 1_792_700_000_000,
    }
}

fn origin(o: Origin) -> &'static str {
    match o {
        Origin::Default => "default",
        Origin::Learned { clamped: false, .. } => "learned",
        Origin::Learned { clamped: true, .. } => "clamped",
        Origin::Declared => "declared",
    }
}

fn observed(r: &Reservation) -> Vec<(String, String)> {
    let mut out = vec![
        ("mem".to_string(), r.mem_mib.to_string()),
        ("cpu".to_string(), r.millicores.to_string()),
        ("mo".to_string(), origin(r.mem_origin).to_string()),
        ("co".to_string(), origin(r.cpu_origin).to_string()),
    ];
    if let Some(n) = r.learning_runs {
        out.push(("learning".to_string(), n.to_string()));
    }
    if let Some(i) = &r.ignored {
        out.push(("ignored".to_string(), i.code.to_string()));
    }
    out
}

fn snapshot(path: &Path) -> Option<(Vec<u8>, bool)> {
    let md = fs::symlink_metadata(path).ok()?;
    let bytes = if md.is_file() {
        fs::read(path).ok()?
    } else {
        Vec::new()
    };
    Some((bytes, md.file_type().is_symlink()))
}

fn one(row: &Row, tree: &Path) -> Result<(), String> {
    let class = class(row)?;
    let key = LearnKey::new(KEY, class).ok_or("the fixture key is malformed")?;
    let (source, ledger) = tree_and_ledger(tree, row.get("memmax"))?;
    plant(row, &ledger, &key)?;
    let path = ledger.learn_path(&key);
    let before = snapshot(&path);
    let got = ledger.reservation(&source, &key, declared(row)?);
    if snapshot(&path) != before {
        return Err("resolving changed the learned file".to_string());
    }
    let r = match (row.outcome.as_str(), got) {
        ("ok", Ok(r)) => r,
        ("ok", Err(e)) => return Err(format!("refused: {e}")),
        (want, Ok(r)) => return Err(format!("resolved {r:?}, want {want}")),
        (want, Err(e)) if e.code() == want => {
            println!("  {}: {e}", row.case);
            return Ok(());
        }
        (want, Err(e)) => return Err(format!("refused {}, want {want}: {e}", e.code())),
    };
    let want: Vec<(String, String)> = row
        .pairs
        .iter()
        .filter(|(k, _)| ["mem", "cpu", "mo", "co", "learning", "ignored"].contains(&k.as_str()))
        .cloned()
        .collect();
    let got = observed(&r);
    let sorted = |mut v: Vec<(String, String)>| {
        v.sort();
        v
    };
    if sorted(got.clone()) != sorted(want.clone()) {
        return Err(format!("got {}, want {}", render(&got), render(&want)));
    }
    if let Some(i) = &r.ignored {
        if i.path != path {
            return Err(format!(
                "ignored names {}, want {}",
                i.path.display(),
                path.display()
            ));
        }
        println!("  {}: {i}", row.case);
        // Release must keep the unreadable file as found and drop the
        // sample rather than overwrite it.
        let sample = Sample::new(500, 500).ok_or("a zero sample")?;
        match ledger.learn_at_release(&key, sample, NOW_MS) {
            Ok(Folded::Kept(k)) if k.code == i.code => {}
            other => return Err(format!("release over an ignored file gave {other:?}")),
        }
        if snapshot(&path) != before {
            return Err("release rewrote an ignored learned file".to_string());
        }
    }
    Ok(())
}

fn render(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn triple(case: &str, text: &str) -> Result<Vec<u64>, String> {
    text.split(',').map(|w| num(case, w)).collect()
}

fn fold(row: &Row, tree: &Path) -> Result<(), String> {
    let class = class(row)?;
    let key = LearnKey::new(KEY, class).ok_or("the fixture key is malformed")?;
    let (source, ledger) = tree_and_ledger(tree, None)?;
    let samples = row.need("samples")?;
    let mut last = None;
    for (n, pair) in samples.split(';').enumerate() {
        let v = triple(&row.case, pair)?;
        let [mib, mc] = v[..] else {
            return Err(format!("{}: sample {pair:?}", row.case));
        };
        let sample = Sample::new(mib, mc).ok_or("a zero sample")?;
        let at = NOW_MS + n as u64;
        match ledger.learn_at_release(&key, sample, at) {
            Ok(Folded::Stored(r)) if r.updated_at_ms == at => last = Some(r),
            other => return Err(format!("fold {n} gave {other:?}")),
        }
    }
    let r = last.ok_or("no samples")?;
    let want = triple(&row.case, row.need("want")?)?;
    if [r.runs, r.mem_peak_mib, r.cpu_millicores][..] != want[..] {
        return Err(format!(
            "record {},{},{}, want {:?}",
            r.runs, r.mem_peak_mib, r.cpu_millicores, want
        ));
    }
    let on_disk = fs::read(ledger.learn_path(&key)).map_err(|e| e.to_string())?;
    if on_disk != r.to_bytes() {
        return Err("the stored file is not the returned record".to_string());
    }
    let reloaded = ledger
        .fence("fixture-learn", |f| Ok(f.load_learn(&key)))
        .map_err(|e| e.to_string())?;
    if reloaded != Learned::Found(r.clone()) {
        return Err(format!("reloading gave {reloaded:?}"));
    }
    let res = ledger
        .reservation(&source, &key, Declared::default())
        .map_err(|e| e.to_string())?;
    let then = format!(
        "{},{},{},{}",
        res.mem_mib,
        res.millicores,
        origin(res.mem_origin),
        origin(res.cpu_origin)
    );
    if then != row.need("then")? {
        return Err(format!("resolved {then}, want {}", row.need("then")?));
    }
    println!(
        "  {}: {} -> {then}",
        row.case,
        String::from_utf8_lossy(&on_disk).trim_end()
    );
    Ok(())
}

/// A flat root names the learn file with the writer's uid, so one
/// user's record never lands on another's path.
fn flat_uid(root: &Path) -> Result<(), String> {
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let ledger = locate_shape(&root.to_string_lossy(), "flat").map_err(|e| e.to_string())?;
    let key = LearnKey::new(KEY, Class::Full).ok_or("the fixture key is malformed")?;
    let want = root.join(format!("learn-{}-{KEY}-full.json", crate::euid()));
    if ledger.learn_path(&key) != want {
        return Err(format!("flat path {}", ledger.learn_path(&key).display()));
    }
    let sample = Sample::new(800, 1000).ok_or("a zero sample")?;
    match ledger.learn_at_release(&key, sample, NOW_MS) {
        Ok(Folded::Stored(_)) if want.is_file() => Ok(()),
        other => Err(format!("flat release gave {other:?}")),
    }
}

/// The release write goes through the fence: a second process's
/// timing line names it, and a held fence keeps it from writing.
fn under_fence(root: &Path) -> Result<(), String> {
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let root_s = root.to_string_lossy().to_string();
    let ledger = locate_shape(&root_s, "nested").map_err(|e| e.to_string())?;
    let key = LearnKey::new(KEY, Class::Light).ok_or("the fixture key is malformed")?;
    let stats = root.join("fencestats");
    let out = child(
        &["__learn", &root_s, KEY, "light", "70", "260"],
        &[(FENCESTATS_ENV, stats.to_str().unwrap_or_default())],
        None,
    );
    let said = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || said != "stored 1,70,260" {
        return Err(format!("the child said {said:?} ({})", out.status));
    }
    let lines = fs::read_to_string(&stats).map_err(|e| format!("{}: {e}", stats.display()))?;
    let learned = lines.lines().filter(|l| l.ends_with("\tlearn")).count();
    if learned != 1 {
        return Err(format!("{learned} fenced learn lines: {lines:?}"));
    }
    let before = fs::read(ledger.learn_path(&key)).map_err(|e| e.to_string())?;
    let sample = Sample::new(1, 1).ok_or("a zero sample")?;
    let holder = crate::liveness_cases::spawn_fence_body(&root_s)?;
    let blocked = ledger.fence_within("learn", std::time::Duration::from_millis(50), |f| {
        f.store_learn_sample(&key, sample, NOW_MS)
    });
    crate::liveness_cases::release_child(holder)?;
    match blocked {
        Err(e) if e.code() == "ledger-fence-timeout" => {}
        other => return Err(format!("a release under a held fence gave {other:?}")),
    }
    if fs::read(ledger.learn_path(&key)).map_err(|e| e.to_string())? != before {
        return Err("a blocked release changed the record".to_string());
    }
    Ok(())
}

/// Keys accept exactly the lower-case 64-digit hex the run record
/// carries; samples refuse zero.
fn key_shape() -> Result<(), String> {
    let bad = [
        "",
        &KEY[..63],
        &format!("{KEY}0"),
        &KEY.to_uppercase(),
        &format!("{}g", &KEY[..63]),
        &format!("../{}", &KEY[3..]),
    ];
    for text in bad {
        if LearnKey::new(text, Class::Light).is_some() {
            return Err(format!("accepted key {text:?}"));
        }
    }
    if LearnKey::new(KEY, Class::Light).is_none() {
        return Err("refused a valid key".to_string());
    }
    if Sample::new(0, 1).is_some() || Sample::new(1, 0).is_some() {
        return Err("accepted a zero sample".to_string());
    }
    Ok(())
}

/// Child mode: folds one sample at release in a separate process and
/// prints `stored <runs>,<mib>,<mc>`, `kept <code>` or `err <code>`.
pub(crate) fn child_learn(args: &[String]) -> std::process::ExitCode {
    let [root, sha, class, mib, mc] = args else {
        eprintln!("__learn <root> <sha256> <light|full> <mib> <mc>");
        return std::process::ExitCode::from(crate::TOOL_FAILURE);
    };
    let class = if class == "full" {
        Class::Full
    } else {
        Class::Light
    };
    let (Some(key), Some(sample)) = (
        LearnKey::new(sha, class),
        mib.parse()
            .ok()
            .zip(mc.parse().ok())
            .and_then(|(m, c)| Sample::new(m, c)),
    ) else {
        eprintln!("__learn: bad key or sample");
        return std::process::ExitCode::from(crate::TOOL_FAILURE);
    };
    let result = locate_shape(root, "nested")
        .and_then(|ledger| ledger.learn_at_release(&key, sample, NOW_MS));
    match result {
        Ok(Folded::Stored(r)) => {
            println!("stored {},{},{}", r.runs, r.mem_peak_mib, r.cpu_millicores)
        }
        Ok(Folded::Kept(k)) => println!("kept {}", k.code),
        Err(e) => println!("err {}", e.code()),
    }
    std::process::ExitCode::SUCCESS
}
