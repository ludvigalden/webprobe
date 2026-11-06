//! The read-only survey and `open_present`: everything the `status`,
//! `probe` and doctor reconciliation surfaces read, proven to create,
//! write, reap and delete nothing.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use webprobe_lease::{
    Candidates, Class, GrantRecord, Layout, LearnRecord, LearnState, Probed, ProcRoots, RecordKind,
    StatfsProbe, Survey, TicketRecord, open_present_with, scope_pids,
};

use crate::{Report, Scratch, euid, locate_shape};

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    let base = scratch.dir.join("survey");
    fs::create_dir_all(&base).expect("the survey scratch directory");
    // Every case gets its own root, so one case's records never leak
    // into another's expectations.
    let fresh = |case: &str, shape: &str| -> String {
        let root = base.join(shape).join(case);
        // A flat root is created here; a nested root's parent is, and
        // `locate` creates the root itself.
        let dir = if shape == "flat" {
            root.clone()
        } else {
            root.parent()
                .expect("a nested root has a parent")
                .to_path_buf()
        };
        fs::create_dir_all(&dir).expect("the case directory");
        root.to_str().unwrap_or_default().to_string()
    };
    for shape in ["nested", "flat"] {
        report.check(
            &format!("{shape}-open-present-opens"),
            open_present_opens(&fresh("open", shape), shape),
        );
        report.check(
            &format!("{shape}-survey-empty"),
            survey_empty(&fresh("empty", shape), shape),
        );
        report.check(
            &format!("{shape}-survey-reads-records"),
            survey_records(&fresh("records", shape), shape),
        );
        report.check(
            &format!("{shape}-survey-invalid-omitted"),
            survey_invalid(&fresh("invalid", shape), shape),
        );
        report.check(
            &format!("{shape}-survey-learn-states"),
            survey_learn(&fresh("learn", shape), shape),
        );
    }
    report.check(
        "open-present-absent-creates-nothing",
        absent_creates_nothing(&base),
    );
    report.check("open-present-refuses-unusable", refuses_unusable(&base));
    report.check("survey-liveness-through-a-holder", holder_liveness(&base));
    report.check("scope-pids-three-valued", scope_pids_cases(&base));
}

fn candidates(root: &str, shape: &str) -> Candidates {
    match shape {
        "flat" => Candidates {
            override_env: None,
            run_root: None,
            tmp_root: PathBuf::from(root),
        },
        _ => Candidates::with_override(root),
    }
}

/// The root as a laid-out ledger, plus a before/after listing that
/// proves a read-only pass changed nothing.
fn laid_out(root: &str, shape: &str) -> Result<(webprobe_lease::Ledger, Vec<String>), String> {
    let ledger = locate_shape(root, shape).map_err(|e| e.to_string())?;
    let before = listing(ledger.root())?;
    Ok((ledger, before))
}

fn listing(dir: &Path) -> Result<Vec<String>, String> {
    fn walk(dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            let path = dir.join(&name);
            out.push(format!(
                "{name}\t{}",
                fs::read(&path)
                    .map(|bytes| bytes.len().to_string())
                    .unwrap_or_else(|_| "dir".to_owned())
            ));
            if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                walk(&path, out)?;
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, &mut out)?;
    out.sort();
    Ok(out)
}

/// `open_present` over a laid-out root returns the same root and
/// layout, and the ledger it hands back writes nothing.
fn open_present_opens(root: &str, shape: &str) -> Result<(), String> {
    let (ledger, before) = laid_out(root, shape)?;
    let opened =
        open_present_with(&candidates(root, shape), &StatfsProbe).map_err(|e| e.to_string())?;
    let found = opened
        .ledger
        .as_ref()
        .ok_or("a present root opened as absent")?;
    if found.root() != ledger.root() || found.layout() != ledger.layout() {
        return Err(format!(
            "opened {} {:?}, not {} {:?}",
            found.root().display(),
            found.layout(),
            ledger.root().display(),
            ledger.layout()
        ));
    }
    // A survey through the opened ledger is read-only too.
    let _ = found.survey();
    let after = listing(Path::new(root))?;
    if after != before {
        return Err("the read-only pass changed the ledger".to_string());
    }
    Ok(())
}

/// A fresh ledger surveys empty, with no errors.
fn survey_empty(root: &str, shape: &str) -> Result<(), String> {
    let (ledger, before) = laid_out(root, shape)?;
    let Survey {
        grants,
        tickets,
        learn,
        errors,
    } = ledger.survey();
    let after = listing(Path::new(root))?;
    if after != before {
        return Err("the survey changed the ledger".to_string());
    }
    if !grants.is_empty() || !tickets.is_empty() || !learn.is_empty() {
        return Err("a fresh ledger surveyed non-empty".to_string());
    }
    if !errors.is_empty() {
        return Err(format!("a fresh ledger surveyed errors: {errors:?}"));
    }
    Ok(())
}

fn sample_grant(id: webprobe_lease::Ulid, cgroup: Option<String>) -> GrantRecord {
    GrantRecord {
        id,
        class: Class::Light,
        reservation_mem_mib: 96,
        reservation_millicores: 250,
        observed_mem_peak_mib: None,
        observed_cpu_millicores_smoothed: None,
        observed_source: None,
        pid: std::process::id(),
        uid: euid(),
        label: "fixture".to_owned(),
        purpose: String::new(),
        max_duration_ms: 600_000,
        deadline_ms: id.unix_ms() + 600_000,
        extended: false,
        session: false,
        cgroup_path: cgroup,
        artifact_root: format!("/nonexistent/runs/{id}"),
        created_at_ms: id.unix_ms(),
    }
}

fn sample_ticket(id: u64) -> TicketRecord {
    TicketRecord {
        id,
        label: "fixture".to_owned(),
        purpose: "queue".to_owned(),
        class: Class::Full,
        reservation_mem_mib: 768,
        reservation_millicores: 1000,
        max_duration_ms: 600_000,
        wait_timeout_ms: 0,
        created_at_ms: 1,
    }
}

fn store(
    root: &str,
    shape: &str,
    grant: &GrantRecord,
    ticket: &TicketRecord,
) -> Result<(), String> {
    let ledger = locate_shape(root, shape).map_err(|e| e.to_string())?;
    // Hold and drop each lock once, so the stored records' liveness is
    // provable (dead) instead of unprovable (no lock file at all).
    ledger
        .fence("fixture-survey-store", |f| {
            f.store_grant(grant)?;
            f.store_ticket(ticket)?;
            drop(f.hold(RecordKind::Grant, &grant.id.to_string())?);
            drop(f.hold(RecordKind::Ticket, &ticket.id.to_string())?);
            Ok(())
        })
        .map_err(|e| e.to_string())
}

/// One grant and one ticket, stored through the API, survey back with
/// dead liveness (no holder), every declared field intact.
fn survey_records(root: &str, shape: &str) -> Result<(), String> {
    let (ledger, before) = laid_out(root, shape)?;
    let id = ledger.mint().map_err(|e| e.to_string())?;
    let grant = sample_grant(id, None);
    let ticket = sample_ticket(3);
    store(root, shape, &grant, &ticket)?;
    let Survey {
        grants,
        tickets,
        learn,
        errors,
    } = ledger.survey();
    let after = listing(Path::new(root))?;
    if after == before {
        return Err("storing the records changed nothing".to_string());
    }
    if !learn.is_empty() || !errors.is_empty() {
        return Err(format!("unexpected learn or errors: {learn:?} {errors:?}"));
    }
    if grants.len() != 1 || tickets.len() != 1 {
        return Err(format!("surveyed {grants:?} {tickets:?}"));
    }
    if grants[0].record != grant || grants[0].liveness != Probed::Dead {
        return Err(format!("the grant surveyed as {grants:?}"));
    }
    if tickets[0].record != ticket || tickets[0].liveness != Probed::Dead {
        return Err(format!("the ticket surveyed as {tickets:?}"));
    }
    // The survey is idempotent and still read-only.
    let again = ledger.survey();
    if again.grants.len() != 1 || !again.errors.is_empty() {
        return Err(format!("the second survey said {again:?}"));
    }
    Ok(())
}

/// A truncated record and a stray entry are omitted and named, never
/// guessed at, and the readable records beside them survive.
fn survey_invalid(root: &str, shape: &str) -> Result<(), String> {
    let (ledger, _before) = laid_out(root, shape)?;
    let id = ledger.mint().map_err(|e| e.to_string())?;
    let grant = sample_grant(id, None);
    store(root, shape, &grant, &sample_ticket(3))?;
    let grant_path = ledger
        .record_path(RecordKind::Grant, &id.to_string())
        .map_err(|e| e.to_string())?;
    let raw = fs::read(&grant_path).map_err(|e| e.to_string())?;
    fs::write(&grant_path, &raw[..raw.len() - 1]).map_err(|e| e.to_string())?;
    let stray_dir = match ledger.layout() {
        Layout::Nested => ledger.root().join("grants"),
        Layout::Flat => ledger.root().to_path_buf(),
    };
    let stray_name = match ledger.layout() {
        Layout::Nested => "stray.txt".to_owned(),
        Layout::Flat => format!("grant-{}-stray.txt", euid()),
    };
    fs::write(stray_dir.join(&stray_name), b"x").map_err(|e| e.to_string())?;
    let Survey {
        grants,
        tickets,
        errors,
        ..
    } = ledger.survey();
    if !grants.is_empty() {
        return Err(format!("a truncated record surveyed as {grants:?}"));
    }
    if tickets.len() != 1 {
        return Err(format!("the readable ticket did not survive: {tickets:?}"));
    }
    let codes: Vec<&str> = errors.iter().map(|e| e.code()).collect();
    if !codes.contains(&"ledger-record-truncated") {
        return Err(format!("no truncated-code error among {codes:?}"));
    }
    if !codes.contains(&"ledger-record-invalid") {
        return Err(format!("the stray entry was not named: {codes:?}"));
    }
    Ok(())
}

fn learn_record(which: char) -> LearnRecord {
    LearnRecord {
        input_sha256: which.to_string().repeat(64),
        class: Class::Light,
        runs: 2,
        mem_peak_mib: 128,
        cpu_millicores: 300,
        updated_at_ms: 5,
    }
}

/// A valid learn file surveys valid; one that does not validate surveys
/// ignored with the reason, exactly as a run would treat it.
fn survey_learn(root: &str, shape: &str) -> Result<(), String> {
    let (ledger, _before) = laid_out(root, shape)?;
    let good = learn_record('a');
    let good_path = ledger.learn_path(&key_of(&good).unwrap());
    fs::write(&good_path, good.to_bytes()).map_err(|e| e.to_string())?;
    // A record with runs 0 does not validate.
    let mut bad = learn_record('b');
    bad.runs = 0;
    let bad_path = ledger.learn_path(&key_of(&bad).unwrap());
    fs::write(&bad_path, bad.to_bytes()).map_err(|e| e.to_string())?;
    // A valid record under another key's file name is not that key's.
    let wrong = learn_record('c');
    let misplaced = ledger.learn_path(&key_of(&learn_record('d')).unwrap());
    fs::write(&misplaced, wrong.to_bytes()).map_err(|e| e.to_string())?;
    let Survey { learn, errors, .. } = ledger.survey();
    if !errors.is_empty() {
        return Err(format!("learn states became errors: {errors:?}"));
    }
    if learn.len() != 3 {
        return Err(format!("{} learn files surveyed", learn.len()));
    }
    let find = |path: &Path| {
        learn
            .iter()
            .find(|f| f.path == path)
            .ok_or_else(|| format!("{} was not surveyed", path.display()))
    };
    let state = find(&good_path).map_err(|e| e.to_string())?;
    match &state.state {
        LearnState::Valid(record) if record == &good => {}
        other => return Err(format!("the good record surveyed as {other:?}")),
    }
    for path in [&bad_path, &misplaced] {
        let state = find(path).map_err(|e| e.to_string())?;
        match &state.state {
            LearnState::Ignored(why) if why.code == "ledger-record-invalid" => {}
            other => return Err(format!("{} surveyed as {other:?}", path.display())),
        }
    }
    Ok(())
}

fn key_of(record: &LearnRecord) -> Option<webprobe_lease::LearnKey> {
    webprobe_lease::LearnKey::new(&record.input_sha256, record.class)
}

/// An absent root opens as absent and creates nothing, through the same
/// chain checks `locate` makes.
fn absent_creates_nothing(base: &Path) -> Result<(), String> {
    let parent = base.join("absent");
    fs::create_dir_all(&parent).map_err(|e| e.to_string())?;
    let root = parent.join("ledger");
    let candidates = Candidates::with_override(root.to_str().unwrap_or_default());
    let opened = open_present_with(&candidates, &StatfsProbe).map_err(|e| e.to_string())?;
    if opened.ledger.is_some() {
        return Err("an absent root opened a ledger".to_string());
    }
    if opened.root != root {
        return Err(format!("the chain settled on {}", opened.root.display()));
    }
    if root.exists() {
        return Err("open_present created the root".to_string());
    }
    Ok(())
}

/// A root that exists but cannot serve as the ledger refuses, exactly
/// as `locate` would, never falling through.
fn refuses_unusable(base: &Path) -> Result<(), String> {
    let parent = base.join("unusable");
    fs::create_dir_all(&parent).map_err(|e| e.to_string())?;
    let file = parent.join("not-a-dir");
    fs::write(&file, b"x").map_err(|e| e.to_string())?;
    let candidates = Candidates::with_override(file.to_str().unwrap_or_default());
    match open_present_with(&candidates, &StatfsProbe) {
        Err(e) if e.code() == "ledger-unusable" => Ok(()),
        other => Err(format!("a file root opened as {other:?}")),
    }
}

/// A second process holds a real grant record's lock: the survey says
/// live; once it exits, dead — and the record is never reaped.
fn holder_liveness(base: &Path) -> Result<(), String> {
    let dir = base.join("holder");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let root = dir.to_str().unwrap_or_default().to_owned();
    let ledger = locate_shape(&root, "nested").map_err(|e| e.to_string())?;
    let id = ledger.mint().map_err(|e| e.to_string())?;
    let holder = spawn_holder(&root, id)?;
    let Survey { grants, errors, .. } = ledger.survey();
    let live = grants.len() == 1
        && grants[0].record.id == id
        && grants[0].liveness == Probed::Live
        && errors.is_empty();
    release_child(holder)?;
    let Survey { grants, .. } = ledger.survey();
    let dead = grants.len() == 1 && grants[0].liveness == Probed::Dead;
    if !live {
        return Err(format!("a held grant surveyed as {grants:?}"));
    }
    if !dead {
        return Err(format!("a released grant surveyed as {grants:?}"));
    }
    let record = ledger
        .record_path(RecordKind::Grant, &id.to_string())
        .map_err(|e| e.to_string())?;
    if !record.exists() {
        return Err("the survey reaped a record".to_string());
    }
    Ok(())
}

/// A child that holds one real grant record's lock until stdin closes.
/// Prints `HELD` once the lock and the record stand.
pub(crate) fn holder_child(args: &[String]) -> u8 {
    let [root, id] = args else {
        eprintln!("__survey-hold <root> <ulid>");
        return crate::TOOL_FAILURE;
    };
    let Ok(id) = id.parse::<webprobe_lease::Ulid>() else {
        eprintln!("__survey-hold: bad id {id:?}");
        return crate::TOOL_FAILURE;
    };
    let Ok(ledger) = locate_shape(root, "nested") else {
        eprintln!("__survey-hold: no ledger");
        return crate::TOOL_FAILURE;
    };
    let record = GrantRecord {
        pid: std::process::id(),
        ..sample_grant(id, None)
    };
    let held = ledger.fence("fixture-survey-hold", |f| {
        let held = f.hold(RecordKind::Grant, &id.to_string())?;
        f.store_grant(&record)?;
        Ok(held)
    });
    let Ok(held) = held.inspect_err(|e| eprintln!("__survey-hold: {e}")) else {
        return crate::TOOL_FAILURE;
    };
    println!("HELD");
    let _ = std::io::stdout().flush();
    let mut sink = Vec::new();
    let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut sink);
    drop(held);
    0
}

/// Closes the holder child's stdin and requires a clean exit.
fn release_child(mut proc: Child) -> Result<(), String> {
    drop(proc.stdin.take());
    let status = proc.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("holder exited {status}"));
    }
    Ok(())
}

fn spawn_holder(root: &str, id: webprobe_lease::Ulid) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut command = Command::new(exe);
    command
        .args(["__survey-hold", root, &id.to_string()])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut proc = command.spawn().map_err(|e| e.to_string())?;
    let stdout = proc.stdout.take().ok_or("no child stdout")?;
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    if line.trim() != "HELD" {
        let _ = proc.kill();
        let _ = proc.wait();
        return Err(format!("child said {line:?}"));
    }
    Ok(proc)
}

/// `scope_pids` over a synthetic cgroup tree: processes, none, gone —
/// and a path that tries to leave the tree refuses.
fn scope_pids_cases(base: &Path) -> Result<(), String> {
    let cgroup = base.join("cgroup");
    let scope = cgroup.join("webprobe.slice/01JD.scope");
    fs::create_dir_all(&scope).map_err(|e| e.to_string())?;
    fs::write(scope.join("cgroup.procs"), "42\n7\n").map_err(|e| e.to_string())?;
    let empty = cgroup.join("webprobe.slice/02JD.scope");
    fs::create_dir_all(&empty).map_err(|e| e.to_string())?;
    fs::write(empty.join("cgroup.procs"), "").map_err(|e| e.to_string())?;
    let roots = ProcRoots::at(base.join("proc-unused"), &cgroup);
    match scope_pids(&roots, "/webprobe.slice/01JD.scope") {
        Ok(Some(pids)) if pids == [42, 7] => {}
        other => return Err(format!("a populated scope read {other:?}")),
    }
    match scope_pids(&roots, "/webprobe.slice/02JD.scope") {
        Ok(Some(pids)) if pids.is_empty() => {}
        other => return Err(format!("an emptied scope read {other:?}")),
    }
    match scope_pids(&roots, "/webprobe.slice/gone.scope") {
        Ok(None) => {}
        other => return Err(format!("an absent scope read {other:?}")),
    }
    match scope_pids(&roots, "/webprobe.slice/../../escape") {
        Err(e) if e.code() == "lease-request-invalid" => {}
        other => return Err(format!("an escaping path read {other:?}")),
    }
    Ok(())
}
