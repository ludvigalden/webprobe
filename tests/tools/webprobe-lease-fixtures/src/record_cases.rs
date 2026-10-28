//! The versioned record fixtures: every file under
//! `tests/fixtures/lease/records` is loaded the way a fenced reader
//! finds it, and must parse or be refused exactly as its manifest line
//! says, with the file left byte-identical either way.

use std::fs;
use std::path::{Path, PathBuf};

use webprobe_lease::{GrantRecord, LearnRecord, Ledger, RecordKind, TicketRecord, Ulid};

use crate::{Report, Scratch, locate_shape};

/// The record fixtures and their manifest.
const RECORDS: &str = "tests/fixtures/lease/records";
/// The grant id every grant fixture is placed under.
const GRANT_ID: &str = "01JAZ3X8Y4ZK7Q2M9V5N6P8R0T";
/// The ticket number every ticket fixture is placed under.
const TICKET_ID: u64 = 7;

struct Row {
    file: String,
    kind: String,
    outcome: String,
}

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    let dir = PathBuf::from(RECORDS);
    let rows = match manifest(&dir.join("expect.txt")) {
        Ok(rows) if !rows.is_empty() => rows,
        Ok(_) => {
            report.check(
                "records-manifest",
                Err("no rows: the record fixtures are vacuous".to_string()),
            );
            return;
        }
        Err(why) => {
            report.check("records-manifest", Err(why));
            return;
        }
    };
    report.check("records-census", census(&dir, &rows));
    let base = scratch.dir.join("records");
    if let Err(e) = fs::create_dir_all(&base) {
        report.check("records-scratch", Err(format!("{}: {e}", base.display())));
        return;
    }
    let mut refusals = 0;
    for (n, row) in rows.iter().enumerate() {
        let root = base.join(format!("{n:03}"));
        let result = one(&dir.join(&row.file), row, &root);
        if result.is_ok() && row.outcome != "ok" {
            refusals += 1;
        }
        report.check(&format!("record-{}", row.file), result);
    }
    println!(
        "  records: {} files, {refusals} refused as declared",
        rows.len()
    );
}

fn manifest(path: &Path) -> Result<Vec<Row>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut rows = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let [file, kind, outcome] = line.split_whitespace().collect::<Vec<_>>()[..] else {
            return Err(format!(
                "{}:{}: expected `file kind outcome`",
                path.display(),
                n + 1
            ));
        };
        rows.push(Row {
            file: file.to_string(),
            kind: kind.to_string(),
            outcome: outcome.to_string(),
        });
    }
    Ok(rows)
}

/// Every fixture file has exactly one manifest row and every row a
/// file; each refusal code the records can raise has a fixture.
fn census(dir: &Path, rows: &[Row]) -> Result<(), String> {
    let mut problems = Vec::new();
    let mut listed: Vec<&str> = rows.iter().map(|r| r.file.as_str()).collect();
    listed.sort_unstable();
    if listed.windows(2).any(|w| w[0] == w[1]) {
        problems.push("a file is listed twice".to_string());
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "expect.txt" && !listed.contains(&name.as_str()) {
            problems.push(format!("{name} is in no manifest row"));
        }
    }
    for row in rows {
        if !dir.join(&row.file).is_file() {
            problems.push(format!("{} is listed but absent", row.file));
        }
    }
    for kind in ["grant", "ticket", "learn", "issued"] {
        for outcome in [
            "ok",
            "ledger-record-invalid",
            "ledger-record-truncated",
            "ledger-record-version",
        ] {
            if !rows.iter().any(|r| r.kind == kind && r.outcome == outcome) {
                problems.push(format!("no {kind} fixture shows {outcome}"));
            }
        }
    }
    if !rows
        .iter()
        .any(|r| r.kind == "issued" && r.outcome == "id-reuse")
    {
        problems.push("no issued-ids fixture shows id-reuse".to_string());
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// Loads one fixture and compares the outcome; the file the reader saw
/// must be unchanged afterwards.
fn one(fixture: &Path, row: &Row, root: &Path) -> Result<(), String> {
    let bytes = fs::read(fixture).map_err(|e| format!("{}: {e}", fixture.display()))?;
    let root_text = root.to_str().unwrap_or_default();
    let ledger = locate_shape(root_text, "nested").map_err(|e| e.to_string())?;
    let (placed, got) = match row.kind.as_str() {
        "grant" => place(&ledger, RecordKind::Grant, GRANT_ID, &bytes).map(|path| {
            let id: Ulid = GRANT_ID
                .parse()
                .unwrap_or_else(|why: String| panic!("{why}"));
            let got = ledger
                .fence("fixture-load", |f| f.load_grant(id))
                .map(|r| r.map(|r| r.to_bytes()));
            (path, got)
        })?,
        "ticket" => {
            place(&ledger, RecordKind::Ticket, &TICKET_ID.to_string(), &bytes).map(|path| {
                let got = ledger
                    .fence("fixture-load", |f| f.load_ticket(TICKET_ID))
                    .map(|r| r.map(|r| r.to_bytes()));
                (path, got)
            })?
        }
        "learn" => {
            // The ledger reader folds refusals into "ignored", so the
            // parser's own codes are checked on the file directly.
            let got = LearnRecord::parse(fixture, &bytes).map(|r| Some(r.to_bytes()));
            (fixture.to_path_buf(), got)
        }
        "issued" => {
            let path = ledger.root().join(webprobe_lease::ISSUED_IDS);
            fs::write(&path, &bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            let got = ledger.fence("fixture-load", |f| f.issued().map(|_| None));
            (path, got)
        }
        other => return Err(format!("unknown kind {other:?}")),
    };
    let after = fs::read(&placed).map_err(|e| format!("{}: {e}", placed.display()))?;
    if after != bytes {
        return Err("the file changed under the reader".to_string());
    }
    match (row.outcome.as_str(), got) {
        ("ok", Ok(rendered)) => match rendered {
            Some(rendered) if rendered != bytes => Err(format!(
                "parsed but re-rendered differently: {}",
                String::from_utf8_lossy(&rendered)
            )),
            None if row.kind != "issued" => Err("the record was not found".to_string()),
            _ => Ok(()),
        },
        ("ok", Err(e)) => Err(format!("refused a valid file: {e}")),
        (want, Ok(_)) => Err(format!("accepted a file that must be refused with {want}")),
        (want, Err(e)) if e.code() == want => {
            println!("  refused {}: {e}", row.file);
            Ok(())
        }
        (want, Err(e)) => Err(format!("refused with {}, expected {want}: {e}", e.code())),
    }
}

/// Places fixture bytes at a record's path.
fn place(ledger: &Ledger, kind: RecordKind, id: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    let path = ledger.record_path(kind, id).map_err(|e| e.to_string())?;
    fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

/// Records written through the API read back equal, and the record
/// types check their own invariants before anything is stored.
pub(crate) fn roundtrip(report: &mut Report, scratch: &Scratch) {
    let root = scratch.dir.join("records-api");
    let root_text = root.to_str().unwrap_or_default().to_string();
    report.check("record-store-load-grant", store_load_grant(&root_text));
    report.check("record-store-refuses-invalid", store_refuses(&root_text));
    report.check("record-store-load-ticket", store_load_ticket(&root_text));
}

fn sample_grant(id: Ulid) -> GrantRecord {
    GrantRecord {
        id,
        class: webprobe_lease::Class::Light,
        reservation_mem_mib: 96,
        reservation_millicores: 250,
        observed_mem_peak_mib: None,
        observed_cpu_millicores_smoothed: None,
        observed_source: None,
        pid: std::process::id(),
        uid: crate::euid(),
        label: "fixture".to_string(),
        purpose: String::new(),
        max_duration_ms: 600_000,
        deadline_ms: id.unix_ms() + 600_000,
        extended: false,
        session: false,
        cgroup_path: None,
        artifact_root: format!("/nonexistent/runs/{id}"),
        created_at_ms: id.unix_ms(),
    }
}

fn store_load_grant(root: &str) -> Result<(), String> {
    let ledger = locate_shape(root, "nested").map_err(|e| e.to_string())?;
    let id = ledger.mint().map_err(|e| e.to_string())?;
    let mut record = sample_grant(id);
    record.extended = true;
    record.deadline_ms += webprobe_lease::EXTENSION_MS;
    ledger
        .fence("fixture-store", |f| f.store_grant(&record))
        .map_err(|e| e.to_string())?;
    let back = ledger
        .fence("fixture-load", |f| f.load_grant(id))
        .map_err(|e| e.to_string())?;
    if back.as_ref() != Some(&record) {
        return Err(format!("read back {back:?}"));
    }
    let path = ledger
        .record_path(RecordKind::Grant, &id.to_string())
        .map_err(|e| e.to_string())?;
    let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let keys = [
        "\"schemaVersion\":1,\"id\":",
        "\"extended\":true",
        "\"observed_mem_peak_mib\":null",
        "\"cgroup_path\":null",
    ];
    if let Some(missing) = keys.iter().find(|k| !text.contains(**k)) {
        return Err(format!("the stored record lacks {missing}: {text}"));
    }
    Ok(())
}

/// A record breaking its own invariants is refused before any byte is
/// written.
fn store_refuses(root: &str) -> Result<(), String> {
    let ledger = locate_shape(root, "nested").map_err(|e| e.to_string())?;
    let id = ledger.mint().map_err(|e| e.to_string())?;
    let mut record = sample_grant(id);
    record.extended = true; // deadline not moved: inconsistent
    let refused = ledger.fence("fixture-store", |f| f.store_grant(&record));
    match refused {
        Err(e) if e.code() == "ledger-record-invalid" => {}
        other => return Err(format!("an inconsistent grant stored as {other:?}")),
    }
    let path = ledger
        .record_path(RecordKind::Grant, &id.to_string())
        .map_err(|e| e.to_string())?;
    if path.exists() {
        return Err("the refused record reached the ledger".to_string());
    }
    Ok(())
}

fn store_load_ticket(root: &str) -> Result<(), String> {
    let ledger = locate_shape(root, "nested").map_err(|e| e.to_string())?;
    let record = TicketRecord {
        id: 3,
        label: "fixture".to_string(),
        purpose: "queue".to_string(),
        class: webprobe_lease::Class::Full,
        reservation_mem_mib: 768,
        reservation_millicores: 1000,
        max_duration_ms: 600_000,
        wait_timeout_ms: 0,
        created_at_ms: 1,
    };
    ledger
        .fence("fixture-store", |f| f.store_ticket(&record))
        .map_err(|e| e.to_string())?;
    let back = ledger
        .fence("fixture-load", |f| f.load_ticket(3))
        .map_err(|e| e.to_string())?;
    if back.as_ref() != Some(&record) {
        return Err(format!("read back {back:?}"));
    }
    Ok(())
}
