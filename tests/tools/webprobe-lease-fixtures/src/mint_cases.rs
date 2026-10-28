//! The id minter: monotonic across real processes, appended to
//! `issued-ids` under the fence, and guarded by `id-reuse`; and the
//! ledger-free mint, which touches no ledger at all.

use std::fs;
use std::process::{Child, Command, Stdio};

use webprobe_lease::{FENCESTATS_ENV, ISSUED_IDS, Ledger, RecordKind, Ulid};

use crate::{Report, Scratch, child, locate_shape};

/// Ledger-free mints taken in one process for the distinctness case.
const FRESH_MINTS: usize = 10_000;

/// Concurrent minting processes and ids each.
const MINTERS: usize = 4;
const PER_MINTER: usize = 50;

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    let base = scratch.dir.join("mint");
    fs::create_dir_all(&base).expect("the mint scratch directory");
    let root = |name: &str| base.join(name).to_str().unwrap_or_default().to_string();
    report.check("mint-text-roundtrip", text_roundtrip());
    report.check("mint-text-refuses-noncanonical", text_refuses());
    report.check(
        "mint-monotonic-across-processes",
        across_processes(&root("procs")),
    );
    report.check("mint-same-millisecond", same_millisecond(&root("same-ms")));
    report.check("mint-clock-backwards", clock_backwards(&root("backwards")));
    report.check("mint-exhausted-refused", exhausted(&root("exhausted")));
    report.check("mint-under-fence", under_fence(&root("fenced"), &base));
    report.check("mint-refuses-reused-log", reused_log(&root("reused")));
    report.check("mint-refuses-truncated-log", truncated_log(&root("cut")));
    report.check("fresh-canonical", fresh_canonical());
    report.check("fresh-within-call-window", fresh_window());
    report.check("fresh-distinct", fresh_distinct());
    report.check("fresh-touches-no-ledger", fresh_no_ledger(&base));
    report.check("claim-once", claim_once(&root("claim")));
    report.check("claim-unissued-refused", claim_unissued(&root("unissued")));
    report.check(
        "claim-over-grant-record-refused",
        claim_over_record(&root("over-record")),
    );
}

fn ledger(root: &str) -> Result<Ledger, String> {
    locate_shape(root, "nested").map_err(|e| e.to_string())
}

fn log_text(ledger: &Ledger) -> Result<String, String> {
    let path = ledger.root().join(ISSUED_IDS);
    fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The canonical text of known values, both ways.
fn text_roundtrip() -> Result<(), String> {
    let cases: [(u64, [u8; 10], &str); 3] = [
        (0, [0; 10], "00000000000000000000000000"),
        ((1 << 48) - 1, [0xff; 10], "7ZZZZZZZZZZZZZZZZZZZZZZZZZ"),
        (1_469_918_176_385, [0; 10], "01ARYZ6S410000000000000000"),
    ];
    for (ms, entropy, text) in cases {
        let id = Ulid::from_parts(ms, entropy).ok_or("a valid timestamp was refused")?;
        if id.to_string() != text {
            return Err(format!("{ms} rendered {id}, expected {text}"));
        }
        let back: Ulid = text.parse()?;
        if back != id || back.unix_ms() != ms {
            return Err(format!("{text} parsed to {back:?}"));
        }
    }
    if Ulid::from_parts(1 << 48, [0; 10]).is_some() {
        return Err("a 49-bit timestamp was accepted".to_string());
    }
    Ok(())
}

fn text_refuses() -> Result<(), String> {
    for text in [
        "01arYZ6S410000000000000000",
        "01ARYZ6S41000000000000000",
        "01ARYZ6S4100000000000000000",
        "01ARYZ6S41I000000000000000",
        "01ARYZ6S41U000000000000000",
        "80000000000000000000000000",
    ] {
        if text.parse::<Ulid>().is_ok() {
            return Err(format!("{text:?} parsed"));
        }
    }
    Ok(())
}

fn spawn_minter(root: &str, count: usize) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Command::new(exe)
        .args(["__mint", root, &count.to_string()])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())
}

/// Several processes mint at once: every id is unique, the log lists
/// them strictly ascending, and each process saw its own ids ascend.
fn across_processes(root: &str) -> Result<(), String> {
    let ledger = ledger(root)?;
    let minters: Vec<Child> = (0..MINTERS)
        .map(|_| spawn_minter(root, PER_MINTER))
        .collect::<Result<_, _>>()?;
    let mut all = Vec::new();
    for minter in minters {
        let out = minter.wait_with_output().map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() || text.contains("err ") {
            return Err(format!(
                "a minter failed: {} {}",
                text.trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let ids: Vec<Ulid> = text
            .lines()
            .map(|l| l.trim().parse::<Ulid>())
            .collect::<Result<_, _>>()?;
        if ids.len() != PER_MINTER {
            return Err(format!("a minter printed {} ids", ids.len()));
        }
        if ids.windows(2).any(|w| w[0] >= w[1]) {
            return Err("one process's ids did not ascend".to_string());
        }
        all.extend(ids);
    }
    let issued = ledger
        .fence("fixture-read", |f| f.issued())
        .map_err(|e| e.to_string())?;
    if issued.issued.len() != MINTERS * PER_MINTER {
        return Err(format!(
            "the log holds {} ids, expected {}",
            issued.issued.len(),
            MINTERS * PER_MINTER
        ));
    }
    if issued.issued.windows(2).any(|w| w[0] >= w[1]) {
        return Err("the log is not strictly ascending".to_string());
    }
    all.sort();
    if all != issued.issued {
        return Err("the printed ids and the logged ids differ".to_string());
    }
    println!(
        "  minted {} ids across {MINTERS} processes, {} distinct timestamps",
        all.len(),
        {
            let mut ms: Vec<u64> = all.iter().map(|id| id.unix_ms()).collect();
            ms.dedup();
            ms.len()
        }
    );
    Ok(())
}

/// Within one millisecond, whatever the entropy, each id is the
/// successor of the last.
fn same_millisecond(root: &str) -> Result<(), String> {
    let ledger = ledger(root)?;
    let now = 1_792_700_000_000;
    let ids = ledger
        .fence("fixture-mint", |f| {
            let a = f.mint_at(now, [0x80; 10])?;
            let b = f.mint_at(now, [0x00; 10])?;
            let c = f.mint_at(now, [0x80; 10])?;
            Ok([a, b, c])
        })
        .map_err(|e| e.to_string())?;
    let [a, b, c] = ids;
    if b.to_u128() != a.to_u128() + 1 || c.to_u128() != b.to_u128() + 1 {
        return Err(format!("{a} {b} {c} are not successive"));
    }
    if a.unix_ms() != now || c.unix_ms() != now {
        return Err("a successor borrowed another millisecond".to_string());
    }
    Ok(())
}

/// A clock that steps back never yields an id at or below the last.
fn clock_backwards(root: &str) -> Result<(), String> {
    let ledger = ledger(root)?;
    let (late, early) = ledger
        .fence("fixture-mint", |f| {
            let late = f.mint_at(1_792_700_000_000, [7; 10])?;
            let early = f.mint_at(1_792_600_000_000, [9; 10])?;
            Ok((late, early))
        })
        .map_err(|e| e.to_string())?;
    if early <= late {
        return Err(format!("{early} is not above {late}"));
    }
    Ok(())
}

/// Past the last id of a millisecond nothing is minted and nothing is
/// logged.
fn exhausted(root: &str) -> Result<(), String> {
    let ledger = ledger(root)?;
    let now = 1_792_700_000_000;
    let result = ledger.fence("fixture-mint", |f| {
        f.mint_at(now, [0xff; 10])?;
        f.mint_at(now, [0; 10])
    });
    match result {
        Err(e) if e.code() == "ledger-id-exhausted" => {}
        other => return Err(format!("minting past the range gave {other:?}")),
    }
    let lines = log_text(&ledger)?.lines().count();
    if lines != 1 {
        return Err(format!("the log holds {lines} lines after the refusal"));
    }
    Ok(())
}

/// `mint()` takes the fence: its timing line names it, and a held fence
/// keeps it from logging anything.
fn under_fence(root: &str, base: &std::path::Path) -> Result<(), String> {
    let ledger = ledger(root)?;
    let stats = base.join("mint-fencestats");
    let out = child(
        &["__mint", root, "2"],
        &[(FENCESTATS_ENV, stats.to_str().unwrap_or_default())],
        None,
    );
    if !out.status.success() {
        return Err(format!("the minter exited {}", out.status));
    }
    let lines = fs::read_to_string(&stats).map_err(|e| format!("{}: {e}", stats.display()))?;
    let minted = lines.lines().filter(|l| l.ends_with("\tmint")).count();
    if minted != 2 {
        return Err(format!("{minted} fenced mint lines: {lines:?}"));
    }
    for line in lines.lines() {
        println!("  fencestats {line}");
    }
    let before = log_text(&ledger)?;
    let holder = crate::liveness_cases::spawn_fence_body(root)?;
    let blocked = ledger.fence_within("fixture-mint", std::time::Duration::from_millis(50), |f| {
        f.mint_at(1_792_700_000_000, [1; 10])
    });
    crate::liveness_cases::release_child(holder)?;
    match blocked {
        Err(e) if e.code() == "ledger-fence-timeout" => {}
        other => return Err(format!("a mint under a held fence gave {other:?}")),
    }
    if log_text(&ledger)? != before {
        return Err("a blocked mint changed the log".to_string());
    }
    Ok(())
}

/// A log that already lists an id twice refuses every mint with
/// `id-reuse` and is left as found.
fn reused_log(root: &str) -> Result<(), String> {
    let ledger = ledger(root)?;
    let line = "{\"schemaVersion\":1,\"event\":\"issue\",\"id\":\"01JAZ3X8Y4ZK7Q2M9V5N6P8R0T\",\"at_ms\":1}\n";
    let path = ledger.root().join(ISSUED_IDS);
    let planted = format!("{line}{line}");
    fs::write(&path, &planted).map_err(|e| e.to_string())?;
    match ledger.mint() {
        Err(e) if e.code() == "id-reuse" => {}
        other => return Err(format!("minting over a reused log gave {other:?}")),
    }
    if log_text(&ledger)? != planted {
        return Err("the refused log was rewritten".to_string());
    }
    Ok(())
}

fn truncated_log(root: &str) -> Result<(), String> {
    let ledger = ledger(root)?;
    let path = ledger.root().join(ISSUED_IDS);
    let planted = "{\"schemaVersion\":1,\"event\":\"issue\",\"id\":\"01JAZ3X8Y4";
    fs::write(&path, planted).map_err(|e| e.to_string())?;
    match ledger.mint() {
        Err(e) if e.code() == "ledger-record-truncated" => {}
        other => return Err(format!("minting over a cut log gave {other:?}")),
    }
    if log_text(&ledger)? != planted {
        return Err("the cut log was repaired".to_string());
    }
    Ok(())
}

/// A pre-minted id is claimed by exactly one grant.
fn claim_once(root: &str) -> Result<(), String> {
    let ledger = ledger(root)?;
    let id = ledger.mint().map_err(|e| e.to_string())?;
    let first = child(&["__claim", root, &id.to_string()], &[], None);
    let first = String::from_utf8_lossy(&first.stdout).trim().to_string();
    if first != "claimed" {
        return Err(format!("the first claim said {first:?}"));
    }
    let second = child(&["__claim", root, &id.to_string()], &[], None);
    let second = String::from_utf8_lossy(&second.stdout).trim().to_string();
    if !second.starts_with("err id-reuse") {
        return Err(format!("the second claim said {second:?}"));
    }
    let claims = log_text(&ledger)?
        .lines()
        .filter(|l| l.contains("\"claim\"") && l.contains(&id.to_string()))
        .count();
    if claims != 1 {
        return Err(format!("{claims} claim lines for {id}"));
    }
    Ok(())
}

fn claim_unissued(root: &str) -> Result<(), String> {
    let ledger = ledger(root)?;
    let stranger = Ulid::from_parts(1_792_700_000_000, [3; 10]).ok_or("timestamp")?;
    match ledger.claim(stranger) {
        Err(e) if e.code() == "ledger-id-not-issued" => Ok(()),
        other => Err(format!("claiming an unissued id gave {other:?}")),
    }
}

/// An id whose grant record already exists is never claimed again,
/// even when the log shows no claim.
fn claim_over_record(root: &str) -> Result<(), String> {
    let ledger = ledger(root)?;
    let id = ledger.mint().map_err(|e| e.to_string())?;
    let path = ledger
        .record_path(RecordKind::Grant, &id.to_string())
        .map_err(|e| e.to_string())?;
    fs::write(&path, b"{}\n").map_err(|e| e.to_string())?;
    match ledger.claim(id) {
        Err(e) if e.code() == "id-reuse" => Ok(()),
        other => Err(format!("claiming over a grant record gave {other:?}")),
    }
}

/// A ledger-free id is 26 canonical Crockford digits that parse back to
/// itself.
fn fresh_canonical() -> Result<(), String> {
    let id = Ulid::fresh().map_err(|e| e.to_string())?;
    let text = id.to_string();
    if text.len() != webprobe_lease::ULID_LEN
        || !text
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
    {
        return Err(format!("{text:?} is not canonical Crockford"));
    }
    if text.parse::<Ulid>()? != id {
        return Err(format!("{text} does not parse back to itself"));
    }
    Ok(())
}

/// The timestamp a ledger-free id carries lies within the call.
fn fresh_window() -> Result<(), String> {
    let before = webprobe_lease::now_ms().map_err(|e| e.to_string())?;
    let id = Ulid::fresh().map_err(|e| e.to_string())?;
    let after = webprobe_lease::now_ms().map_err(|e| e.to_string())?;
    if !(before..=after).contains(&id.unix_ms()) {
        return Err(format!(
            "{id} carries {} ms, outside [{before}, {after}]",
            id.unix_ms()
        ));
    }
    Ok(())
}

/// Many ledger-free ids in one process are pairwise distinct, most of
/// them sharing a millisecond with another.
fn fresh_distinct() -> Result<(), String> {
    let mut ids = (0..FRESH_MINTS)
        .map(|_| Ulid::fresh().map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut ms: Vec<u64> = ids.iter().map(|id| id.unix_ms()).collect();
    ms.sort_unstable();
    ms.dedup();
    ids.sort();
    ids.dedup();
    if ids.len() != FRESH_MINTS {
        return Err(format!("{} of {FRESH_MINTS} ids are distinct", ids.len()));
    }
    println!(
        "  {FRESH_MINTS} ledger-free ids, all distinct, over {} milliseconds",
        ms.len()
    );
    Ok(())
}

/// A child process mints ledger-free with `WEBPROBE_LEDGER` naming a
/// scratch root: the root is never created, and the child's working
/// directory stays empty.
fn fresh_no_ledger(base: &std::path::Path) -> Result<(), String> {
    let dir = base.join("fresh");
    let cwd = dir.join("cwd");
    fs::create_dir_all(&cwd).map_err(|e| e.to_string())?;
    let root = dir.join("ledger");
    let out = child(
        &["__fresh", "3"],
        &[("WEBPROBE_LEDGER", root.to_str().unwrap_or_default())],
        Some(&cwd),
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let ids: Vec<Ulid> = text
        .lines()
        .map(|l| l.trim().parse::<Ulid>())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("child said {text:?}: {e}"))?;
    if !out.status.success() || ids.len() != 3 {
        return Err(format!("child said {text:?}"));
    }
    if fs::symlink_metadata(&root).is_ok() {
        return Err(format!("{} was created", root.display()));
    }
    let left = fs::read_dir(&cwd).map_err(|e| e.to_string())?.count();
    if left != 0 {
        return Err(format!("{left} entries appeared in the CWD"));
    }
    Ok(())
}

/// Mints `<count>` ids through `Ulid::fresh`, one per line, or prints
/// `err <code>` and stops.
pub(crate) fn child_fresh(args: &[String]) -> std::process::ExitCode {
    let [count] = args else {
        eprintln!("__fresh <count>");
        return std::process::ExitCode::from(crate::TOOL_FAILURE);
    };
    let Ok(count) = count.parse::<usize>() else {
        eprintln!("__fresh: bad count {count:?}");
        return std::process::ExitCode::from(crate::TOOL_FAILURE);
    };
    for _ in 0..count {
        match Ulid::fresh() {
            Ok(id) => println!("{id}"),
            Err(e) => {
                println!("err {}: {e}", e.code());
                break;
            }
        }
    }
    std::process::ExitCode::SUCCESS
}
