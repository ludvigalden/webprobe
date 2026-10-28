//! Liveness across two real processes, and fence exclusion. Every
//! verdict comes from a kernel flock outcome, never timing or age.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use webprobe_lease::{Error, FENCESTATS_ENV, Ledger, Probed, Reap, RecordKind};

use crate::{Report, Scratch, child, locate_shape};

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    let base = scratch.dir.join("liveness");
    fs::create_dir_all(&base).expect("the liveness scratch directory");
    for shape in ["nested", "flat"] {
        let root = base.join(shape);
        if shape == "flat" {
            fs::create_dir_all(&root).expect("the flat root");
        }
        let root = root.to_str().unwrap_or_default().to_string();
        report.check(&format!("{shape}-live-holder"), live_holder(&root, shape));
        report.check(
            &format!("{shape}-sigkill-proves-death"),
            sigkill_proves_death(&root, shape),
        );
        report.check(
            &format!("{shape}-exit-proves-death"),
            exit_proves_death(&root, shape),
        );
        report.check(
            &format!("{shape}-ticket-no-revoked"),
            ticket_reap(&root, shape),
        );
    }
    let root = base.join("misc").to_str().unwrap_or_default().to_string();
    report.check("age-is-not-liveness", age_is_not_liveness(&root));
    report.check("lock-missing-refused", lock_missing(&root));
    report.check("reap-absent", reap_absent(&root));
    report.check("probe-api-three-valued", probe_api(&base.join("probe-api")));
    report.check("fence-excludes-other-process", fence_excludes(&root));
    report.check("fence-excludes-api-holder", fence_excludes_api(&root));
    report.check("fencestats-off-by-default", fencestats_off(&root, &base));
    report.check("fencestats-opt-in", fencestats_on(&root, &base));
}

fn ledger(root: &str, shape: &str) -> Result<Ledger, String> {
    locate_shape(root, shape).map_err(|e| e.to_string())
}

/// A second process that holds `<id>` (lock and record) until its stdin
/// closes, returned once it has printed `HELD`.
fn spawn_holder(root: &str, shape: &str, kind: &str, id: &str) -> Result<Child, String> {
    spawn_ready(&["__hold", root, shape, kind, id], "HELD", &[])
}

fn spawn_ready(args: &[&str], ready: &str, env: &[(&str, &str)]) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut command = Command::new(exe);
    command
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (key, value) in env {
        command.env(key, value);
    }
    let mut proc = command.spawn().map_err(|e| e.to_string())?;
    let stdout = proc.stdout.take().ok_or("no child stdout")?;
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    if line.trim() != ready {
        let _ = proc.kill();
        let _ = proc.wait();
        return Err(format!("child said {line:?}, expected {ready}"));
    }
    Ok(proc)
}

/// A second process inside the API's own fence closure, returned once
/// it is in.
pub(crate) fn spawn_fence_body(root: &str) -> Result<Child, String> {
    spawn_ready(&["__fence-body", root], "IN-FENCE", &[])
}

/// Closes a ready child's stdin and requires a clean exit.
pub(crate) fn release_child(proc: Child) -> Result<(), String> {
    release(proc)
}

fn release(mut proc: Child) -> Result<(), String> {
    drop(proc.stdin.take());
    let status = proc.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("holder exited {status}"));
    }
    Ok(())
}

fn sigkill(mut proc: Child) -> Result<(), String> {
    let pid = proc.id() as libc::pid_t;
    // SAFETY: the pid is our own unreaped child.
    if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let status = proc.wait().map_err(|e| e.to_string())?;
    use std::os::unix::process::ExitStatusExt;
    if status.signal() != Some(libc::SIGKILL) {
        return Err(format!("holder ended {status}, not by SIGKILL"));
    }
    Ok(())
}

fn reap(ledger: &Ledger, kind: RecordKind, id: &str) -> Result<Reap, String> {
    ledger
        .fence("fixture-reap", |f| f.reap(kind, id))
        .map_err(|e| e.to_string())
}

fn live_holder(root: &str, shape: &str) -> Result<(), String> {
    let ledger = ledger(root, shape)?;
    let holder = spawn_holder(root, shape, "grant", "live1")?;
    let outcome = reap(&ledger, RecordKind::Grant, "live1");
    let busy = ledger.fence("fixture-hold", |f| {
        f.hold(RecordKind::Grant, "live1").map(drop)
    });
    let record = ledger
        .record_path(RecordKind::Grant, "live1")
        .map_err(|e| e.to_string())?;
    let present = record.exists();
    release(holder)?;
    match outcome? {
        Reap::Live => {}
        other => return Err(format!("a live holder reaped as {other:?}")),
    }
    match busy {
        Err(Error::LockBusy { .. }) => {}
        other => return Err(format!("a second hold of a live lock gave {other:?}")),
    }
    if !present {
        return Err("a live holder's record was touched".to_string());
    }
    Ok(())
}

fn assert_reaped(ledger: &Ledger, id: &str, outcome: Reap, revoked: bool) -> Result<(), String> {
    let Reap::Reaped {
        lock,
        revoked: was_revoked,
    } = outcome
    else {
        return Err(format!("a dead holder reaped as {outcome:?}"));
    };
    let kind = if revoked {
        RecordKind::Grant
    } else {
        RecordKind::Ticket
    };
    let record = ledger.record_path(kind, id).map_err(|e| e.to_string())?;
    let lock_path = ledger.lock_path(kind, id).map_err(|e| e.to_string())?;
    if record.exists() {
        return Err("the dead holder's record survived".to_string());
    }
    if !lock_path.exists() {
        return Err("the lock file was unlinked".to_string());
    }
    if lock.path() != lock_path {
        return Err(format!("the prober holds {}", lock.path().display()));
    }
    if was_revoked != revoked {
        return Err(format!("revoked={was_revoked}, expected {revoked}"));
    }
    if revoked {
        let marker = ledger.revoked_path(id).map_err(|e| e.to_string())?;
        let text = fs::read_to_string(&marker).map_err(|e| format!("{}: {e}", marker.display()))?;
        if !text.contains("\"dead-holder\"") {
            return Err(format!("marker {text:?}"));
        }
    }
    // The prober keeps the lock: a new holder cannot take it until the
    // prober lets go.
    let busy = ledger.fence("fixture-hold", |f| f.hold(kind, id).map(drop));
    if !matches!(busy, Err(Error::LockBusy { .. })) {
        return Err(format!("the reaped lock was not kept: {busy:?}"));
    }
    drop(lock);
    ledger
        .fence("fixture-hold", |f| f.hold(kind, id).map(drop))
        .map_err(|e| format!("after the prober released: {e}"))
}

fn sigkill_proves_death(root: &str, shape: &str) -> Result<(), String> {
    let ledger = ledger(root, shape)?;
    let holder = spawn_holder(root, shape, "grant", "kill1")?;
    sigkill(holder)?;
    let outcome = reap(&ledger, RecordKind::Grant, "kill1")?;
    assert_reaped(&ledger, "kill1", outcome, true)
}

fn exit_proves_death(root: &str, shape: &str) -> Result<(), String> {
    let ledger = ledger(root, shape)?;
    let holder = spawn_holder(root, shape, "grant", "exit1")?;
    release(holder)?;
    let outcome = reap(&ledger, RecordKind::Grant, "exit1")?;
    assert_reaped(&ledger, "exit1", outcome, true)
}

fn ticket_reap(root: &str, shape: &str) -> Result<(), String> {
    let ledger = ledger(root, shape)?;
    let holder = spawn_holder(root, shape, "ticket", "t1")?;
    sigkill(holder)?;
    let outcome = reap(&ledger, RecordKind::Ticket, "t1")?;
    assert_reaped(&ledger, "t1", outcome, false)?;
    // No grant marker is ever written for a ticket.
    let marker = ledger.revoked_path("t1").map_err(|e| e.to_string())?;
    if marker.exists() {
        return Err("a ticket reap wrote a revoked marker".to_string());
    }
    Ok(())
}

fn set_mtime(path: &Path, secs: i64) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let mut c = path.as_os_str().as_bytes().to_vec();
    c.push(0);
    let times = [
        libc::timeval {
            tv_sec: secs as libc::time_t,
            tv_usec: 0,
        },
        libc::timeval {
            tv_sec: secs as libc::time_t,
            tv_usec: 0,
        },
    ];
    // SAFETY: `c` is NUL-terminated and `times` holds two timevals.
    if unsafe { libc::utimes(c.as_ptr().cast(), times.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

/// An ancient live record stays live; a brand-new dead one is reaped.
fn age_is_not_liveness(root: &str) -> Result<(), String> {
    let ledger = ledger(root, "nested")?;
    let old = spawn_holder(root, "nested", "grant", "ancient")?;
    for path in [
        ledger.record_path(RecordKind::Grant, "ancient"),
        ledger.lock_path(RecordKind::Grant, "ancient"),
    ] {
        set_mtime(&path.map_err(|e| e.to_string())?, 1)?;
    }
    let outcome = reap(&ledger, RecordKind::Grant, "ancient");
    release(old)?;
    if !matches!(outcome?, Reap::Live) {
        return Err("an old record with a live holder was reaped".to_string());
    }
    let fresh = spawn_holder(root, "nested", "grant", "fresh")?;
    sigkill(fresh)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs() as i64;
    for path in [
        ledger.record_path(RecordKind::Grant, "fresh"),
        ledger.lock_path(RecordKind::Grant, "fresh"),
    ] {
        set_mtime(&path.map_err(|e| e.to_string())?, now + 3600)?;
    }
    let outcome = reap(&ledger, RecordKind::Grant, "fresh")?;
    assert_reaped(&ledger, "fresh", outcome, true)
}

fn lock_missing(root: &str) -> Result<(), String> {
    let ledger = ledger(root, "nested")?;
    ledger
        .fence("fixture-orphan", |f| {
            f.write_record(RecordKind::Grant, "orphan", b"{}\n")
        })
        .map_err(|e| e.to_string())?;
    let outcome = ledger.fence("fixture-reap", |f| f.reap(RecordKind::Grant, "orphan"));
    if !matches!(outcome, Err(Error::LockMissing { .. })) {
        return Err(format!("a record without a lock gave {outcome:?}"));
    }
    let record = ledger
        .record_path(RecordKind::Grant, "orphan")
        .map_err(|e| e.to_string())?;
    if !record.exists() {
        return Err("an unprovable record was deleted".to_string());
    }
    let marker = ledger.revoked_path("orphan").map_err(|e| e.to_string())?;
    if marker.exists() {
        return Err("an unprovable record was marked revoked".to_string());
    }
    Ok(())
}

fn reap_absent(root: &str) -> Result<(), String> {
    let ledger = ledger(root, "nested")?;
    match reap(&ledger, RecordKind::Grant, "never")? {
        Reap::Absent => {}
        other => return Err(format!("an absent record reaped as {other:?}")),
    }
    let lock = ledger
        .lock_path(RecordKind::Grant, "never")
        .map_err(|e| e.to_string())?;
    if lock.exists() {
        return Err("probing an absent record created a lock".to_string());
    }
    Ok(())
}

/// While another process holds the fence, a bounded fenced operation
/// refuses without running its body; once released, it runs.
fn fence_excludes(root: &str) -> Result<(), String> {
    let ledger = ledger(root, "nested")?;
    let holder = spawn_ready(&["__fence-hold", root], "FENCED", &[])?;
    let mut ran = false;
    let blocked = ledger.fence_within("fixture-blocked", Duration::from_millis(50), |_| {
        ran = true;
        Ok(())
    });
    release(holder)?;
    match blocked {
        Err(Error::FenceTimeout {
            label: "fixture-blocked",
            ..
        }) => {}
        other => return Err(format!("a held fence gave {other:?}")),
    }
    if ran {
        return Err("the body ran without the fence".to_string());
    }
    ledger
        .fence_within("fixture-free", Duration::from_millis(50), |_| Ok(()))
        .map_err(|e| format!("a released fence: {e}"))
}

/// The same exclusion when the other holder is inside the API's own
/// closure, not a bare flock.
fn fence_excludes_api(root: &str) -> Result<(), String> {
    let holder = spawn_ready(&["__fence-body", root], "IN-FENCE", &[])?;
    let out = child(&["__fence-op", root, "nested", "50"], &[], None);
    release(holder)?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !stdout.starts_with("err ledger-fence-timeout") {
        return Err(format!("a fence-op under a held API fence said {stdout:?}"));
    }
    let out = child(&["__fence-op", root, "nested", "50"], &[], None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    if stdout.trim() != "FENCED-OP" {
        return Err(format!("a fence-op after release said {stdout:?}"));
    }
    Ok(())
}

/// Without the variable (and with it empty) a fenced operation writes
/// nothing outside the ledger: the child's whole writable world (HOME,
/// TMPDIR, CWD) stays empty and the ledger gains no file.
fn fencestats_off(root: &str, base: &Path) -> Result<(), String> {
    let world = base.join("fencestats-off");
    fs::create_dir_all(&world).map_err(|e| e.to_string())?;
    let world_str = world.to_str().unwrap_or_default();
    let before = entries(Path::new(root))?;
    for env in [
        vec![("HOME", world_str), ("TMPDIR", world_str)],
        vec![
            ("HOME", world_str),
            ("TMPDIR", world_str),
            (FENCESTATS_ENV, ""),
        ],
    ] {
        let out = child(&["__fence-op", root, "nested", "1000"], &env, Some(&world));
        if String::from_utf8_lossy(&out.stdout).trim() != "FENCED-OP" {
            return Err("the fence op failed".to_string());
        }
    }
    if !entries(&world)?.is_empty() {
        return Err("fence stats were written without opting in".to_string());
    }
    if entries(Path::new(root))? != before {
        return Err("the ledger gained a file without opting in".to_string());
    }
    Ok(())
}

fn entries(dir: &Path) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    Ok(names)
}

fn fencestats_on(root: &str, base: &Path) -> Result<(), String> {
    let stats = base.join("fencestats.tsv");
    let stats_str = stats.to_str().unwrap_or_default();
    for _ in 0..3 {
        let out = child(
            &["__fence-op", root, "nested", "1000"],
            &[(FENCESTATS_ENV, stats_str)],
            None,
        );
        if String::from_utf8_lossy(&out.stdout).trim() != "FENCED-OP" {
            return Err("the fence op failed".to_string());
        }
    }
    let text = fs::read_to_string(&stats).map_err(|e| e.to_string())?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != 3 {
        return Err(format!("{} stats lines, expected 3", lines.len()));
    }
    for line in &lines {
        let fields: Vec<&str> = line.split('\t').collect();
        let numeric = fields.len() == 4 && fields[..3].iter().all(|f| f.parse::<u128>().is_ok());
        if !numeric || fields[3] != "fixture-op" {
            return Err(format!("malformed stats line {line:?}"));
        }
        println!("  fencestats {line}");
    }
    let _ = std::io::stdout().flush();
    Ok(())
}

/// The read-only probe: a held lock is live, a free one dead, and
/// anything it cannot prove, an I/O error above all, is unknown and
/// never free. It reaps, writes and creates nothing.
fn probe_api(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::symlink;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let root = dir.to_str().unwrap_or_default().to_string();
    let ledger = ledger(&root, "nested")?;
    let kind = RecordKind::Grant;
    let holder = spawn_holder(&root, "nested", "grant", "alive")?;
    ledger
        .fence("fixture-free", |f| f.hold(kind, "gone").map(drop))
        .map_err(|e| e.to_string())?;
    let lock = |id: &str| ledger.lock_path(kind, id).map_err(|e| e.to_string());
    let target = dir.join("elsewhere.lock");
    fs::write(&target, b"").map_err(|e| e.to_string())?;
    // O_NOFOLLOW makes opening a symlinked lock fail with ELOOP: a real
    // I/O error on the probe path.
    symlink(&target, lock("looped")?).map_err(|e| e.to_string())?;
    let ids = ["alive", "gone", "never", "looped", "../escape"];
    let got = ledger.probe(kind, &ids);
    let alive_record = ledger
        .record_path(kind, "alive")
        .map_err(|e| e.to_string())?
        .exists();
    release(holder)?;
    let spelled: Vec<&str> = got.iter().map(Probed::spelling).collect();
    let want = ["live", "dead", "unknown", "unknown", "unknown"];
    if spelled != want {
        return Err(format!("probed {ids:?} as {spelled:?}, want {want:?}"));
    }
    let free: Vec<bool> = got.iter().map(Probed::is_free).collect();
    if free != [false, true, false, false, false] {
        return Err(format!("free {free:?}: only dead may be free"));
    }
    match &got[3] {
        Probed::Unknown { why }
            if why.contains("symbolic links") || why.contains("os error 40") =>
        {
            println!("  probe: looped lock unknown: {why}");
        }
        other => return Err(format!("the ELOOP probe gave {other:?}")),
    }
    if lock("never")?.exists() {
        return Err("probing created a lock file".to_string());
    }
    if !alive_record {
        return Err("probing touched a live holder's record".to_string());
    }
    if ledger
        .revoked_path("gone")
        .map_err(|e| e.to_string())?
        .exists()
    {
        return Err("probing reaped a free lock".to_string());
    }
    Ok(())
}
