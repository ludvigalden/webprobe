//! Release on every way out of a held grant, through the binary's own
//! process boundary, and the reclaim of a dead holder. Each holder is a
//! child process with a scope and a stand-in child in it.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use webprobe_lease::{Class, LearnKey, Ledger, Request, Source, TERM_GRACE_MS, now_ms};
use webprobe_report::Exit;

use crate::cgroup_cases::{granted_at, host_live, launched, ledger_at, populated};
use crate::{Report, Scratch, TOOL_FAILURE};

/// How long a holder may take to report its grant.
const READY_LIMIT: Duration = Duration::from_secs(30);
/// How long a holder may take to exit once told to.
const EXIT_LIMIT: Duration = Duration::from_secs(30);
/// How long an orphaned stand-in may take to be reaped once its scope
/// is killed.
const GONE_LIMIT: Duration = Duration::from_secs(5);
/// How long the sampling holder keeps its grant: past two rounds.
const SAMPLE_HOLD_MS: u64 = 2_500;
/// A fenced release whose hold reaches this did its grace inside the
/// fence.
const RELEASE_HELD_LIMIT_MS: u64 = 500;
/// The nightly lightpanda, always by its absolute path: an older build
/// shadows it on PATH.
const LIGHTPANDA: &str = "/mnt/devbox/bin/lightpanda";
/// How long `lightpanda serve` may take to accept a connection.
const SERVE_LIMIT: Duration = Duration::from_secs(10);

/// A digest that is only a learned-peaks key: nothing folds into it,
/// since no holder here executes a document.
const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    if let Err(why) = host_live() {
        report.elide("release-live", &why);
        return;
    }
    let dir = scratch.dir.join("release");
    let mut scopes = Vec::new();
    report.check(
        "release-normal-exit",
        normal_exit(&dir.join("normal"), &mut scopes),
    );
    report.check(
        "release-panic-holding",
        panic(&dir.join("panic"), &mut scopes),
    );
    report.check(
        "release-signal-grace",
        signal_grace(&dir.join("grace"), &mut scopes),
    );
    report.check(
        "release-sampler-cadence",
        sampler_cadence(&dir.join("cadence"), &mut scopes),
    );
    report.check(
        "release-sampler-revoked",
        sampler_revoked(&dir.join("revoked"), &mut scopes),
    );
    report.check(
        "kill-reclaim-standin",
        kill_reclaim(&dir.join("reclaim"), &mut scopes),
    );
    match lightpanda() {
        Ok(()) => report.check(
            "kill-reclaim-lightpanda",
            kill_reclaim_lightpanda(&dir.join("reclaim-lightpanda"), &mut scopes),
        ),
        Err(why) => report.elide("kill-reclaim-lightpanda", &why),
    }
    match chromium_installed() {
        Ok(()) => {
            report.check(
                "kill-reclaim-chromium",
                kill_reclaim_chromium(&dir.join("reclaim-chromium"), &mut scopes),
            );
            report.check(
                "release-chromium-normal-exit",
                release_chromium(&dir.join("release-chromium"), &mut scopes),
            );
        }
        Err(Absent(why)) => {
            report.elide("kill-reclaim-chromium", &why);
            report.elide("release-chromium-normal-exit", &why);
        }
    }
    report.check("release-cleanup", cleanup(&scopes));
}

/// What a holder child reported once its grant and stand-in stood.
struct Ready {
    id: String,
    standin: i32,
    scope: PathBuf,
}

/// A holder child with its stdin held open and its stdout read line by
/// line.
struct Holder {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: BufReader<std::process::ChildStdout>,
}

impl Holder {
    fn spawn(args: &[&str], fencestats: Option<&Path>) -> Result<Self, String> {
        Self::spawn_env(args, fencestats, &[])
    }

    /// As [`Holder::spawn`], with extra environment pairs: a child mode
    /// that resolves the managed install needs the browsers root.
    fn spawn_env(
        args: &[&str],
        fencestats: Option<&Path>,
        env: &[(&str, String)],
    ) -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut command = Command::new(exe);
        command
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in env {
            command.env(key, value);
        }
        if let Some(path) = fencestats {
            command.env(webprobe_lease::FENCESTATS_ENV, path);
        }
        let mut child = command.spawn().map_err(|e| format!("{args:?}: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or("no holder stdout")?;
        Ok(Self {
            child,
            stdin,
            lines: BufReader::new(stdout),
        })
    }

    /// The holder's `READY <id> <stand-in pid> <scope dir>` line. Any
    /// other line before it is printed; an early end fails the case.
    fn ready(&mut self, scopes: &mut Vec<PathBuf>) -> Result<Ready, String> {
        let until = Instant::now() + READY_LIMIT;
        loop {
            let mut line = String::new();
            let read = self.lines.read_line(&mut line).map_err(|e| e.to_string())?;
            if read == 0 {
                let _ = self.child.kill();
                let out = self.finish()?;
                return Err(format!("the holder ended before READY: {out}"));
            }
            let words: Vec<&str> = line.split_whitespace().collect();
            if let ["READY", id, pid, scope] = words[..] {
                let scope = PathBuf::from(scope);
                scopes.push(scope.clone());
                return Ok(Ready {
                    id: (*id).to_string(),
                    standin: pid.parse().map_err(|_| format!("bad pid {pid}"))?,
                    scope,
                });
            }
            println!("  holder: {}", line.trim_end());
            if Instant::now() > until {
                return Err("no READY in time".to_string());
            }
        }
    }

    fn tell(&mut self, line: &str) -> Result<(), String> {
        let stdin = self.stdin.as_mut().ok_or("the holder's stdin is closed")?;
        stdin
            .write_all(format!("{line}\n").as_bytes())
            .and_then(|()| stdin.flush())
            .map_err(|e| e.to_string())
    }

    /// Wait for the exit, then describe it: `exit <code>` and stderr.
    fn finish(&mut self) -> Result<String, String> {
        drop(self.stdin.take());
        let status = wait_bounded(&mut self.child, EXIT_LIMIT)?;
        let mut rest = String::new();
        let _ = self.lines.read_to_string(&mut rest);
        let mut err = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            let _ = stderr.read_to_string(&mut err);
        }
        Ok(format!(
            "exit {} stderr {:?}",
            status
                .code()
                .map_or("signal".to_string(), |c| c.to_string()),
            err.trim()
        ))
    }
}

fn wait_bounded(child: &mut Child, limit: Duration) -> Result<std::process::ExitStatus, String> {
    let until = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok(status);
        }
        if Instant::now() > until {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("the holder did not exit within {limit:?}"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether `pid` names no live process: gone, or a zombie.
fn gone(pid: i32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit(')')
            .next()
            .unwrap_or("")
            .trim_start()
            .starts_with('Z'),
    }
}

fn gone_within(pid: i32) -> bool {
    let until = Instant::now() + GONE_LIMIT;
    while !gone(pid) {
        if Instant::now() > until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// The ledger after a released grant: no record, the lock kept, no
/// revocation marker, the scope removed and the stand-in dead.
fn released(ledger: &Path, ready: &Ready, revoked_ok: bool) -> Result<(), String> {
    let grants = ledger.join("grants");
    let mut problems = Vec::new();
    if grants.join(format!("{}.json", ready.id)).exists() {
        problems.push("the grant record outlived the holder".to_string());
    }
    if !grants.join(format!("{}.lock", ready.id)).exists() {
        problems.push("the grant lock file is gone".to_string());
    }
    if !revoked_ok && grants.join(format!("{}.revoked", ready.id)).exists() {
        problems.push("the grant was revoked".to_string());
    }
    if ready.scope.exists() {
        problems.push(format!(
            "scope {} outlived the holder",
            ready.scope.display()
        ));
    }
    if !gone_within(ready.standin) {
        problems.push(format!("stand-in {} outlived the holder", ready.standin));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

fn expect_exit(out: &str, code: u8, needle: Option<&str>) -> Result<(), String> {
    if !out.starts_with(&format!("exit {code} ")) {
        return Err(format!("{out}, want exit {code}"));
    }
    if let Some(needle) = needle
        && !out.contains(needle)
    {
        return Err(format!("{out}, lacks {needle:?}"));
    }
    Ok(())
}

/// A body that returns 0 with the grant still held exits 0, and
/// the boundary's release ends the stand-in and deletes the record.
fn normal_exit(dir: &Path, scopes: &mut Vec<PathBuf>) -> Result<(), String> {
    let tree = dir.to_string_lossy().into_owned();
    let mut holder = Holder::spawn(&["__guarded", &tree, "normal"], None)?;
    let ready = holder.ready(scopes)?;
    let out = holder.finish()?;
    expect_exit(&out, Exit::Pass.code(), None)?;
    released(&dir.join("ledger"), &ready, false)?;
    println!("  normal: {out}; record gone, lock kept, scope and stand-in gone");
    Ok(())
}

/// A panic with a grant held: exit 4 at the panic boundary, the grant
/// released through the same function a signal uses.
fn panic(dir: &Path, scopes: &mut Vec<PathBuf>) -> Result<(), String> {
    let tree = dir.to_string_lossy().into_owned();
    let mut holder = Holder::spawn(&["__guarded", &tree, "panic"], None)?;
    let ready = holder.ready(scopes)?;
    let out = holder.finish()?;
    expect_exit(&out, Exit::Infra.code(), Some("internal panic at"))?;
    released(&dir.join("ledger"), &ready, false)?;
    println!("  panic: {out}; record gone, lock kept, scope and stand-in gone");
    Ok(())
}

/// SIGINT while the stand-in ignores SIGTERM and the run path keeps
/// taking the run lock: exit 130 after the kill grace, never blocked
/// by it, with a short fenced release, so the grace ran unfenced.
fn signal_grace(dir: &Path, scopes: &mut Vec<PathBuf>) -> Result<(), String> {
    let tree = dir.to_string_lossy().into_owned();
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let stats = dir.join("fencestats");
    let mut holder = Holder::spawn(&["__guarded", &tree, "park"], Some(&stats))?;
    let ready = holder.ready(scopes)?;
    let pid = holder.child.id() as libc::pid_t;
    // The signal lands while the run path is taking the run lock round
    // after round, never before it has started.
    let until = Instant::now() + READY_LIMIT;
    while hold_rounds(&stats) < CONTENDING_ROUNDS {
        if Instant::now() > until {
            let _ = holder.child.kill();
            let _ = holder.finish();
            return Err("the holder never took the run lock".to_string());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let before = hold_rounds(&stats);
    let sent = Instant::now();
    // SAFETY: kill only reads its arguments; the pid is our own child.
    if unsafe { libc::kill(pid, libc::SIGINT) } != 0 {
        return Err(format!("SIGINT: {}", std::io::Error::last_os_error()));
    }
    let out = holder.finish()?;
    let took = sent.elapsed().as_millis() as u64;
    expect_exit(&out, Exit::Sigint.code(), Some("interrupted by SIGINT"))?;
    if took < TERM_GRACE_MS {
        return Err(format!("exited {took} ms after SIGINT, inside the grace"));
    }
    // The grace, the kill settle, and fence work bounded by its timeout.
    let bound = TERM_GRACE_MS + 2_000 + webprobe_lease::TIMEOUT_MS;
    if took > bound {
        return Err(format!("exited {took} ms after SIGINT, past {bound} ms"));
    }
    released(&dir.join("ledger"), &ready, false)?;
    let text = fs::read_to_string(&stats).map_err(|e| format!("fencestats: {e}"))?;
    let held: Vec<u64> = text
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f.get(3) == Some(&"release")).then(|| f.get(2)?.parse().ok())?
        })
        .collect();
    let [release_held] = held[..] else {
        return Err(format!("{} fenced release(s), want 1", held.len()));
    };
    if release_held >= RELEASE_HELD_LIMIT_MS {
        return Err(format!("the fenced release held {release_held} ms"));
    }
    println!(
        "  grace: {out} after {took} ms; fenced release held {release_held} ms; signalled after {before} holder rounds"
    );
    Ok(())
}

/// Holder rounds a run path takes before the grace case signals it.
const CONTENDING_ROUNDS: usize = 3;

/// The holder rounds a fence-stats file has recorded so far.
fn hold_rounds(stats: &Path) -> usize {
    fs::read_to_string(stats)
        .map(|t| t.lines().filter(|l| l.ends_with("\thold")).count())
        .unwrap_or(0)
}

/// The held-grant sampler runs every second on its own: a grant held
/// past two seconds with no holder call of its own sees two rounds.
fn sampler_cadence(dir: &Path, scopes: &mut Vec<PathBuf>) -> Result<(), String> {
    let tree = dir.to_string_lossy().into_owned();
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let stats = dir.join("fencestats");
    let mut holder = Holder::spawn(&["__guarded", &tree, "sample"], Some(&stats))?;
    let ready = holder.ready(scopes)?;
    let out = holder.finish()?;
    expect_exit(&out, Exit::Pass.code(), None)?;
    released(&dir.join("ledger"), &ready, false)?;
    let text = fs::read_to_string(&stats).map_err(|e| format!("fencestats: {e}"))?;
    let rounds: Vec<u64> = text
        .lines()
        .filter(|l| l.ends_with("\thold"))
        .filter_map(|l| l.split('\t').next()?.parse().ok())
        .collect();
    if rounds.len() < 2 {
        return Err(format!(
            "{} sampler round(s) in a {SAMPLE_HOLD_MS} ms hold, want 2",
            rounds.len()
        ));
    }
    let gaps: Vec<u64> = rounds
        .windows(2)
        .map(|w| w[1].saturating_sub(w[0]))
        .collect();
    if let Some(gap) = gaps.iter().find(|g| **g < 900) {
        return Err(format!("rounds {gap} ms apart, under the 1 s cadence"));
    }
    println!(
        "  cadence: {out}; {} rounds, gaps {gaps:?} ms",
        rounds.len()
    );
    Ok(())
}

/// A grant revoked under a holder fails it: the next sampler round
/// sees the record gone and the process exits 4, never 0.
fn sampler_revoked(dir: &Path, scopes: &mut Vec<PathBuf>) -> Result<(), String> {
    let tree = dir.to_string_lossy().into_owned();
    let mut holder = Holder::spawn(&["__guarded", &tree, "revoke"], None)?;
    let ready = holder.ready(scopes)?;
    let record = dir.join("ledger/grants").join(format!("{}.json", ready.id));
    // Taken from under the holder, as a peer's reaper would.
    let taken = fs::remove_file(&record).map_err(|e| format!("{}: {e}", record.display()));
    holder.tell("go")?;
    let out = holder.finish()?;
    taken?;
    expect_exit(&out, Exit::Infra.code(), Some("lease-revoked"))?;
    released(&dir.join("ledger"), &ready, true)?;
    println!("  revoked: {out}; scope and stand-in gone");
    Ok(())
}

/// A holder SIGKILLed with a live stand-in: the next admission round
/// revokes it, kills and removes its scope and amends its `run.json`;
/// a peer grant keeps its record, scope and child.
fn kill_reclaim(dir: &Path, scopes: &mut Vec<PathBuf>) -> Result<(), String> {
    let tree = dir.to_string_lossy().into_owned();
    let run_dir = dir.join("run");
    fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
    let interim = "{\n  \"runid\": \"interim\",\n  \"exit_code\": null\n}\n";
    fs::write(run_dir.join("run.json"), interim).map_err(|e| e.to_string())?;
    let run_text = run_dir.to_string_lossy().into_owned();
    let mut victim = Holder::spawn(&["__holder", &tree, &run_text], None)?;
    let dead = victim.ready(scopes)?;
    let mut peer = Holder::spawn(&["__holder", &tree, "/nonexistent/peer"], None)?;
    let live = match peer.ready(scopes) {
        Ok(live) => live,
        Err(why) => {
            let _ = victim.child.kill();
            let _ = victim.child.wait();
            return Err(why);
        }
    };
    let result = (|| {
        victim.child.kill().map_err(|e| e.to_string())?;
        victim.child.wait().map_err(|e| e.to_string())?;
        drop(victim.stdin.take());
        if gone(dead.standin) {
            return Err("the stand-in died with its holder; nothing to reclaim".to_string());
        }
        let ledger = ledger_at(dir)?;
        let parent = ledger
            .parent_slice(&Source::host())
            .map_err(|e| e.to_string())?;
        let request = Request::new(64, 100).ok_or("a zero request")?;
        let now = now_ms().map_err(|e| e.to_string())?;
        let round = ledger
            .admit_round(&Source::host(), &parent.cpu_stat(), request, false, now)
            .map_err(|e| e.to_string())?;
        if round.reaped != 1 || round.reclaimed != 1 {
            return Err(format!(
                "reaped {} and reclaimed {}, want 1 and 1",
                round.reaped, round.reclaimed
            ));
        }
        let grants = dir.join("ledger/grants");
        if !grants.join(format!("{}.revoked", dead.id)).exists() {
            return Err("no .revoked marker".to_string());
        }
        released(&dir.join("ledger"), &dead, true)?;
        let amended = fs::read_to_string(run_dir.join("run.json")).map_err(|e| e.to_string())?;
        let value: serde_json::Value =
            serde_json::from_str(&amended).map_err(|e| format!("run.json: {e}"))?;
        let revoked = value
            .get("revoked")
            .ok_or("run.json gained no revoked object")?;
        for key in ["at_ms", "by_pid", "reason"] {
            if revoked.get(key).is_none() {
                return Err(format!("run.json revoked lacks {key}"));
            }
        }
        if value.get("runid").and_then(|v| v.as_str()) != Some("interim")
            || value.get("exit_code") != Some(&serde_json::Value::Null)
        {
            return Err("the amendment lost the run's own keys".to_string());
        }
        if !grants.join(format!("{}.json", live.id)).exists()
            || !live.scope.exists()
            || gone(live.standin)
        {
            return Err("the peer grant lost its record, scope or child".to_string());
        }
        println!(
            "  reclaim: holder killed; marker written, record deleted, scope {} removed, stand-in {} dead, run.json amended; peer {} untouched",
            dead.scope.display(),
            dead.standin,
            live.id
        );
        Ok(())
    })();
    let peer_out = peer.finish();
    result?;
    let peer_out = peer_out?;
    expect_exit(&peer_out, 0, None)?;
    released(&dir.join("ledger"), &live, false)
}

/// Whether the nightly lightpanda is present and executable here.
fn lightpanda() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    match fs::metadata(LIGHTPANDA) {
        Ok(meta) if meta.is_file() && meta.permissions().mode() & 0o111 != 0 => Ok(()),
        Ok(_) => Err(format!("{LIGHTPANDA} is not an executable file")),
        Err(e) => Err(format!("{LIGHTPANDA}: {e}")),
    }
}

/// Whether something accepts connections on the loopback `port`.
fn accepting(port: u16) -> bool {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_ok()
}

/// Kill-reclaim with a real browser as the stand-in: the holder runs
/// `lightpanda serve` in its scope and is SIGKILLed once it accepts;
/// the next round reclaims the grant and the port stops answering.
fn kill_reclaim_lightpanda(dir: &Path, scopes: &mut Vec<PathBuf>) -> Result<(), String> {
    let tree = dir.to_string_lossy().into_owned();
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .map_err(|e| format!("a loopback port: {e}"))?;
    let port_text = port.to_string();
    let mut victim = Holder::spawn(&["__holder-serve", &tree, &port_text], None)?;
    let dead = victim.ready(scopes)?;
    let result = (|| {
        let until = Instant::now() + SERVE_LIMIT;
        while !accepting(port) {
            if Instant::now() > until {
                return Err(format!("lightpanda never accepted on port {port}"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let cgroup = fs::read_to_string(format!("/proc/{}/cgroup", dead.standin))
            .map_err(|e| format!("the server's cgroup: {e}"))?;
        let scope_name = format!("/{}.scope", dead.id);
        // `0::PATH` on cgroup v2, `ID:CONTROLLERS:PATH` on a v1 host.
        if !cgroup.lines().any(|l| {
            l.splitn(3, ':')
                .nth(2)
                .is_some_and(|path| path.ends_with(&scope_name))
        }) {
            return Err(format!("the server runs in {cgroup:?}, not {scope_name}"));
        }
        victim.child.kill().map_err(|e| e.to_string())?;
        victim.child.wait().map_err(|e| e.to_string())?;
        drop(victim.stdin.take());
        if gone(dead.standin) || !accepting(port) {
            return Err("the server died with its holder; nothing to reclaim".to_string());
        }
        let ledger = ledger_at(dir)?;
        let parent = ledger
            .parent_slice(&Source::host())
            .map_err(|e| e.to_string())?;
        let request = Request::new(64, 100).ok_or("a zero request")?;
        let now = now_ms().map_err(|e| e.to_string())?;
        let round = ledger
            .admit_round(&Source::host(), &parent.cpu_stat(), request, false, now)
            .map_err(|e| e.to_string())?;
        if round.reaped != 1 || round.reclaimed != 1 {
            return Err(format!(
                "reaped {} and reclaimed {}, want 1 and 1",
                round.reaped, round.reclaimed
            ));
        }
        if !dir
            .join("ledger/grants")
            .join(format!("{}.revoked", dead.id))
            .exists()
        {
            return Err("no .revoked marker".to_string());
        }
        released(&dir.join("ledger"), &dead, true)?;
        if accepting(port) {
            return Err(format!("port {port} still answers after the reclaim"));
        }
        println!(
            "  reclaim-lightpanda: holder killed with {LIGHTPANDA} serve on port {port} in {}; \
             marker written, record deleted, scope removed, server {} dead, port closed",
            dead.scope.display(),
            dead.standin
        );
        Ok(())
    })();
    if result.is_err() {
        let _ = victim.child.kill();
        let _ = victim.child.wait();
    }
    result
}

/// The managed browsers root the install lives under, honoring the
/// same variables the binary does.
fn browsers_root() -> Result<PathBuf, String> {
    match std::env::var_os("WEBPROBE_BROWSERS_HOME") {
        Some(home) => Ok(PathBuf::from(home)),
        None => {
            let base = match std::env::var_os("XDG_DATA_HOME") {
                Some(dir) if Path::new(&dir).is_absolute() => PathBuf::from(dir),
                _ => PathBuf::from(
                    std::env::var_os("HOME").ok_or("neither HOME nor XDG_DATA_HOME is set")?,
                )
                .join(".local")
                .join("share"),
            };
            Ok(base.join("webprobe").join("browsers"))
        }
    }
}

/// Why the managed chromium install is not there to exercise.
struct Absent(String);

/// Whether the managed chromium install is there at all: its `current`
/// entry under the browsers root, as `webprobe browsers install` leaves
/// it. Only an absent entry is an elision, as an absent lightpanda is;
/// a `current` that dangles or names a broken install stands, and the
/// cases fail on it loudly through [`chromium`]. A browsers root that
/// cannot be named is no absence either: it is the cases' failure.
fn chromium_installed() -> Result<(), Absent> {
    let current = match browsers_root() {
        Ok(root) => root.join("chromium").join("current"),
        Err(_) => return Ok(()),
    };
    match fs::symlink_metadata(&current) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(Absent(format!("{}: {e}", current.display())))
        }
        _ => Ok(()),
    }
}

/// The managed chromium install: its binary and the version its
/// install record names, through the `current` symlink. A broken
/// install is a loud failure, never an elision; only an absent one is
/// elided, before this is asked ([`chromium_installed`]).
fn chromium() -> Result<(PathBuf, String), String> {
    let current = browsers_root()?.join("chromium").join("current");
    let info = fs::read_to_string(current.join("INSTALL_INFO"))
        .map_err(|e| format!("{}: {e}", current.join("INSTALL_INFO").display()))?;
    let info: serde_json::Value =
        serde_json::from_str(&info).map_err(|e| format!("{}: {e}", current.display()))?;
    let binary = info
        .get("binary")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{} names no binary", current.display()))?;
    let version = info
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{} names no version", current.display()))?
        .to_owned();
    let path = current.join(binary);
    match path.is_file() {
        true => Ok((path, version)),
        false => Err(format!("{} is not a file", path.display())),
    }
}

/// Kill-reclaim with the managed chromium as the stand-in: the holder
/// launches it headless in its scope, names its debug port, and is
/// SIGKILLed; the next round reclaims the grant and the browser is
/// gone with its scope.
fn kill_reclaim_chromium(dir: &Path, scopes: &mut Vec<PathBuf>) -> Result<(), String> {
    let tree = dir.to_string_lossy().into_owned();
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let profile = dir.join("profile");
    let (binary, _version) = chromium()?;
    let profile_text = profile.to_string_lossy().into_owned();
    let root = browsers_root()?.to_string_lossy().into_owned();
    let mut victim = Holder::spawn_env(
        &["__holder-chromium", &tree, &profile_text],
        None,
        &[("WEBPROBE_BROWSERS_HOME", root)],
    )?;
    let dead = victim.ready(scopes)?;
    let result = (|| {
        let file = profile.join("DevToolsActivePort");
        let until = Instant::now() + SERVE_LIMIT;
        while !file.exists() {
            if Instant::now() > until {
                return Err("chromium named no debug port".to_owned());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        victim.child.kill().map_err(|e| e.to_string())?;
        victim.child.wait().map_err(|e| e.to_string())?;
        drop(victim.stdin.take());
        if gone(dead.standin) {
            return Err("the browser died with its holder; nothing to reclaim".to_owned());
        }
        let ledger = ledger_at(dir)?;
        let parent = ledger
            .parent_slice(&Source::host())
            .map_err(|e| e.to_string())?;
        let request = Request::new(64, 100).ok_or("a zero request")?;
        let now = now_ms().map_err(|e| e.to_string())?;
        let round = ledger
            .admit_round(&Source::host(), &parent.cpu_stat(), request, false, now)
            .map_err(|e| e.to_string())?;
        if round.reaped != 1 || round.reclaimed != 1 {
            return Err(format!(
                "reaped {} and reclaimed {}, want 1 and 1",
                round.reaped, round.reclaimed
            ));
        }
        if !dir
            .join("ledger/grants")
            .join(format!("{}.revoked", dead.id))
            .exists()
        {
            return Err("no .revoked marker".to_owned());
        }
        released(&dir.join("ledger"), &dead, true)?;
        println!(
            "  reclaim-chromium: holder killed with {} headless in {}; marker written, \
             record deleted, scope removed, browser {} dead",
            binary.display(),
            dead.scope.display(),
            dead.standin
        );
        Ok(())
    })();
    if result.is_err() {
        let _ = victim.child.kill();
        let _ = victim.child.wait();
    }
    result
}

/// A chromium run released on the normal exit path: the browser is
/// driven over CDP, closed whole (targets, websocket, child) while the
/// grant is held, and the fenced release that follows stays cheap.
fn release_chromium(dir: &Path, scopes: &mut Vec<PathBuf>) -> Result<(), String> {
    let tree = dir.to_string_lossy().into_owned();
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let stats = dir.join("fencestats");
    let stats_text = stats.to_string_lossy().into_owned();
    let root = browsers_root()?.to_string_lossy().into_owned();
    let mut holder = Holder::spawn_env(
        &["__guarded-chromium", &tree, &stats_text],
        None,
        &[("WEBPROBE_BROWSERS_HOME", root)],
    )?;
    let ready = holder.ready(scopes)?;
    let out = holder.finish()?;
    expect_exit(&out, Exit::Pass.code(), None)?;
    released(&dir.join("ledger"), &ready, false)?;
    let text = fs::read_to_string(&stats).map_err(|e| format!("fencestats: {e}"))?;
    let held: Vec<u64> = text
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f.get(3) == Some(&"release")).then(|| f.get(2)?.parse().ok())?
        })
        .collect();
    let [release_held] = held[..] else {
        return Err(format!("{} fenced release(s), want 1", held.len()));
    };
    if release_held >= RELEASE_HELD_LIMIT_MS {
        return Err(format!("the fenced release held {release_held} ms"));
    }
    println!(
        "  release-chromium: {out}; scope and browser gone, fenced release held {release_held} ms"
    );
    Ok(())
}

/// Kill and remove every scope a case named that still exists; any
/// left behind fails the suite.
fn cleanup(scopes: &[PathBuf]) -> Result<(), String> {
    let mut problems = Vec::new();
    for dir in scopes {
        if !dir.exists() {
            continue;
        }
        problems.push(format!("{} was left behind", dir.display()));
        let _ = fs::write(dir.join("cgroup.kill"), "1");
        let until = Instant::now() + Duration::from_secs(5);
        while populated(dir) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        if let Err(e) = fs::remove_dir(dir) {
            problems.push(format!("{}: {e}", dir.display()));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// A grant with a scope in `tree`'s ledger and a stand-in inside it.
fn hold_with_standin(
    tree: &Path,
    artifact: &str,
    argv: &[&str],
    min_pids: usize,
) -> Result<(webprobe_lease::Grant<'static>, Ready), String> {
    let ledger: &'static Ledger = Box::leak(Box::new(ledger_at(tree)?));
    let parent = ledger
        .parent_slice(&Source::host())
        .map_err(|e| e.to_string())?;
    let mut grant = granted_at(ledger, &parent, "holder", 96, 250, artifact)?;
    let scope = grant
        .attach_scope(&parent)
        .map_err(|e| e.to_string())?
        .dir()
        .to_path_buf();
    let standin = launched(&grant, argv)?;
    let pid = standin.id() as i32;
    // Not waited on: the stand-in belongs to the scope, whose release or
    // reclaim ends it.
    std::mem::forget(standin);
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let pids = grant
            .scope()
            .ok_or("no scope")?
            .pids()
            .map_err(|e| e.to_string())?;
        if pids.len() >= min_pids {
            break;
        }
        if Instant::now() > until {
            return Err(format!("{} process(es) in the scope", pids.len()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let ready = Ready {
        id: grant.id().to_string(),
        standin: pid,
        scope,
    };
    Ok((grant, ready))
}

fn say_ready(ready: &Ready) {
    println!(
        "READY {} {} {}",
        ready.id,
        ready.standin,
        ready.scope.display()
    );
    let _ = std::io::stdout().flush();
}

/// `__guarded <tree> <normal|panic|park|sample|revoke>`: takes a grant
/// with a stand-in, hands it to the binary's process boundary and
/// leaves that boundary the way the mode names.
pub(crate) fn child_guarded(args: &[String]) -> ExitCode {
    let [tree, mode] = args else {
        eprintln!("__guarded <tree> <normal|panic|park|sample|revoke>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let tree = PathBuf::from(tree);
    let mode = mode.clone();
    let exit = webprobe::guarded(|boundary| {
        let argv: &[&str] = match mode.as_str() {
            "park" => &["sh", "-c", "trap '' TERM; sleep 600 & wait"],
            "sample" => &["sh", "-c", "while :; do :; done"],
            _ => &["sleep", "600"],
        };
        let min = if mode == "park" { 2 } else { 1 };
        let (grant, ready) = match hold_with_standin(&tree, "/nonexistent/run", argv, min) {
            Ok(held) => held,
            Err(why) => {
                eprintln!("holder: {why}");
                return Exit::Infra;
            }
        };
        let Some(key) = LearnKey::new(DIGEST, Class::Light) else {
            return Exit::Infra;
        };
        if let Err(why) = boundary.hold(grant, key) {
            eprintln!("holder: {why}");
            return Exit::Infra;
        }
        say_ready(&ready);
        match mode.as_str() {
            "normal" => Exit::Pass,
            "panic" => panic!("a panic with a grant held"),
            "park" => loop {
                // The run path keeps taking the run lock; a signal must
                // still end the process through the watcher.
                boundary.checkpoint();
                std::thread::sleep(Duration::from_millis(20));
            },
            "sample" => {
                std::thread::sleep(Duration::from_millis(SAMPLE_HOLD_MS));
                Exit::Pass
            }
            "revoke" => {
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
                // Past one sampler round after the record went.
                std::thread::sleep(Duration::from_millis(1_500));
                Exit::Pass
            }
            _ => Exit::Usage,
        }
    });
    exit.into()
}

/// `__holder-serve <tree> <port>`: as `__holder`, with the nightly
/// lightpanda serving CDP on the loopback `port` as the stand-in.
pub(crate) fn child_holder_serve(args: &[String]) -> ExitCode {
    let [tree, port] = args else {
        eprintln!("__holder-serve <tree> <port>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let argv = [
        LIGHTPANDA,
        "serve",
        "--host",
        "127.0.0.1",
        "--port",
        port.as_str(),
    ];
    hold_until_stdin_closes(Path::new(tree), "/nonexistent/serve", &argv)
}

/// `__holder-chromium <tree> <profile>`: as `__holder`, with the
/// managed chromium launched headless as the stand-in, held once it
/// has named its debug port. `--no-sandbox` only at euid 0.
pub(crate) fn child_holder_chromium(args: &[String]) -> ExitCode {
    let [tree, profile] = args else {
        eprintln!("__holder-chromium <tree> <profile>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let (binary, _) = match chromium() {
        Ok(found) => found,
        Err(why) => {
            eprintln!("holder: {why}");
            return ExitCode::from(TOOL_FAILURE);
        }
    };
    let mut argv = vec![
        binary.to_string_lossy().into_owned(),
        "--headless=new".to_owned(),
        "--remote-debugging-port=0".to_owned(),
        format!("--user-data-dir={profile}"),
    ];
    if crate::euid() == 0 {
        argv.push("--no-sandbox".to_owned());
    }
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (grant, ready) =
        match hold_with_standin(Path::new(tree), "/nonexistent/chromium", &words, 1) {
            Ok(held) => held,
            Err(why) => {
                eprintln!("holder: {why}");
                return ExitCode::from(TOOL_FAILURE);
            }
        };
    let file = Path::new(profile).join("DevToolsActivePort");
    let until = Instant::now() + Duration::from_secs(30);
    while !file.exists() {
        if Instant::now() > until {
            eprintln!("holder: chromium named no debug port");
            return ExitCode::from(TOOL_FAILURE);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    say_ready(&ready);
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    match grant.release(&mut |_| {}) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("holder: {e}");
            ExitCode::from(TOOL_FAILURE)
        }
    }
}

/// `__guarded-chromium <tree> <fencestats>`: takes a grant, launches
/// the managed chromium through the driver, drives it over CDP, closes
/// it whole while the grant is held, then leaves through the binary's
/// normal-exit boundary, which releases.
pub(crate) fn child_guarded_chromium(args: &[String]) -> ExitCode {
    let [tree, stats] = args else {
        eprintln!("__guarded-chromium <tree> <fencestats>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let tree = PathBuf::from(tree);
    // SAFETY: this child mode runs before any thread exists.
    unsafe { std::env::set_var(webprobe_lease::FENCESTATS_ENV, stats) };
    let exit = webprobe::guarded(|boundary| {
        let (binary, version) = match chromium() {
            Ok(found) => found,
            Err(why) => {
                eprintln!("holder: {why}");
                return Exit::Infra;
            }
        };
        let home =
            std::env::temp_dir().join(format!("webprobe-lease-chromium-{}", std::process::id()));
        if let Err(e) = fs::create_dir_all(&home) {
            eprintln!("holder: {home:?}: {e}");
            return Exit::Infra;
        }
        let held: Result<(webprobe_lease::Grant<'_>, Ready), String> = (|| {
            let ledger: &'static Ledger = Box::leak(Box::new(ledger_at(&tree)?));
            let parent = ledger
                .parent_slice(&Source::host())
                .map_err(|e| e.to_string())?;
            let mut grant = granted_at(ledger, &parent, "holder", 512, 400, "/nonexistent/run")?;
            let scope = grant
                .attach_scope(&parent)
                .map_err(|e| e.to_string())?
                .dir()
                .to_path_buf();
            let profile = home.join("profile");
            let cfg = webprobe_driver::LaunchConfig {
                binary: &binary,
                class: Class::Full,
                home: &home,
                user_data_dir: &profile,
                extension: None,
                version: Some(&version),
                mounts: &[],
                host_map: &[],
                tls: None,
                proxy: None,
                output: None,
                automation_reported: false,
            };
            let identity = webprobe_driver::Identity::of(Class::Full, &version);
            let driver = webprobe_driver::launch::start(&grant, &cfg)
                .and_then(|spawned| spawned.connect(identity))
                .map_err(|e| e.to_string())?;
            let pid = driver.pid;
            // The whole teardown while the grant is held; the fenced
            // release after it must stay cheap.
            let _ = driver.close();
            let ready = Ready {
                id: grant.id().to_string(),
                standin: pid as i32,
                scope,
            };
            Ok((grant, ready))
        })();
        let _ = fs::remove_dir_all(&home);
        let (grant, ready) = match held {
            Ok(held) => held,
            Err(why) => {
                eprintln!("holder: {why}");
                return Exit::Infra;
            }
        };
        let Some(key) = LearnKey::new(DIGEST, Class::Light) else {
            return Exit::Infra;
        };
        if let Err(why) = boundary.hold(grant, key) {
            eprintln!("holder: {why}");
            return Exit::Infra;
        }
        say_ready(&ready);
        Exit::Pass
    });
    exit.into()
}

/// `__holder <tree> <artifact>`: takes a grant with a `sleep` stand-in,
/// reports it, holds it until stdin closes, then releases it.
pub(crate) fn child_holder(args: &[String]) -> ExitCode {
    let [tree, artifact] = args else {
        eprintln!("__holder <tree> <artifact>");
        return ExitCode::from(TOOL_FAILURE);
    };
    hold_until_stdin_closes(Path::new(tree), artifact, &["sleep", "600"])
}

fn hold_until_stdin_closes(tree: &Path, artifact: &str, argv: &[&str]) -> ExitCode {
    let (grant, ready) = match hold_with_standin(tree, artifact, argv, 1) {
        Ok(held) => held,
        Err(why) => {
            eprintln!("holder: {why}");
            return ExitCode::from(TOOL_FAILURE);
        }
    };
    say_ready(&ready);
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    match grant.release(&mut |_| {}) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("holder: {e}");
            ExitCode::from(TOOL_FAILURE)
        }
    }
}
