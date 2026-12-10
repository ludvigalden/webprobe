//! The lightpanda capability probes: one behaviour per case, driven
//! over the driver's own CDP transport against a leased light binary.
//! The managed leg asserts recorded verdicts; the nightly leg compares.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use webprobe_lease::{
    Candidates, Class, LeaseRequest, Outcome, Parent, Probes, Request, Source, StatfsProbe,
    locate_with, now_ms,
};

mod cases;
mod diff;

/// The nightly lightpanda the divergence leg drives: an explicit
/// override whose revision the verification table retired; always by
/// path, because an older build shadows it on PATH.
const NIGHTLY_DEFAULT: &str = "/mnt/devbox/bin/lightpanda";

/// One suite verdict line; the run exits 1 on any binding-leg failure.
#[derive(Default)]
struct Report {
    failures: Vec<String>,
    passed: usize,
}

impl Report {
    fn check(&mut self, name: &str, result: Result<(), String>) {
        match result {
            Ok(()) => {
                self.passed += 1;
                println!("case {name} ok");
            }
            Err(why) => {
                self.failures.push(format!("{name}: {why}"));
                println!("case {name} FAIL: {why}");
            }
        }
    }

    fn finish(self) -> ExitCode {
        println!(
            "cdp spike: {} passed, {} failed",
            self.passed,
            self.failures.len()
        );
        for failure in &self.failures {
            eprintln!("webprobe-cdp-spike: {failure}");
        }
        if self.failures.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

/// A light binary the suite drives, and how its identity is learned.
struct Browser {
    binary: PathBuf,
    class: Class,
    /// The version a managed install's record names; `None` for the
    /// nightly override, whose `version` line carries the identity.
    version: Option<String>,
    /// Whether the identity the probe resolves must be a verified one.
    must_verify: bool,
    label: &'static str,
}

impl Browser {
    fn word(&self) -> &'static str {
        self.label
    }

    /// The pgrep pattern for this browser's leftovers; the full-class
    /// binary is named by its whole path.
    fn pattern(&self) -> String {
        match self.class {
            Class::Light => format!("{} serve", self.binary.display()),
            _ => self.binary.display().to_string(),
        }
    }
}

/// The suite entry point: flags, both binaries, every case in order.
/// `--locator-diff` runs the cross-class locator diff instead of the
/// capability cases: both managed classes in one measurement.
pub fn run() -> ExitCode {
    let mut nightly = NIGHTLY_DEFAULT.to_owned();
    let mut fixtures = PathBuf::from("tests/fixtures/spike");
    let mut only: Vec<String> = Vec::new();
    let mut skip_nightly = false;
    let mut locator_diff = false;
    let mut words: std::vec::IntoIter<String> =
        std::env::args().skip(1).collect::<Vec<_>>().into_iter();
    while let Some(word) = words.next() {
        let value = |flag: &str, words: &mut std::vec::IntoIter<String>| match words.next() {
            Some(value) => value,
            None => format!("cdp-spike: {flag} wants a value"),
        };
        match word.as_str() {
            "--nightly" => nightly = value("--nightly", &mut words),
            "--fixtures" => fixtures = PathBuf::from(value("--fixtures", &mut words)),
            "--only" => only.push(value("--only", &mut words)),
            "--no-nightly" => skip_nightly = true,
            "--locator-diff" => locator_diff = true,
            other => {
                eprintln!("webprobe-cdp-spike: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
    }
    if locator_diff {
        return diff::run(&fixtures);
    }
    let binding = match managed_lightpanda() {
        Ok(managed) => managed,
        Err(why) => {
            eprintln!("webprobe-cdp-spike: {why}");
            return ExitCode::from(2);
        }
    };
    let nightly_leg = match skip_nightly {
        true => None,
        false => {
            let binary = PathBuf::from(&nightly);
            if !binary.is_file() {
                eprintln!(
                    "webprobe-cdp-spike: {} is not a file; pass --nightly or --no-nightly",
                    nightly
                );
                return ExitCode::from(2);
            }
            Some(Browser {
                binary,
                class: Class::Light,
                version: None,
                must_verify: false,
                label: "nightly",
            })
        }
    };
    let mut report = Report::default();
    for (name, case) in cases::CASES {
        if !only.is_empty() && !only.iter().any(|kept| kept == name) {
            continue;
        }
        report.check(
            &format!("{name}-managed"),
            run_case(name, *case, &binding, &fixtures, true),
        );
        if let Some(nightly) = &nightly_leg {
            report.check(
                &format!("{name}-nightly"),
                run_case(name, *case, nightly, &fixtures, false),
            );
        }
    }
    report.finish()
}

/// One case on one binary: the lab, the case, the teardown, and (on the
/// binding leg) the verdict comparison. The nightly leg fails only on
/// operational errors; verdict divergence is the evidence it gathers.
fn run_case(
    name: &str,
    case: cases::Case,
    browser: &Browser,
    fixtures: &Path,
    binding: bool,
) -> Result<(), String> {
    let dir = scratch(name)?;
    let started = std::time::Instant::now();
    let driven = (|| {
        let mut lab = lab(browser, &dir)?;
        let grant = format!("{}", lab.grant.id());
        let site = Site::serve(fixtures)?;
        let outcome = (case)(&mut lab.driver, &site, &dir);
        let teardown = lab.driver.close();
        let release = lab.grant.release(&mut |_| {});
        let scope = lab.scope.clone();
        let verdicts = outcome?;
        for verdict in &verdicts {
            println!(
                "  {} {} [{}]: {} = {} — {}",
                browser.word(),
                name,
                grant,
                if verdict.pass { "hold" } else { "absent" },
                verdict.name,
                verdict.detail
            );
        }
        let expected = cases::recorded(name);
        let mut misses = Vec::new();
        for (verdict_name, pass) in expected {
            match verdicts
                .iter()
                .find(|verdict| &verdict.name == verdict_name)
            {
                Some(verdict) if verdict.pass == *pass => {}
                Some(verdict) => misses.push(format!(
                    "{verdict_name} observed {}, recorded {pass}",
                    verdict.pass
                )),
                None => misses.push(format!("{verdict_name} recorded but not observed")),
            }
        }
        for verdict in &verdicts {
            if !expected
                .iter()
                .any(|(verdict_name, _)| verdict_name == &verdict.name)
            {
                misses.push(format!("{} observed but not recorded", verdict.name));
            }
        }
        if binding && !misses.is_empty() {
            return Err(misses.join("; "));
        }
        if !binding && !misses.is_empty() {
            println!(
                "  {} {} divergence: {}",
                browser.word(),
                name,
                misses.join("; ")
            );
        }
        println!(
            "  {} {} teardown: close {} ms graceful={}, exit {:?}",
            browser.word(),
            name,
            teardown.close.close_ms,
            teardown.close.graceful,
            teardown.exit
        );
        release.map_err(|e| format!("the release: {e}"))?;
        if scope.exists() {
            return Err(format!("scope {} outlived the release", scope.display()));
        }
        no_processes(&browser.pattern())
    })();
    println!(
        "  {} {} finished in {} ms",
        browser.word(),
        name,
        started.elapsed().as_millis()
    );
    let _ = fs::remove_dir_all(&dir);
    driven
}

/// The managed installs' root, from the same environment the run
/// resolution reads.
fn browsers_home() -> Result<PathBuf, String> {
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

/// One managed install's binary and version through its `current`
/// symlink and record; a missing or wrongly-kindred install is a loud
/// failure, exactly as the run resolution refuses it.
fn managed(kind: &str, class: Class, label: &'static str) -> Result<Browser, String> {
    let root = browsers_home()?;
    let current = root.join(kind).join("current");
    let info = fs::read_to_string(current.join("INSTALL_INFO"))
        .map_err(|e| format!("{}: {e}", current.join("INSTALL_INFO").display()))?;
    let info: serde_json::Value =
        serde_json::from_str(&info).map_err(|e| format!("{}: {e}", current.display()))?;
    if info.get("kind").and_then(serde_json::Value::as_str) != Some(kind) {
        return Err(format!("{} records the wrong kind", current.display()));
    }
    let name = info
        .get("binary")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{} names no binary", current.display()))?;
    let version = info
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{} names no version", current.display()))?
        .to_owned();
    let binary = current.join(name);
    if !binary.is_file() {
        return Err(format!("{} is not a file", binary.display()));
    }
    Ok(Browser {
        binary,
        class,
        version: Some(version),
        must_verify: true,
        label,
    })
}

/// A managed lightpanda install's browser: the verified 1.0.7 the
/// light class resolves by default.
fn managed_lightpanda() -> Result<Browser, String> {
    managed("lightpanda", Class::Light, "managed")
}

/// A managed chromium install's browser: the full variant the full
/// class resolves by default.
fn managed_chromium() -> Result<Browser, String> {
    managed("chromium", Class::Full, "chromium")
}

/// A fresh scratch directory for one case.
fn scratch(name: &str) -> Result<PathBuf, String> {
    let dir =
        std::env::temp_dir().join(format!("webprobe-cdp-spike-{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

/// A leased browser with a scope, connected and proved, in `dir`'s own
/// ledger. The resolved identity must match the binary's standing:
/// verified for the managed builds, the conservative set for the
/// retired nightly override.
fn lab(browser: &Browser, dir: &Path) -> Result<Lab, String> {
    let ledger: &'static webprobe_lease::Ledger = Box::leak(Box::new(
        locate_with(
            &Candidates::with_override(dir.join("ledger").to_string_lossy().into_owned()),
            &StatfsProbe,
        )
        .map_err(|e| e.to_string())?,
    ));
    let parent: Parent = ledger
        .parent_slice(&Source::host())
        .map_err(|e| e.to_string())?;
    let usage = fs::read_to_string(parent.cpu_stat()).map_err(|e| e.to_string())?;
    // `usage_usec` of the slice's `cpu.stat`, or on a cgroup v1 host its
    // `cpuacct.usage`, which counts nanoseconds.
    let usage = match &parent.legacy {
        Some(_) => usage
            .trim()
            .parse::<u64>()
            .map(|nanoseconds| (nanoseconds / 1000).to_string())
            .map_err(|e| e.to_string())?,
        None => usage
            .lines()
            .find_map(|l| l.strip_prefix("usage_usec "))
            .ok_or("no usage_usec")?
            .to_owned(),
    };
    let now = now_ms().map_err(|e| e.to_string())?;
    fs::write(
        ledger.root().join("usage-history"),
        format!(
            "{{\"schemaVersion\":1,\"at_ms\":{now},\"usage_usec\":{usage},\"ewma_millicores\":0}}\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    let id = ledger.mint().map_err(|e| e.to_string())?;
    // The class's own defaults, the sizes a run's reservation resolves
    // to when its document declares none.
    let request = Request::new(
        browser.class.default_mem_mib(),
        browser.class.default_millicores(),
    )
    .ok_or("a zero request")?;
    let req = LeaseRequest::new(id, browser.class, request, "cdp-spike", "/nonexistent/run")
        .with_wait_timeout_ms(2_000);
    let probes = Probes::new(Source::host(), parent.cpu_stat());
    let mut sink = |_: &webprobe_lease::Progress| {};
    let out = match ledger.request(req, probes, now, &mut sink) {
        Outcome::Queued(ticket) => ticket.wait(&mut sink),
        other => other,
    };
    let mut grant = match out {
        Outcome::Granted(grant) => grant,
        other => return Err(format!("the request ended {}", other.kind())),
    };
    let scope = grant
        .attach_scope(&parent)
        .map_err(|e| e.to_string())?
        .dir()
        .to_path_buf();
    let home = dir.join("home");
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&home)
        .map_err(|e| format!("{}: {e}", home.display()))?;
    let cfg = webprobe_driver::LaunchConfig {
        binary: &browser.binary,
        class: browser.class,
        home: &home,
        // The light backend ignores the profile; the field names where
        // a full-class browser would keep it.
        user_data_dir: &home,
        extension: None,
        version: browser.version.as_deref(),
        mounts: &[],
        host_map: &[],
        tls: None,
        proxy: None,
        output: None,
        automation_reported: false,
    };
    let identity = match browser.version.as_deref() {
        Some(version) => webprobe_driver::Identity::of(browser.class, version),
        None => {
            let line = webprobe_driver::launch::version_probe(&grant, &cfg)
                .and_then(|probe| probe.line())
                .map_err(|e| format!("the identity probe: {e}"))?;
            webprobe_driver::Identity::from_line(Class::Light, &line)
        }
    };
    if identity.verified != browser.must_verify {
        return Err(format!(
            "{} resolved identity {:?}, verified={}",
            browser.binary.display(),
            identity.version,
            identity.verified
        ));
    }
    let driver = webprobe_driver::launch::start(&grant, &cfg)
        .and_then(|spawned| spawned.connect(identity))
        .map_err(|e| e.to_string())?;
    Ok(Lab {
        grant,
        scope,
        driver,
    })
}

/// One case's browser: its grant, its scope, its driver.
struct Lab {
    grant: webprobe_lease::Grant<'static>,
    scope: PathBuf,
    driver: webprobe_driver::Driver,
}

/// `/usr/bin/pgrep` as the second instrument: nothing may match. This
/// tool's own argv names the light binary, so the serve word keeps the
/// pattern from matching the suite itself.
fn no_processes(pattern: &str) -> Result<(), String> {
    let out = std::process::Command::new("/usr/bin/pgrep")
        .arg("-f")
        .arg(pattern)
        .output()
        .map_err(|e| format!("pgrep: {e}"))?;
    match out.status.code() {
        Some(1) => Ok(()),
        Some(0) => Err(format!(
            "processes still match {pattern:?}: {}",
            String::from_utf8_lossy(&out.stdout).trim()
        )),
        code => Err(format!("pgrep -f {pattern:?} exited {code:?}")),
    }
}

/// One verdict line a case records: its name, whether the behaviour
/// held, and what was observed.
pub(crate) struct Verdict {
    pub name: String,
    pub pass: bool,
    pub detail: String,
}

/// The fixture site: known pages and payloads on loopback, served until
/// dropped. Only fixed names resolve, so no request can reach outside
/// the fixtures directory.
pub(crate) struct Site {
    base: String,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Site {
    pub fn serve(fixtures: &Path) -> Result<Self, String> {
        let pages = [
            "tripwire.html",
            "input.html",
            "download.html",
            "csp.html",
            "network.html",
            "cascade.html",
            "jar.html",
            "sw.js",
        ];
        let mut bodies = Vec::new();
        for page in pages {
            let bytes = fs::read(fixtures.join(page))
                .map_err(|e| format!("{}: {e}", fixtures.join(page).display()))?;
            bodies.push((page.to_owned(), bytes));
        }
        let download = fs::read(fixtures.join("payload.txt"))
            .map_err(|e| format!("{}: {e}", fixtures.join("payload.txt").display()))?;
        spawn(bodies, Some(download))
    }

    /// Serve every `*.html` page of one directory under its own name;
    /// nothing outside the directory resolves.
    pub fn serve_dir(dir: &Path) -> Result<Self, String> {
        let mut names: Vec<String> = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let name = entry
                .map_err(|e| format!("{}: {e}", dir.display()))?
                .file_name()
                .to_string_lossy()
                .into_owned();
            if name.ends_with(".html") {
                names.push(name);
            }
        }
        names.sort();
        if names.is_empty() {
            return Err(format!("{} holds no html pages", dir.display()));
        }
        let mut bodies = Vec::new();
        for name in names {
            let bytes = fs::read(dir.join(&name))
                .map_err(|e| format!("{}: {e}", dir.join(&name).display()))?;
            bodies.push((name.clone(), bytes));
        }
        spawn(bodies, None)
    }
}

/// Bind the loopback port and answer requests from `bodies` until the
/// site is dropped.
fn spawn(bodies: Vec<(String, Vec<u8>)>, download: Option<Vec<u8>>) -> Result<Site, String> {
    let download = download.unwrap_or_default();
    let listener =
        TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("a loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("the port: {e}"))?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("the listener: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let thread = thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => answer(stream, &bodies, &download),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    Ok(Site {
        base: format!("http://127.0.0.1:{port}"),
        stop,
        thread: Some(thread),
    })
}

impl Site {
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Answer one request: read its head, serve the named fixture or a 404.
fn answer(mut stream: TcpStream, bodies: &[(String, Vec<u8>)], download: &[u8]) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut head = Vec::new();
    let mut byte = [0_u8];
    while head.len() < 8192 && !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => head.push(byte[0]),
        }
    }
    let request = String::from_utf8_lossy(&head);
    let path = request
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/")
        .to_owned();
    let (status, content_type, body, disposition) = if path == "/payload.txt" {
        (
            "200 OK",
            "text/plain",
            download.to_vec(),
            "attachment; filename=\"payload.txt\"",
        )
    } else if let Some((_, bytes)) = bodies.iter().find(|(name, _)| format!("/{name}") == path) {
        let kind = match path.ends_with(".js") {
            true => "application/javascript",
            _ => "text/html",
        };
        ("200 OK", kind, bytes.clone(), "inline")
    } else {
        (
            "404 Not Found",
            "text/plain",
            b"no such fixture\n".to_vec(),
            "inline",
        )
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Disposition: \
         {disposition}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body);
    let _ = stream.flush();
}
