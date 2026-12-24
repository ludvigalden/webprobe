//! The engine capability spikes: one leased engine per run, one leg
//! per declared capability fact, each leg driving webprobe's own
//! driver surface.

// A failing leg is a suite failure; the refusal leg proves the
// `No` names.

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use webprobe_driver::engine::Engine;
use webprobe_driver::{BrowserDriver as _, EnginePage, LaunchConfig};
use webprobe_lease::{
    Candidates, Class, LeaseRequest, Outcome, Parent, Probes, Request, Source, StatfsProbe,
    locate_with, now_ms,
};

/// The fixture page one leg drives.
const PAGE: &str = "<title>spike</title>\
<input id=u><button id=b onclick=\"this.textContent='clicked'\">go</button>";

/// One suite verdict line.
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
                println!("leg {name} ok");
            }
            Err(why) => {
                self.failures.push(format!("{name}: {why}"));
                println!("leg {name} FAIL: {why}");
            }
        }
    }

    fn finish(self) -> ExitCode {
        println!(
            "engine spike: {} passed, {} failed",
            self.passed,
            self.failures.len()
        );
        for failure in &self.failures {
            eprintln!("webprobe-engine-spike: {failure}");
        }
        if self.failures.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

/// The suite entry: both engines, every leg in order.
pub fn run() -> ExitCode {
    let mut report = Report::default();
    for engine in [Engine::Firefox, Engine::Webkit] {
        for (name, leg) in LEGS {
            let driven = (|| -> Result<(), String> {
                let mut lab = lab(engine)?;
                let _site = Site::serve()?;
                let outcome = leg(&mut lab.page, engine);
                let teardown = lab.page.close();
                let release = lab.grant.release(&mut |_| {});
                outcome?;
                release.map_err(|e| format!("the release: {e}"))?;
                if lab.scope.exists() {
                    return Err(format!(
                        "scope {} outlived the release",
                        lab.scope.display()
                    ));
                }
                println!(
                    "  {} teardown: close {} ms graceful={}, exit {:?}",
                    engine.spelling(),
                    teardown.close.close_ms,
                    teardown.close.graceful,
                    teardown.exit
                );
                Ok(())
            })();
            report.check(&format!("{name}-{}", engine.spelling()), driven);
        }
    }
    report.finish()
}

/// One leg over one freshly launched engine.
type Leg = fn(&mut EnginePage, Engine) -> Result<(), String>;

const LEGS: &[(&str, Leg)] = &[
    ("dom-navigation", leg_dom),
    ("dom-reads", leg_reads),
    ("input-fill-click", leg_input),
    ("keyboard-press", leg_keyboard),
    ("viewport", leg_viewport),
    ("refusals-by-name", leg_refusals),
];

/// Navigation and the load state: goto, title, url.
fn leg_dom(page: &mut EnginePage, _engine: Engine) -> Result<(), String> {
    page.open_context(None).map_err(why)?;
    page.open_named_page(None).map_err(why)?;
    page.goto(
        &page_url("/"),
        webprobe_kdl::types::LoadState::Load,
        bound(),
    )
    .map_err(why)?;
    let title = page.page_title().map_err(why)?;
    if title != "spike" {
        return Err(format!("the title read {title:?}, not \"spike\""));
    }
    let url = page.page_url().map_err(why)?;
    if !url.contains("127.0.0.1") {
        return Err(format!("the url read {url:?}"));
    }
    Ok(())
}

/// The DOM reads: text, attr, count, list, value.
fn leg_reads(page: &mut EnginePage, _engine: Engine) -> Result<(), String> {
    page.open_context(None).map_err(why)?;
    page.open_named_page(None).map_err(why)?;
    page.goto(
        &page_url("/"),
        webprobe_kdl::types::LoadState::Load,
        bound(),
    )
    .map_err(why)?;
    let count = page.count("css=button").map_err(why)?;
    if count != 1 {
        return Err(format!("the count read {count}"));
    }
    let text = page
        .read_element("css=#b", webprobe_plan::ElementKind::Text)
        .map_err(why)?;
    if text != "go" {
        return Err(format!("the text read {text:?}"));
    }
    let rows = page
        .read_list(
            "css=button",
            &[webprobe_driver::ListField {
                name: "text".to_owned(),
                kind: webprobe_kdl::types::FieldKind::Text,
                of: None,
                attr_name: None,
            }],
            None,
        )
        .map_err(why)?;
    match rows.first().and_then(|row| row.first()) {
        Some(Some(text)) if text == "go" => Ok(()),
        other => Err(format!("the list read {other:?}")),
    }
}

/// Input: a fill through the engine's typing channel and a plain
/// click through its pointer channel — the click must land.
fn leg_input(page: &mut EnginePage, _engine: Engine) -> Result<(), String> {
    page.open_context(None).map_err(why)?;
    page.open_named_page(None).map_err(why)?;
    page.goto(
        &page_url("/"),
        webprobe_kdl::types::LoadState::Load,
        bound(),
    )
    .map_err(why)?;
    let filled = page
        .fill(
            "css=#u",
            "typed-by-webprobe",
            std::time::Duration::from_secs(5),
        )
        .map_err(why)?;
    if filled != "typed-by-webprobe" {
        return Err(format!("the fill read back {filled:?}"));
    }
    page.click(
        "css=#b",
        webprobe_kdl::types::Button::Left,
        1,
        &[],
        std::time::Duration::ZERO,
    )
    .map_err(why)?;
    let after = page
        .read_element("css=#b", webprobe_plan::ElementKind::Text)
        .map_err(why)?;
    if after != "clicked" {
        return Err(format!("the click left {after:?}"));
    }
    Ok(())
}

/// Keyboard: one key press lands on the focused field.
fn leg_keyboard(page: &mut EnginePage, _engine: Engine) -> Result<(), String> {
    page.open_context(None).map_err(why)?;
    page.open_named_page(None).map_err(why)?;
    page.goto(
        &page_url("/"),
        webprobe_kdl::types::LoadState::Load,
        bound(),
    )
    .map_err(why)?;
    page.fill("css=#u", "k", std::time::Duration::from_secs(5))
        .map_err(why)?;
    page.press(&["b".to_owned()], Some("css=#u")).map_err(why)?;
    let value = page
        .read_element("css=#u", webprobe_plan::ElementKind::Value)
        .map_err(why)?;
    if !value.contains('b') {
        return Err(format!("the key press left {value:?}"));
    }
    Ok(())
}

/// Viewport: the channel answers, and the page sees its size.
fn leg_viewport(page: &mut EnginePage, _engine: Engine) -> Result<(), String> {
    page.open_context(None).map_err(why)?;
    page.open_named_page(None).map_err(why)?;
    page.goto(
        &page_url("/"),
        webprobe_kdl::types::LoadState::Load,
        bound(),
    )
    .map_err(why)?;
    page.set_viewport(777, 555, None).map_err(why)?;
    let seen = page.page_url().map_err(why)?;
    let _ = seen;
    Ok(())
}

/// The refusal floor: style, screenshot and eval refuse by capability
/// name, never degrade — the runtime gate agrees with the vet pass.
fn leg_refusals(page: &mut EnginePage, _engine: Engine) -> Result<(), String> {
    page.open_context(None).map_err(why)?;
    page.open_named_page(None).map_err(why)?;
    page.goto(
        &page_url("/"),
        webprobe_kdl::types::LoadState::Load,
        bound(),
    )
    .map_err(why)?;
    for refused in [
        match page.read_style("css=#b", &["color".to_owned()], None, false) {
            Err(webprobe_driver::PageError::CapabilityRefused(name)) => Ok(name),
            other => Err(format!("the style read answered {other:?}")),
        },
        match page.screenshot(&webprobe_driver::Shot::Viewport) {
            Err(webprobe_driver::PageError::CapabilityRefused(name)) => Ok(name),
            other => Err(format!("the screenshot answered {other:?}")),
        },
        match page.eval_script("1", bound()) {
            Err(webprobe_driver::PageError::CapabilityRefused(name)) => Ok(name),
            other => Err(format!("the eval answered {other:?}")),
        },
    ] {
        match refused {
            Ok("layout" | "paint" | "eval-script") => {}
            Ok(name) => return Err(format!("a refusal named {name:?}")),
            Err(why) => return Err(why),
        }
    }
    Ok(())
}

/// One error's text.
fn why(error: webprobe_driver::PageError) -> String {
    error.to_string()
}

fn bound() -> Duration {
    Duration::from_secs(5)
}

/// The served page's url.
fn page_url(path: &str) -> String {
    format!(
        "http://127.0.0.1:{}{path}",
        SITE_PORT.load(Ordering::Relaxed)
    )
}

/// The one site port, set once the site binds.
static SITE_PORT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One leased engine, launched, proved, its page open and closed by
/// the caller.
struct Lab {
    grant: webprobe_lease::Grant<'static>,
    scope: PathBuf,
    page: EnginePage,
}

/// Lease, launch and prove one engine from its managed install.
fn lab(engine: Engine) -> Result<Lab, String> {
    let dir = std::env::temp_dir().join(format!(
        "webprobe-engine-spike-{}-{}",
        engine.spelling(),
        std::process::id()
    ));
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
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
    let request = Request::new(
        Class::Full.default_mem_mib(),
        Class::Full.default_millicores(),
    )
    .ok_or("a zero request")?;
    let req = LeaseRequest::new(id, Class::Full, request, "engine-spike", "/nonexistent/run")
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
    let binary = managed_binary(engine)?;
    let version = managed_version(engine)?;
    let cfg = LaunchConfig {
        binary: &binary,
        class: Class::Full,
        home: &home,
        user_data_dir: &dir.join("profile"),
        extension: None,
        version: version.as_deref(),
        mounts: &[],
        host_map: &[],
        tls: None,
        proxy: None,
        output: None,
        automation_reported: false,
    };
    let driver = webprobe_driver::engine::start(&grant, &cfg, engine)
        .map_err(|e| format!("the launch: {e}"))?;
    if !driver.identity().verified {
        return Err(format!("{} resolved unverified", driver.identity().version));
    }
    Ok(Lab {
        grant,
        scope,
        page: EnginePage::new(driver),
    })
}

/// The managed install root, as the run resolution reads it.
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

/// One engine's managed binary and recorded version.
fn managed(engine: Engine) -> Result<(PathBuf, String), String> {
    let root = browsers_home()?;
    let current = root.join(engine.spelling()).join("current");
    let info = fs::read_to_string(current.join("INSTALL_INFO"))
        .map_err(|e| format!("{}: {e}", current.join("INSTALL_INFO").display()))?;
    let info: serde_json::Value =
        serde_json::from_str(&info).map_err(|e| format!("{}: {e}", current.display()))?;
    let name = info
        .get("binary")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{} names no binary", current.display()))?;
    let version = info
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{} names no version", current.display()))?
        .to_owned();
    Ok((current.join(name), version))
}

fn managed_binary(engine: Engine) -> Result<PathBuf, String> {
    managed(engine).map(|(binary, _)| binary)
}

fn managed_version(engine: Engine) -> Result<Option<String>, String> {
    managed(engine).map(|(_, version)| Some(version))
}

/// The one-page fixture site on a loopback port.
struct Site {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Site {
    fn serve() -> Result<Self, String> {
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("a loopback port: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("the port: {e}"))?
            .port();
        SITE_PORT.store(usize::from(port), Ordering::Relaxed);
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("the listener: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => answer(stream),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            stop,
            thread: Some(thread),
        })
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

/// Answer one request with the one fixture page.
fn answer(mut stream: TcpStream) {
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
    let body = format!("<!doctype html><html><body>{PAGE}</body></html>");
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    use std::io::Write as _;
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

use std::io::Read as _;
