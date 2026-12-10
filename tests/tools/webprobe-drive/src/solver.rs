//! The challenge pass on a real chromium: the page side of the solver
//! (the probe, the delivery, the reload) over CDP, which the scripted
//! site of the solver suite cannot reach. The vendor is a stub on
//! loopback (the solver suite's), so nothing paid is ever called.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use webprobe_driver::{BrowserDriver as _, CdpPage, PageError};
use webprobe_kdl::types::LoadState;
use webprobe_lease::Class;
use webprobe_solver::{Client, Kind, SolverLaunch, Stop};
use webprobe_solver_fixtures::stub;

use crate::{Browser, granted, home, identity, launch_cfg, no_processes, witnessed};

/// A key no test could ever use: made up, as a real one would be a
/// secret no test may hold.
const KEY: &str = "STUBkeyNotARealOne000000000";

const CLEAR: &str = "<!doctype html><title>The page</title><body><h1>The page</h1></body>";

/// Shaped as the page probe reads a Cloudflare challenge page: its own
/// element, and its title.
const CHALLENGE: &str = "<!doctype html><title>Just a moment...</title>\
<body><div id=\"challenge-running\">Verify you are human</div></body>";

/// The probe's view of `navigator.webdriver`, as a JSON text.
const MARKER: &str = "JSON.stringify([typeof navigator.webdriver, navigator.webdriver])";

/// How long a navigation, with a solve and a reload in it, may take.
const NAVIGATION: Duration = Duration::from_secs(60);

/// The loopback pages: `/clear.html` is always the page asked for;
/// `/challenge.html` is the challenge for its first `asking` requests
/// and the page afterwards, as a challenge that clears is.
struct Pages {
    url: String,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Pages {
    fn serve(asking: usize) -> Result<Self, String> {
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
        let seen = AtomicUsize::new(0);
        let thread = thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut request = [0u8; 2048];
                        let _ = stream.read(&mut request);
                        let text = String::from_utf8_lossy(&request);
                        // No conditional request: every reload asks
                        // again, as a challenge page's does.
                        let challenge = text.starts_with("GET /challenge.html")
                            && seen.fetch_add(1, Ordering::Relaxed) < asking;
                        let bytes = if challenge { CHALLENGE } else { CLEAR };
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                             Cache-Control: no-store\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(bytes.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            url: format!("http://127.0.0.1:{port}"),
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A clearing vendor: every task is created and every result is the
/// Cloudflare clearance.
fn vendor() -> stub::Stub {
    stub::Stub::start(Arc::new(|path, _| {
        if path.ends_with("/createTask") {
            stub::created("task-1")
        } else {
            stub::ready(stub::clearance())
        }
    }))
}

/// How many tasks reached the vendor.
fn tasks(vendor: &stub::Stub) -> usize {
    vendor
        .requests()
        .iter()
        .filter(|(path, _)| path.ends_with("/createTask"))
        .count()
}

/// The navigation's outcome: `None` where it passed, else its error.
type Outcome = Option<PageError>;

fn go(page: &mut CdpPage, url: &str) -> Outcome {
    page.goto(url, LoadState::Load, NAVIGATION).err()
}

/// Lease, launch a chromium with its solver armed, run `run` on its
/// page, and tear the browser down whole whatever `run` answered.
/// Answers what `run` answered and the solver's log lines. The vendor
/// is the stub `vendor` and nothing else; a `keyed` of false arms a
/// solver with no key.
fn on_page<T>(
    browser: &Browser,
    dir: &Path,
    vendor: &stub::Stub,
    keyed: bool,
    run: impl FnOnce(&mut CdpPage) -> T,
) -> Result<(T, Vec<String>), String> {
    let (grant, scope) = granted(dir, Class::Full)?;
    let home = home(dir)?;
    let driven = (|| -> Result<(T, Vec<String>), String> {
        let profile = home.join("profile");
        let cfg = launch_cfg(browser, &home, &profile);
        let who = identity(&grant, browser)?;
        let driver = webprobe_driver::launch::start(&grant, &cfg)
            .and_then(|spawned| spawned.connect(who))
            .map_err(|e| e.to_string())?;
        let mut page = CdpPage::new(driver);
        let mut launch = SolverLaunch::new(None, webprobe_solver::DEFAULT_MAX_SOLVES);
        launch.keyed = keyed;
        launch.client = keyed.then(|| Client::at(vendor.base(), KEY));
        // The Cloudflare challenge task takes a proxy; this one is
        // named to the stub alone and used by nothing.
        launch.proxy = Some("http:127.0.0.1:9".to_owned());
        page.set_challenge_solver(launch);
        page.open_context().map_err(|e| e.to_string())?;
        page.open_page().map_err(|e| e.to_string())?;
        let answered = run(&mut page);
        let log = page.take_solver_log();
        let teardown = page.into_driver().close();
        if teardown.exit != Some(0) {
            return Err(format!(
                "the browser self-closed with {:?}, not a clean exit 0",
                teardown.exit
            ));
        }
        Ok((answered, log))
    })();
    let count = witnessed(&grant)?;
    let release = grant.release(&mut |_| {});
    let answered = driven?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    no_processes(&browser.pattern())?;
    println!(
        "  solver: class full over {}, {count} pid(s) in scope",
        browser.binary.display()
    );
    Ok(answered)
}

/// A page with no challenge and a key in the environment: nothing is
/// sent and the navigation stands. (The probe answers `null` as a JSON
/// text: a bare null is a page read the driver refuses, and every
/// ordinary navigation would fail with it.)
pub(super) fn clear_page(browser: &Browser, dir: &Path) -> Result<(), String> {
    let pages = Pages::serve(0)?;
    let vendor = vendor();
    let url = format!("{}/clear.html", pages.url);
    let (outcome, log) = on_page(browser, dir, &vendor, true, |page| go(page, &url))?;
    drop(pages);
    if let Some(error) = outcome {
        return Err(format!(
            "a page with no challenge failed the navigation: {error}"
        ));
    }
    if !vendor.requests().is_empty() {
        return Err(format!(
            "a page with no challenge sent {} request(s)",
            vendor.requests().len()
        ));
    }
    if !log.is_empty() {
        return Err(format!("a page with no challenge wrote {log:?}"));
    }
    Ok(())
}

/// A challenge page that clears after one solve: one task, the page
/// loaded again, the navigation through.
pub(super) fn challenge_passed(browser: &Browser, dir: &Path) -> Result<(), String> {
    let pages = Pages::serve(1)?;
    let vendor = vendor();
    let url = format!("{}/challenge.html", pages.url);
    let (outcome, log) = on_page(browser, dir, &vendor, true, |page| go(page, &url))?;
    drop(pages);
    if let Some(error) = outcome {
        return Err(format!(
            "a challenge that cleared still failed the navigation: {error}"
        ));
    }
    if tasks(&vendor) != 1 {
        return Err(format!(
            "a challenge that cleared created {} task(s), not 1",
            tasks(&vendor)
        ));
    }
    if log.len() != 1
        || !log[0].contains(": attempt 1 for 127.0.0.1:")
        || !log[0].contains("the Cloudflare challenge page: solved in ")
    {
        return Err(format!(
            "the log is {log:?}, not one line for one solved attempt"
        ));
    }
    Ok(())
}

/// A challenge page that is still there at every reload: two attempts,
/// then the repeat stop, and never a third.
pub(super) fn challenge_asking(browser: &Browser, dir: &Path) -> Result<(), String> {
    let pages = Pages::serve(usize::MAX)?;
    let vendor = vendor();
    let host = pages.url.trim_start_matches("http://").to_owned();
    let url = format!("{}/challenge.html", pages.url);
    let (outcome, log) = on_page(browser, dir, &vendor, true, |page| go(page, &url))?;
    drop(pages);
    let stop = match outcome {
        Some(PageError::ChallengeStopped(stop)) => stop,
        Some(other) => {
            return Err(format!("a challenge that stayed failed otherwise: {other}"));
        }
        None => return Err("a challenge that stayed did not fail the navigation".to_owned()),
    };
    if !matches!(
        &stop,
        Stop::Repeat {
            attempts: 2,
            repeats: 2,
            limit: 2,
            kind: Kind::CloudflareChallenge,
            host: found,
            ..
        } if *found == host
    ) {
        return Err(format!(
            "the stop is {stop}, not the repeat stop after two attempts on {host}"
        ));
    }
    if tasks(&vendor) != 2 {
        return Err(format!(
            "a challenge that stayed created {} task(s), not 2",
            tasks(&vendor)
        ));
    }
    if log.len() != 3
        || !log[0].contains(": attempt 1 for ")
        || !log[1].contains(": attempt 2 for ")
        || log[2] != format!("capsolver: {stop}")
    {
        return Err(format!(
            "the log is {log:?}, not a line per attempt and one stop line"
        ));
    }
    Ok(())
}

/// No key in the environment: the challenge page fails the navigation
/// naming the variable, and nothing is sent.
pub(super) fn no_key(browser: &Browser, dir: &Path) -> Result<(), String> {
    let pages = Pages::serve(1)?;
    let vendor = vendor();
    let url = format!("{}/challenge.html", pages.url);
    let (outcome, log) = on_page(browser, dir, &vendor, false, |page| go(page, &url))?;
    drop(pages);
    let stop = match outcome {
        Some(PageError::ChallengeStopped(stop)) => stop,
        other => return Err(format!("without a key the navigation ended {other:?}")),
    };
    if !matches!(stop, Stop::NoKey { .. }) || !vendor.requests().is_empty() || log.len() != 1 {
        return Err(format!(
            "without a key: stop {stop}, {} request(s), log {log:?}",
            vendor.requests().len()
        ));
    }
    Ok(())
}

/// Navigate to `url` and read the automation marker there. The read
/// answers a script's result as JSON text, so the marker's JSON text
/// arrives as a JSON string: it is taken out.
fn marker(page: &mut CdpPage, url: &str) -> Result<String, String> {
    page.goto(url, LoadState::Load, NAVIGATION)
        .map_err(|e| e.to_string())?;
    let answer = page
        .eval_script(MARKER, NAVIGATION)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::from_str::<String>(&answer).unwrap_or(answer))
}

/// The automation marker on a real chromium: `navigator.webdriver` is
/// `undefined` with the solver armed, as the launch switch and the init
/// script make it, and `true` under `--respect-blocks`, where neither
/// is applied.
pub(super) fn webdriver_marker(browser: &Browser, dir: &Path) -> Result<(), String> {
    let vendor = vendor();
    let pages = Pages::serve(0)?;
    let url = format!("{}/clear.html", pages.url);
    let (armed, _) = on_page(browser, dir, &vendor, true, |page| marker(page, &url))?;
    let armed = armed?;
    if armed != "[\"undefined\",null]" {
        return Err(format!(
            "with the solver armed navigator.webdriver reads {armed}"
        ));
    }
    // Under --respect-blocks: the launch reports the browser as
    // automated and no solver is armed.
    let (grant, scope) = granted(dir, Class::Full)?;
    let home = home(dir)?;
    // Its own profile: the first launch's still names its debug port.
    let respected = (|| -> Result<String, String> {
        let profile = home.join("profile-respected");
        let mut cfg = launch_cfg(browser, &home, &profile);
        cfg.automation_reported = true;
        let who = identity(&grant, browser)?;
        let driver = webprobe_driver::launch::start(&grant, &cfg)
            .and_then(|spawned| spawned.connect(who))
            .map_err(|e| e.to_string())?;
        let mut page = CdpPage::new(driver);
        page.open_context().map_err(|e| e.to_string())?;
        page.open_page().map_err(|e| e.to_string())?;
        let marker = marker(&mut page, &url);
        let teardown = page.into_driver().close();
        if teardown.exit != Some(0) {
            return Err(format!(
                "the browser self-closed with {:?}, not a clean exit 0",
                teardown.exit
            ));
        }
        marker
    })();
    let count = witnessed(&grant)?;
    let release = grant.release(&mut |_| {});
    let marker = respected?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    no_processes(&browser.pattern())?;
    drop(pages);
    if marker != "[\"boolean\",true]" {
        return Err(format!(
            "under --respect-blocks navigator.webdriver reads {marker}"
        ));
    }
    println!(
        "  solver: navigator.webdriver is undefined with the launch unmasked, true under \
         --respect-blocks; {count} pid(s) in scope"
    );
    Ok(())
}
