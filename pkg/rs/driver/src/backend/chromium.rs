//! The full-class backend: a headless chromium speaking CDP on a port
//! it chooses and names in `DevToolsActivePort`.

use std::fs;
use std::path::Path;
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use crate::Error;
use crate::hostmap::HostRule;

/// How long the port file may take to appear.
const READY_CAP: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);

/// The chromium arguments: headless, an ephemeral debug port named in
/// the port file, the caller's profile directory, the resolver rules,
/// the one leaf a run's TLS front presents, pinned by its SPKI hash,
/// and the unpacked extension the document named, loaded through
/// `--load-extension` (branded Chrome dropped the switch; Chrome for
/// Testing and Chromium keep it). `--no-sandbox` is passed only when
/// the caller runs as root, where chromium's sandbox cannot work; the
/// run record declares the posture either way.
pub(crate) fn argv(
    user_data_dir: &Path,
    extension: Option<&Path>,
    host_map: &[HostRule],
    pinned: Option<&str>,
    proxy: Option<crate::launch::ProxyLaunch<'_>>,
    automation_reported: bool,
) -> (Vec<String>, Option<&'static str>) {
    // `*.localhost` is loopback by construction, never by resolver
    // luck: the first rule pins every such host to loopback, ports
    // untouched. The caller's rules follow, each one exact hostname
    // onto a loopback target; a hostname never overlaps the first
    // rule, because a mapping under `localhost` is refused.
    let mut rules = vec!["MAP *.localhost 127.0.0.1".to_owned()];
    rules.extend(host_map.iter().map(HostRule::chromium));
    let mut argv = vec![
        "--headless=new".to_owned(),
        "--remote-debugging-port=0".to_owned(),
        format!("--user-data-dir={}", user_data_dir.display()),
        format!("--host-resolver-rules={}", rules.join(",")),
        // A sandboxed `srcdoc` frame given a process of its own loads before
        // anyone is told of it: its first requests went unheard, unrouted
        // and under the browser's own identity. The reports a site asks for
        // on its network are sent beside all that hears, holds and names a
        // request.
        "--disable-features=IsolateSandboxedIframes,NetworkErrorLogging".to_owned(),
    ];
    // The front's leaf is trusted by its key alone, for this launch
    // alone: no blanket certificate-error switch, no trust store. The
    // switch needs `--user-data-dir`, which every launch passes.
    if let Some(spki) = pinned {
        argv.push(format!("--ignore-certificate-errors-spki-list={spki}"));
    }
    if let Some(proxy) = proxy {
        // The proxy's address and its bypass list; the credential is
        // never here (the browser ignores userinfo, and an argv is
        // readable by every process of the host). A hostname the run
        // maps never goes through a proxy: the proxy would resolve it
        // itself, around the resolver rules, so every mapped name and
        // `*.localhost` ride the bypass list beside the declared hosts.
        argv.push(format!("--proxy-server={}", proxy.url));
        let mut direct: Vec<String> = proxy
            .bypass
            .iter()
            .flat_map(|list| list.split([';', ',']))
            .map(str::to_owned)
            .collect();
        direct.push("*.localhost".to_owned());
        direct.extend(host_map.iter().map(|rule| rule.host().to_owned()));
        argv.push(format!("--proxy-bypass-list={}", direct.join(";")));
    }
    // Ported from fetchx: this launch answers navigator.webdriver true
    // without the switch (drive case solver-webdriver-marker); the
    // switch turns Blink's AutomationControlled off. A launch that
    // reports automation gets neither it nor challenge.rs's patch.
    if !automation_reported {
        argv.push("--disable-blink-features=AutomationControlled".to_owned());
    }
    if let Some(dir) = extension {
        // The three switches, as the extension-testing stack passes
        // them: since Chrome 126 a bare `--load-extension` mounts an
        // ephemeral copy that injects nothing, and
        // `--enable-unsafe-extension-debugging` is what makes it a real
        // install. `--disable-extensions-except` keeps the profile's
        // own blocklist from dismissing the unpacked directory.
        argv.push("--enable-unsafe-extension-debugging".to_owned());
        argv.push(format!("--disable-extensions-except={}", dir.display()));
        argv.push(format!("--load-extension={}", dir.display()));
    }
    let sandbox = if is_root() {
        argv.push("--no-sandbox".to_owned());
        "no-sandbox-euid0"
    } else {
        "default"
    };
    (argv, Some(sandbox))
}

/// The endpoint once chromium names it: the port file's first line is
/// the port, its second the browser websocket path.
pub(crate) fn endpoint(
    file: &Path,
    exited: &mut dyn FnMut() -> Option<ExitStatus>,
) -> Result<(String, std::net::SocketAddr), Error> {
    let started = Instant::now();
    let mut last = None;
    let (port, path) = loop {
        if let Ok(text) = fs::read_to_string(file) {
            match named(&text) {
                Some(pair) => break pair,
                // Chromium writes the file in place: a partial read is
                // not yet an answer.
                None => last = Some(text),
            }
        }
        if let Some(status) = exited() {
            return Err(Error::BackendLaunchFailed(format!(
                "the browser exited with {status} before naming its debug port"
            )));
        }
        if started.elapsed() >= READY_CAP {
            return Err(match last {
                Some(text) => Error::Protocol(format!(
                    "{} holds {:?}, not a port and a path",
                    file.display(),
                    text.trim()
                )),
                None => Error::BackendLaunchFailed(format!(
                    "{} named no debug port within {} ms",
                    file.display(),
                    READY_CAP.as_millis()
                )),
            });
        }
        std::thread::sleep(POLL);
    };
    let url = format!("ws://127.0.0.1:{port}{path}");
    let address = url
        .trim_start_matches("ws://")
        .split('/')
        .next()
        .unwrap_or_default()
        .parse()
        .map_err(|_| Error::Protocol(format!("{url:?} names no address")))?;
    Ok((url, address))
}

/// The port and path of a whole port file: a port number on the first
/// line and the browser's websocket path on the second. Chromium writes
/// no newline after the path, so the path's leading slash is what tells
/// a whole file from one still being written.
fn named(text: &str) -> Option<(String, String)> {
    let mut lines = text.lines();
    let (Some(port), Some(path), None) = (lines.next(), lines.next(), lines.next()) else {
        return None;
    };
    if port.parse::<u16>().is_err() || !path.starts_with('/') {
        return None;
    }
    Some((port.to_owned(), path.to_owned()))
}

fn is_root() -> bool {
    // SAFETY: geteuid only reads.
    (unsafe { libc::geteuid() } == 0)
}
