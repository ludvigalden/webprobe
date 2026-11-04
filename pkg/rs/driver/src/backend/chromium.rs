//! The full-class backend: a headless chromium speaking CDP on a port
//! it chooses and names in `DevToolsActivePort`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use crate::Error;

/// How long the port file may take to appear.
const READY_CAP: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(200);

/// The chromium arguments: headless, an ephemeral debug port named in
/// the port file, a per-run profile; the binary itself is the program.
/// `--no-sandbox` is passed only when the caller runs as root, where
/// chromium's sandbox cannot work; the run record declares the posture
/// either way.
pub(crate) fn argv(home: &Path) -> (Vec<String>, Option<&'static str>) {
    let mut argv = vec![
        "--headless=new".to_owned(),
        "--remote-debugging-port=0".to_owned(),
        format!("--user-data-dir={}", profile(home).display()),
        // `*.localhost` is loopback by construction, never by resolver
        // luck: the mapping pins every such host to loopback, ports
        // untouched.
        "--host-resolver-rules=MAP *.localhost 127.0.0.1".to_owned(),
    ];
    let sandbox = if is_root() {
        argv.push("--no-sandbox".to_owned());
        "no-sandbox-euid0"
    } else {
        "default"
    };
    (argv, Some(sandbox))
}

/// The per-run profile directory chromium is told to use; its
/// `DevToolsActivePort` names the debug endpoint once it binds.
pub(crate) fn profile(home: &Path) -> PathBuf {
    home.join("profile")
}

/// The endpoint once chromium names it: the port file's first line is
/// the port, its second the browser websocket path.
pub(crate) fn endpoint(
    file: &Path,
    exited: &mut dyn FnMut() -> Option<ExitStatus>,
) -> Result<(String, std::net::SocketAddr), Error> {
    let started = Instant::now();
    let text = loop {
        if let Ok(text) = fs::read_to_string(file) {
            break text;
        }
        if let Some(status) = exited() {
            return Err(Error::BackendLaunchFailed(format!(
                "the browser exited with {status} before naming its debug port"
            )));
        }
        if started.elapsed() >= READY_CAP {
            return Err(Error::BackendLaunchFailed(format!(
                "{} named no debug port within {} ms",
                file.display(),
                READY_CAP.as_millis()
            )));
        }
        std::thread::sleep(POLL);
    };
    let mut lines = text.lines();
    let (Some(port), Some(path), None) = (lines.next(), lines.next(), lines.next()) else {
        return Err(Error::Protocol(format!(
            "{} holds {:?}, not a port and a path",
            file.display(),
            text.trim()
        )));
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

fn is_root() -> bool {
    // SAFETY: geteuid only reads.
    (unsafe { libc::geteuid() } == 0)
}
