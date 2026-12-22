//! Attach: a browser somebody else started, reached over its own
//! loopback debugging endpoint. webprobe owns the targets it opens
//! there and nothing more: it never closes the browser, never signals
//! it, and never touches a target it did not open.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_lease::Class;

use crate::Error;
use crate::declare::Identity;
use crate::launch::{Driver, close_target_within};
use crate::transport::Transport;

/// How long the endpoint may take to name its browser.
const DISCOVER_CAP: Duration = Duration::from_secs(5);
/// How much of its answer is read.
const DISCOVER_MAX: u64 = 64 * 1024;
/// How long one owned target may take to close as the run ends.
const RELEASE_CAP: Duration = Duration::from_secs(2);

/// A browser's debugging endpoint on this machine: a loopback address,
/// written as one, and a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint(SocketAddr);

impl Endpoint {
    /// Parse `127.0.0.1:9222` or `[::1]:9222`. A hostname is refused,
    /// `localhost` with it: what a name resolves to is not the caller's
    /// to see.
    pub fn parse(word: &str) -> Result<Self, String> {
        let refuse = |why: &str| {
            format!(
                "invalid value `{word}`: {why}; expected a loopback address and port, for \
                 example 127.0.0.1:9222"
            )
        };
        let address: SocketAddr = word
            .parse()
            .map_err(|_| refuse("not an IP address and port"))?;
        let loopback = match address.ip() {
            IpAddr::V4(ip) => ip.is_loopback(),
            IpAddr::V6(ip) => ip.is_loopback(),
        };
        if !loopback {
            return Err(refuse("not a loopback address"));
        }
        if address.port() == 0 {
            return Err(refuse("port 0 names no endpoint"));
        }
        Ok(Self(address))
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The targets a run opened in a browser it attached to, shared with
/// whoever must close them when the run ends out of turn.
#[derive(Clone)]
pub struct Owned {
    transport: Transport,
    targets: Arc<Mutex<Targets>>,
}

#[derive(Default)]
struct Targets {
    /// Open now, oldest first.
    open: Vec<String>,
    /// Every one there has been: a popup outlives its opener.
    ever: BTreeSet<String>,
}

impl Owned {
    pub(crate) fn new(transport: Transport) -> Self {
        Self {
            transport,
            targets: Arc::default(),
        }
    }

    fn list(&self) -> std::sync::MutexGuard<'_, Targets> {
        self.targets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn add(&self, target: &str) {
        let mut list = self.list();
        list.ever.insert(target.to_owned());
        list.open.push(target.to_owned());
    }

    pub(crate) fn remove(&self, target: &str) {
        self.list().open.retain(|known| known != target);
    }

    /// Whether the run opened `target` at some point.
    pub(crate) fn opened(&self, target: &str) -> bool {
        self.list().ever.contains(target)
    }

    /// Close every target still open, newest first, the popups its
    /// pages opened among them. Each close is bounded, and one that
    /// fails does not stop the next.
    pub fn release(&self) {
        self.adopt_popups();
        let targets = std::mem::take(&mut self.list().open);
        for target in targets.iter().rev() {
            let _ = close_target_within(&self.transport, target, RELEASE_CAP);
        }
    }

    /// Own every page a page of the run opened, and what those opened.
    fn adopt_popups(&self) {
        let Ok(answer) = self
            .transport
            .call("Target.getTargets", json!({}), None, RELEASE_CAP)
        else {
            return;
        };
        let pairs: Vec<(&str, &str)> = answer
            .get("targetInfos")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter(|info| info.get("type").and_then(Value::as_str) == Some("page"))
            .filter_map(|info| {
                Some((
                    info.get("targetId")?.as_str()?,
                    info.get("openerId")?.as_str()?,
                ))
            })
            .collect();
        while let Some((target, _)) = pairs
            .iter()
            .find(|(target, opener)| self.opened(opener) && !self.opened(target))
        {
            self.add(target);
        }
    }
}

/// Attach to the browser listening at `endpoint`. The websocket is
/// opened to `endpoint` itself, whatever host the browser's answer
/// names.
pub fn attach(endpoint: Endpoint) -> Result<Driver, Error> {
    let path = discover(endpoint)?;
    let url = format!("ws://{endpoint}{path}");
    let transport = Transport::connect(&url, endpoint.0)?;
    let proof = transport.call(
        "Browser.getVersion",
        json!({}),
        None,
        Duration::from_secs(5),
    )?;
    let product = proof
        .get("product")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // `Chrome/148.0.7778.96`, or `HeadlessChrome/…`: the version is the
    // word a `--version` line carries.
    let identity = Identity::from_line(Class::Full, &product.replace('/', " "));
    Ok(Driver::attached(transport, url, identity, proof))
}

/// The browser websocket's path, as `/json/version` names it.
fn discover(endpoint: Endpoint) -> Result<String, Error> {
    let failed = |why: String| {
        Error::BackendLaunchFailed(format!(
            "no browser to attach to at {endpoint}: {why}; start the browser with \
             --remote-debugging-port and a --user-data-dir of its own"
        ))
    };
    let body = ask(endpoint).map_err(|error| failed(error.to_string()))?;
    let answer: Value = serde_json::from_slice(&body)
        .map_err(|_| failed("/json/version answered no JSON".to_owned()))?;
    let named = answer
        .get("webSocketDebuggerUrl")
        .and_then(Value::as_str)
        .ok_or_else(|| failed("/json/version named no webSocketDebuggerUrl".to_owned()))?;
    let path = named
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
        .filter(|path| {
            path.strip_prefix("/devtools/browser/").is_some_and(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        })
        .ok_or_else(|| failed("/json/version named no browser websocket".to_owned()))?;
    Ok(path.to_owned())
}

/// `GET /json/version`, bounded in time and size, on a socket of its
/// own: no proxy of the environment's stands between.
fn ask(endpoint: Endpoint) -> std::io::Result<Vec<u8>> {
    use std::io::{Error as IoError, ErrorKind};
    let until = Instant::now() + DISCOVER_CAP;
    let mut stream = TcpStream::connect_timeout(&endpoint.0, DISCOVER_CAP)?;
    stream.set_write_timeout(Some(DISCOVER_CAP))?;
    write!(
        stream,
        "GET /json/version HTTP/1.1\r\nHost: {endpoint}\r\nConnection: close\r\n\r\n"
    )?;
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        if let Some(body) = body_of(&bytes)? {
            return Ok(body);
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(IoError::new(ErrorKind::TimedOut, "no whole answer in time"));
        }
        stream.set_read_timeout(Some(left))?;
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(IoError::new(
                ErrorKind::UnexpectedEof,
                "the answer ended early",
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
        if bytes.len() as u64 > DISCOVER_MAX {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                "the answer is too long",
            ));
        }
    }
}

/// The body of a whole 200 answer that names its length, `None` while
/// more is to come.
fn body_of(bytes: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::{Error as IoError, ErrorKind};
    let Some(at) = bytes.windows(4).position(|four| four == b"\r\n\r\n") else {
        return Ok(None);
    };
    let bad = |why: String| IoError::new(ErrorKind::InvalidData, why);
    let head = String::from_utf8_lossy(&bytes[..at]);
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    if status.split(' ').nth(1) != Some("200") {
        return Err(bad(format!("/json/version answered {status:?}")));
    }
    let length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .ok_or_else(|| bad("/json/version named no length".to_owned()))?;
    let body = &bytes[at + 4..];
    Ok((body.len() >= length).then(|| body[..length].to_vec()))
}
