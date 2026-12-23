//! Attach: a browser somebody else started, reached over its own
//! loopback debugging endpoint. webprobe owns the targets it opens
//! there and nothing more: it never closes the browser, never signals
//! it, and never touches a target it did not open.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_lease::Class;

use crate::Error;
use crate::declare::Identity;
use crate::files::Files;
use crate::launch::{Driver, close_target_within};
use crate::session::CALL_TIMEOUT;
use crate::transport::{Event, Transport};

/// How long the endpoint may take to name its browser.
const DISCOVER_CAP: Duration = Duration::from_secs(5);
/// How much of its answer is read.
const DISCOVER_MAX: u64 = 64 * 1024;
/// How long one owned target may take to close as the run ends.
const RELEASE_CAP: Duration = Duration::from_secs(2);
/// How long a page the run did not ask for may take to name its address
/// before it closes: whoever types meanwhile types into it.
const NAMED_CAP: Duration = Duration::from_millis(100);
/// The address an unasked page showed, and whether it was there to close.
type Told = (Option<String>, bool);
/// How long the end goes on closing: a page may open one more meanwhile.
const RELEASE_MOST: Duration = Duration::from_secs(8);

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
    endpoint: Endpoint,
    url: Arc<str>,
    targets: Arc<Mutex<Targets>>,
    /// Held while a target is being created, and set once none may be:
    /// a run that ends meanwhile then knows of the target, or it is
    /// never made.
    ended: Arc<Mutex<bool>>,
    files: Files,
    /// The contexts the run made.
    contexts: Arc<Mutex<Vec<String>>>,
    /// The pages that opened unasked, closed: the address each showed.
    strays: Arc<Mutex<BTreeMap<String, Told>>>,
    /// Set while a page that opens may bring the file a `download` awaits.
    awaits_file: Arc<AtomicBool>,
    /// When the last unasked page was closed.
    last_stray: Arc<Mutex<Option<Instant>>>,
    /// The profile in use as the run began, by its context: left to the
    /// browser, each page would open in the one whose window was used last.
    profile: Option<Arc<str>>,
    /// The tab the person was at when it was last known, and the first of
    /// theirs in the browser's list then.
    front: Arc<Mutex<Option<(String, String)>>>,
}

struct Targets {
    /// The browser's word of each new target, which names its opener
    /// even when that is gone by the time it is read.
    created: Receiver<Event>,
    /// Open now, oldest first.
    open: Vec<String>,
    /// Every one there has been: a popup outlives its opener.
    ever: BTreeSet<String>,
}

/// Whether a script names the page's cookies. Not a sandbox: one that
/// spells them another way is not caught.
pub fn names_cookies(script: &str) -> bool {
    script.contains("document.cookie") || script.contains("cookieStore")
}

/// Why such a script does not run in an attached browser.
pub const NAMES_COOKIES: &str =
    "names the page's cookies, whose values stay out of the run's records";

impl Owned {
    /// Refuse a script that names cookies as it is about to run: a
    /// variable or a file may have brought the name past `vet`.
    pub(crate) fn refuse_cookies(&self, script: &str) -> Result<(), crate::page::PageError> {
        if names_cookies(script) {
            return Err(crate::page::PageError::AttachRefused(format!(
                "the script {NAMES_COOKIES}"
            )));
        }
        Ok(())
    }

    pub(crate) fn new(transport: Transport, endpoint: Endpoint, url: &str) -> Result<Self, Error> {
        let created = transport.subscribe("Target.targetCreated");
        // For this connection alone: nothing in the browser changes.
        transport.call(
            "Target.setDiscoverTargets",
            json!({ "discover": true }),
            None,
            RELEASE_CAP,
        )?;
        // A browser that does not say which profile that is has one.
        let profile = transport
            .call("Target.getBrowserContexts", json!({}), None, RELEASE_CAP)
            .ok()
            .and_then(|known| {
                let id = known.get("defaultBrowserContextId")?.as_str()?;
                Some(Arc::from(id))
            });
        let files = Files::default();
        Files::follow(&transport)?;
        let owned = Self {
            transport: transport.clone(),
            endpoint,
            url: url.into(),
            targets: Arc::new(Mutex::new(Targets {
                created,
                open: Vec::new(),
                ever: BTreeSet::new(),
            })),
            ended: Arc::default(),
            files: files.clone(),
            contexts: Arc::default(),
            strays: Arc::default(),
            last_stray: Arc::default(),
            awaits_file: Arc::default(),
            profile,
            front: Arc::default(),
        };
        owned.watch_strays();
        files.serve(owned.clone(), transport);
        Ok(owned)
    }

    /// Close each page a page of the run opens as the browser says so,
    /// between two steps and two commands too: it comes to the front, and
    /// what the person types would go to it.
    fn watch_strays(&self) {
        let created = self.transport.subscribe("Target.targetCreated");
        let owned = self.clone();
        std::thread::spawn(move || {
            while let Ok(event) = created.recv() {
                let info = |key: &str| {
                    let at = format!("/targetInfo/{key}");
                    event.params.pointer(&at).and_then(Value::as_str)
                };
                let (Some("page"), Some(target), Some(_)) =
                    (info("type"), info("targetId"), info("openerId"))
                else {
                    continue;
                };
                owned.adopt_created();
                if event.session_id.is_none()
                    && owned.opened(target)
                    && !owned.awaits_file.load(Ordering::SeqCst)
                {
                    owned.close_stray(target);
                }
            }
        });
    }

    /// Whether a page that opens now may bring an awaited file.
    pub(crate) fn await_file(&self, awaits: bool) {
        self.awaits_file.store(awaits, Ordering::SeqCst);
    }

    /// Close a page that opened unasked, once, and say what address it
    /// showed, and whether it was still there to close.
    pub(crate) fn close_stray(&self, target: &str) -> Told {
        let mut strays = self.strays.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(told) = strays.get(target) {
            return told.clone();
        }
        // Of many at once, only the first is waited for.
        let mut last = self
            .last_stray
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let burst = last.is_some_and(|last| last.elapsed() < NAMED_CAP * 5);
        let until = Instant::now() + if burst { Duration::ZERO } else { NAMED_CAP };
        let mut url = None;
        loop {
            let asked = json!({ "targetId": target });
            let Ok(info) = self
                .transport
                .call("Target.getTargetInfo", asked, None, RELEASE_CAP)
            else {
                break;
            };
            url = info
                .pointer("/targetInfo/url")
                .and_then(Value::as_str)
                .filter(|url| !url.is_empty())
                .map(str::to_owned);
            if url.is_some() || Instant::now() >= until {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let front = self.front();
        let closed = close_target_within(&self.transport, target, RELEASE_CAP).is_ok();
        if closed {
            self.remove(target);
        }
        if let Some(front) = front
            && !self.in_front(&front)
        {
            self.give_front_back(front);
        }
        *last = Some(Instant::now());
        strays.insert(target.to_owned(), (url.clone(), closed));
        (url, closed)
    }

    /// The person's tabs, by when each was last brought into view. A click
    /// into a window that stands in view already is not told.
    fn theirs(&self) -> Vec<String> {
        let mut tabs = self.tabs();
        self.adopt_created();
        tabs.retain(|id| !self.opened(id));
        tabs
    }

    /// Whether the browser went back to this tab by itself, as it does
    /// where the page that closed stood beside it: the cursor is then where
    /// the person had it, in the address bar too, while a tab brought to
    /// the front takes it into its page.
    fn in_front(&self, tab: &str) -> bool {
        let until = Instant::now() + NAMED_CAP;
        loop {
            if self.tabs().first().is_some_and(|first| first == tab) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Every tab of the browser, the one brought into view last first.
    fn tabs(&self) -> Vec<String> {
        const LIST_MAX: u64 = 8 << 20;
        let tabs = ask(self.endpoint, "/json/list", LIST_MAX)
            .ok()
            .and_then(|body| serde_json::from_slice::<Vec<Value>>(&body).ok());
        let text = |tab: &Value, key: &str| tab.get(key)?.as_str().map(str::to_owned);
        tabs.unwrap_or_default()
            .iter()
            .filter(|tab| text(tab, "type").as_deref() == Some("page"))
            .filter_map(|tab| text(tab, "id"))
            .collect()
    }

    /// Note which tab the person is at as a page of the run opens beside it:
    /// the browser opens one in the window in use.
    fn note_front(&self, page: &str) {
        let window = |target: &str| {
            let asked = json!({ "targetId": target });
            let answer =
                self.transport
                    .call("Browser.getWindowForTarget", asked, None, RELEASE_CAP);
            answer.ok()?.get("windowId")?.as_i64()
        };
        let Some(ours) = window(page) else {
            return;
        };
        let theirs = self.theirs();
        let beside = theirs.iter().find(|tab| window(tab) == Some(ours));
        if let (Some(tab), Some(first)) = (beside, theirs.first()) {
            *self.front.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((tab.clone(), first.clone()));
        }
    }

    /// The tab the person is at: the one noted, or the one they brought
    /// into view since.
    fn front(&self) -> Option<String> {
        let theirs = self.theirs();
        let first = theirs.first()?;
        let noted = self.front.lock().unwrap_or_else(PoisonError::into_inner);
        match &*noted {
            Some((tab, then)) if then == first && theirs.contains(tab) => Some(tab.clone()),
            _ => Some(first.clone()),
        }
    }

    /// Put the person's tab in front again, after a page of the run came
    /// there: the browser itself goes back to a tab of the same window
    /// alone, which may not be theirs.
    fn give_front_back(&self, tab: String) {
        let asked = json!({ "targetId": tab });
        let _ = self
            .transport
            .call("Target.activateTarget", asked, None, RELEASE_CAP);
        if let Some(first) = self.theirs().first() {
            *self.front.lock().unwrap_or_else(PoisonError::into_inner) = Some((tab, first.clone()));
        }
    }

    /// The context of the profile the run's unnamed pages open in.
    pub(crate) fn profile(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    /// chromium opens a page in the profile in use alone: say so of one it
    /// did not open since the person went over to another.
    pub(crate) fn elsewhere(&self, error: Error) -> Error {
        match (&error, self.profile()) {
            (Error::Protocol(said), Some(profile))
                if said.contains("Failed to find browser context") && said.contains(profile) =>
            {
                Error::Protocol(
                    "a window of another profile of the attached browser has been used since the \
                     run began, and a page opens in the profile in use alone: go back to a window \
                     of the first one and run again"
                        .to_owned(),
                )
            }
            _ => error,
        }
    }

    pub(crate) fn transport(&self) -> &Transport {
        &self.transport
    }

    /// Whether a page of the run holds `frame`, at any depth: a frame of
    /// another site is a target of its own, which names its parent.
    pub(crate) fn holds_frame(&self, frame: &str) -> bool {
        self.adopt_created();
        if self.opened(frame) {
            return true;
        }
        let all = json!({ "filter": [{}] });
        let Ok(answer) = self
            .transport
            .call("Target.getTargets", all, None, RELEASE_CAP)
        else {
            return false;
        };
        let targets = answer.get("targetInfos").and_then(Value::as_array);
        let targets = targets.map(Vec::as_slice).unwrap_or_default();
        let text = |info: &Value, key: &str| info.get(key)?.as_str().map(str::to_owned);
        let mut at = frame.to_owned();
        // As deep as targets there are.
        for _ in 0..targets.len() {
            let info = targets
                .iter()
                .find(|info| text(info, "targetId").as_deref() == Some(&at));
            let Some(up) = info
                .and_then(|info| text(info, "parentId").or_else(|| text(info, "parentFrameId")))
            else {
                return false;
            };
            if self.opened(&up) {
                return true;
            }
            at = up;
        }
        false
    }

    /// The files the run's pages save.
    pub(crate) fn files(&self) -> &Files {
        &self.files
    }

    /// Own a context the run made: its downloads are followed too.
    pub(crate) fn add_context(&self, context: &str) -> Result<(), Error> {
        self.files.follow_own(&self.transport, context)?;
        let mut contexts = self.contexts.lock().unwrap_or_else(PoisonError::into_inner);
        contexts.push(context.to_owned());
        Ok(())
    }

    pub(crate) fn remove_context(&self, context: &str) {
        let mut contexts = self.contexts.lock().unwrap_or_else(PoisonError::into_inner);
        contexts.retain(|known| known != context);
    }

    pub(crate) fn contexts(&self) -> Vec<String> {
        let contexts = self.contexts.lock().unwrap_or_else(PoisonError::into_inner);
        contexts.clone()
    }

    /// Create a target with `make` and own it, unless the run has ended.
    pub(crate) fn open(
        &self,
        make: impl FnOnce() -> Result<String, Error>,
    ) -> Result<String, Error> {
        let ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        if *ended {
            return Err(Error::BackendCrashed(
                "the run has ended, so no page opens in the attached browser".to_owned(),
            ));
        }
        let target = make()?;
        self.add(&target);
        self.note_front(&target);
        Ok(target)
    }

    /// Why a page of the run may not be sent to `url`, if it may not:
    /// only the web is, and never the browser's own debugging port,
    /// where an address alone closes a tab or lists them all. The port
    /// is refused on every host, since many spellings name this machine.
    pub(crate) fn refuses(&self, url: &str) -> Option<String> {
        // As a browser reads an address: these three are dropped.
        let url: String = url
            .trim()
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect();
        let (scheme, rest) = url.split_once(':')?;
        match scheme.to_ascii_lowercase().as_str() {
            "http" | "https" => {}
            "data" => return None,
            "about" if rest == "blank" || rest.starts_with("blank#") => return None,
            _ => {
                return Some(format!(
                    "a page in an attached browser goes to http, https, data and about:blank \
                     addresses alone, not to {scheme}:"
                ));
            }
        }
        let port = crate::hostguard::port_of(&url);
        (port == Some(self.endpoint.0.port())).then(|| {
            format!(
                "port {} is the attached browser's debugging port, which closes and lists its \
                 tabs; no page of the run goes there",
                self.endpoint.0.port()
            )
        })
    }

    /// The guard its pages are opened under.
    pub(crate) fn guard(&self) -> Arc<crate::hostguard::HostGuard> {
        Arc::new(crate::hostguard::HostGuard::of_port(self.endpoint.0.port()))
    }

    fn list(&self) -> std::sync::MutexGuard<'_, Targets> {
        self.targets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn add(&self, target: &str) {
        let mut list = self.list();
        list.ever.insert(target.to_owned());
        if !list.open.iter().any(|known| known == target) {
            list.open.push(target.to_owned());
        }
    }

    pub(crate) fn remove(&self, target: &str) {
        self.list().open.retain(|known| known != target);
    }

    /// Whether the run opened `target` at some point.
    pub(crate) fn opened(&self, target: &str) -> bool {
        self.list().ever.contains(target)
    }

    /// Close every target still open, newest first, the popups its
    /// pages opened among them, and open no more. Each close is bounded,
    /// and one that fails does not stop the next. A target leaves the
    /// list as it is closed, not before: a signal that lands meanwhile
    /// finds the rest. A connection that ended, by a message past what
    /// webprobe reads, is made once more for it.
    pub fn release(&self) {
        self.end();
        let mut stopped = false;
        let mut again: Option<Transport> = None;
        // A page may open one more while the others close, and a busy
        // browser may be slow to say that one did.
        let until = Instant::now() + RELEASE_MOST;
        while Instant::now() < until {
            if again.as_ref().is_some_and(|again| again.dead().is_some()) {
                return;
            }
            let transport = match &again {
                Some(transport) => transport,
                None if self.transport.dead().is_none() => &self.transport,
                None => match Transport::connect(&self.url, self.endpoint.0) {
                    Ok(fresh) => again.insert(fresh),
                    Err(_) => return,
                },
            };
            self.adopt_created();
            self.adopt_listed(transport);
            if !std::mem::replace(&mut stopped, true) {
                self.files.stop(self, transport);
                self.files.tidy();
            }
            let targets = self.list().open.clone();
            if targets.is_empty() {
                if self.standing(transport) {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                break;
            }
            for target in targets.iter().rev() {
                let closed = close_target_within(transport, target, RELEASE_CAP);
                if closed.is_err() && transport.dead().is_some() {
                    break;
                }
                self.remove(target);
            }
        }
    }

    /// Whether the browser still lists a tab of the run's; each such one
    /// is open again.
    fn standing(&self, transport: &Transport) -> bool {
        let listed = listed(transport);
        let mut left = false;
        for (target, _) in &listed {
            if self.opened(target) {
                self.add(target);
                left = true;
            }
        }
        left
    }

    /// Let no further target be created, waiting for one that is, as
    /// long as its call may take.
    fn end(&self) {
        let until = Instant::now() + CALL_TIMEOUT;
        loop {
            match self.ended.try_lock() {
                Ok(mut ended) => *ended = true,
                Err(TryLockError::Poisoned(poisoned)) => *poisoned.into_inner() = true,
                Err(TryLockError::WouldBlock) if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(TryLockError::WouldBlock) => {}
            }
            return;
        }
    }

    /// Own every page a page of the run has opened, by the browser's
    /// word of each as it was made: the order they come in puts an
    /// opener before what it opened.
    pub(crate) fn adopt_created(&self) {
        let mut list = self.list();
        while let Ok(event) = list.created.try_recv() {
            if event.session_id.is_some() {
                continue;
            }
            let info = |key: &str| {
                event
                    .params
                    .pointer(&format!("/targetInfo/{key}"))
                    .and_then(Value::as_str)
            };
            let (Some("page"), Some(target), Some(opener)) =
                (info("type"), info("targetId"), info("openerId"))
            else {
                continue;
            };
            if list.ever.contains(opener) && list.ever.insert(target.to_owned()) {
                list.open.push(target.to_owned());
            }
        }
    }

    /// The same from the browser's list of what is open now, for what
    /// was made while no connection stood.
    fn adopt_listed(&self, transport: &Transport) {
        let pairs = listed(transport);
        while let Some((target, _)) = pairs
            .iter()
            .find(|(target, opener)| self.opened(opener) && !self.opened(target))
        {
            self.add(target);
        }
    }
}

/// The browser's open tabs, each with the one that opened it: `""` where
/// none did. Empty when it does not answer.
fn listed(transport: &Transport) -> Vec<(String, String)> {
    let answer = transport
        .call("Target.getTargets", json!({}), None, RELEASE_CAP)
        .unwrap_or_default();
    let text = |info: &Value, key: &str| Some(info.get(key)?.as_str()?.to_owned());
    answer
        .get("targetInfos")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|info| info.get("type").and_then(Value::as_str) == Some("page"))
        .filter_map(|info| {
            Some((
                text(info, "targetId")?,
                text(info, "openerId").unwrap_or_default(),
            ))
        })
        .collect()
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
    let owned = Owned::new(transport.clone(), endpoint, &url)?;
    Ok(Driver::attached(transport, url, owned, identity, proof))
}

/// The browser websocket's path, as `/json/version` names it.
fn discover(endpoint: Endpoint) -> Result<String, Error> {
    let failed = |why: String| {
        Error::BackendLaunchFailed(format!(
            "no browser to attach to at {endpoint}: {why}; start the browser with \
             --remote-debugging-port and a --user-data-dir of its own"
        ))
    };
    let body =
        ask(endpoint, "/json/version", DISCOVER_MAX).map_err(|error| failed(error.to_string()))?;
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

/// `GET path`, bounded in time and size, on a socket of its
/// own: no proxy of the environment's stands between.
fn ask(endpoint: Endpoint, path: &str, most: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Error as IoError, ErrorKind};
    let until = Instant::now() + DISCOVER_CAP;
    let mut stream = TcpStream::connect_timeout(&endpoint.0, DISCOVER_CAP)?;
    stream.set_write_timeout(Some(DISCOVER_CAP))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {endpoint}\r\nConnection: close\r\n\r\n"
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
        if bytes.len() as u64 > most {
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
        return Err(bad(format!("it answered {status:?}")));
    }
    let length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .ok_or_else(|| bad("the answer named no length".to_owned()))?;
    let body = &bytes[at + 4..];
    Ok((body.len() >= length).then(|| body[..length].to_vec()))
}
