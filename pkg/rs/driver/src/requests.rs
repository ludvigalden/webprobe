//! What an `expect-no-request` block hears: every request the page sends,
//! from its own document, a frame of another site, a worker, a socket or a
//! tab it opens. The browser tells each of these in a place of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::page::PageError;
use crate::session::{CALL_TIMEOUT, Session};
use crate::transport::Event;

const POLL: Duration = Duration::from_millis(20);

pub(crate) struct Asked {
    pub(crate) url: String,
    pub(crate) method: String,
    /// The browser's word for it, `document` for a tab's address.
    pub(crate) kind: String,
    /// Whether that is the coarser word it has for a request it pauses.
    paused: bool,
}

impl Asked {
    fn new(url: String, method: String, kind: &str) -> Self {
        Self {
            url,
            method,
            kind: kind.to_owned(),
            paused: false,
        }
    }

    /// The request of a paused one's event.
    fn paused(event: &Event) -> Self {
        let said = |at: &str| {
            let said = event.params.pointer(at).and_then(Value::as_str);
            said.unwrap_or_default().to_owned()
        };
        Self {
            url: said("/request/url"),
            method: said("/request/method"),
            kind: said("/resourceType"),
            paused: true,
        }
    }

    /// Whether it is of this kind. A paused `fetch` is told as an `xhr`,
    /// and a picture asked for as its page is left as a `ping`.
    pub(crate) fn is(&self, kind: &str) -> bool {
        let also: &[&str] = match self.kind.as_str() {
            "XHR" if self.paused => &["fetch"],
            "Ping" if self.paused => &["image"],
            _ => &[],
        };
        self.kind.eq_ignore_ascii_case(kind)
            || also.iter().any(|also| also.eq_ignore_ascii_case(kind))
    }
}

/// The requests the browser paused. It says of each by which id its network
/// domain tells of it, and of one that domain keeps to itself, sent as its
/// document is left, by none.
#[derive(Default)]
pub(crate) struct Paused {
    /// Those whose telling is still to come, by that id and their address.
    waiting: BTreeMap<(String, String), (Instant, Asked)>,
    /// Those told before they were paused.
    told: BTreeSet<(String, String)>,
}

/// How long the network domain may take to tell of a paused request. It
/// tells of nearly every one before the pause.
const TELLS: Duration = Duration::from_millis(250);

impl Paused {
    /// The network domain told of the request `id`.
    pub(crate) fn told(&mut self, id: &str, url: &str) {
        let key = (id.to_owned(), url.to_owned());
        if self.waiting.remove(&key).is_none() {
            self.told.insert(key);
        }
    }

    /// A request was paused: itself, where nothing else tells of it.
    pub(crate) fn paused(&mut self, event: &Event) -> Option<Asked> {
        let asked = Asked::paused(event);
        let id = event.params.get("networkId").and_then(Value::as_str);
        let Some(id) = id else {
            return Some(asked);
        };
        let key = (id.to_owned(), asked.url.clone());
        if !self.told.remove(&key) {
            self.waiting.insert(key, (Instant::now(), asked));
        }
        None
    }

    /// Whether one still waits that may yet be told of.
    pub(crate) fn unsettled(&self) -> bool {
        self.waiting
            .values()
            .any(|(since, _)| since.elapsed() < TELLS)
    }

    /// The next that was not told of in time, or that is not yet, where no
    /// more is waited for.
    pub(crate) fn untold(&mut self, now: bool) -> Option<Asked> {
        let late = |(_, (since, _)): &(&(String, String), &(Instant, Asked))| {
            now || since.elapsed() >= TELLS
        };
        let key = self.waiting.iter().find(late)?.0.clone();
        self.waiting.remove(&key).map(|(_, asked)| asked)
    }
}

/// The request watch an `expect-no-request` container armed.
pub(crate) struct RequestWatch {
    events: Receiver<Event>,
    session: Session,
    /// The tabs the page opened since.
    tabs: BTreeSet<String>,
    /// The session of each, where it has one, its target, and the request
    /// for the address it was opened at.
    heard: BTreeMap<String, (String, Option<String>)>,
    held: Option<Held>,
    /// The addresses the page asked for since.
    asked: BTreeSet<String>,
    /// The addresses forms were sent to, whose answers are yet to come.
    sent: BTreeSet<String>,
    paused: Paused,
    /// The session the context's shared and service workers are kin of, and
    /// the service workers it had.
    workers: Option<(Session, crate::workers::Services)>,
    /// How many frames of other sites the page had seen leave.
    left: usize,
}

impl RequestWatch {
    /// `tabs` says that a tab may be held at its start until it is heard.
    pub(crate) fn arm(
        session: &Session,
        workers: Option<(Session, crate::workers::Services)>,
        tabs: bool,
    ) -> Result<Self, PageError> {
        let events = session.transport().subscribe_all(&[
            "Network.requestWillBeSent",
            "Network.webSocketCreated",
            "Network.webTransportCreated",
            "Fetch.requestPaused",
            "Page.downloadWillBegin",
            "Target.attachedToTarget",
            "Target.targetCreated",
            "Target.targetInfoChanged",
        ]);
        Ok(Self {
            events,
            session: session.clone(),
            tabs: BTreeSet::new(),
            heard: BTreeMap::new(),
            held: tabs.then(|| Held::start(session)).transpose()?,
            asked: BTreeSet::new(),
            sent: BTreeSet::new(),
            paused: Paused::default(),
            workers,
            left: session.frames.lock().unwrap().left,
        })
    }

    /// How many tabs opened without coming to an address.
    pub(crate) fn unheard(&self) -> usize {
        self.tabs.len()
    }

    /// How many frames of other sites left the page since the arm.
    pub(crate) fn frames_left(&self) -> usize {
        let left = self.session.frames.lock().unwrap().left;
        left.saturating_sub(self.left)
    }

    /// The next request of the page that came since the arm; `over` says
    /// that no more is waited for.
    pub(crate) fn next(&mut self, over: bool) -> Option<Asked> {
        self.heard().or_else(|| self.paused.untold(over))
    }

    fn heard(&mut self) -> Option<Asked> {
        while let Ok(event) = self.events.try_recv() {
            let said = |at: &str| {
                let said = event.params.pointer(at).and_then(Value::as_str);
                said.unwrap_or_default().to_owned()
            };
            if event.method == "Target.attachedToTarget" {
                let opener = said("/targetInfo/openerId");
                if event.session_id.is_none() && opener == self.session.target_id.as_str() {
                    let tab = said("/targetInfo/targetId");
                    self.heard.insert(said("/sessionId"), (tab, None));
                }
                let service = self.workers.as_mut().and_then(|(_, had)| had.asked(&event));
                if let Some(url) = service {
                    return Some(Asked::new(url, "GET".to_owned(), "script"));
                }
                continue;
            }
            // Of a tab, the address it goes to and each it is sent on to.
            let tab = event.session_id.as_ref();
            if let Some((tab, first)) = tab.and_then(|id| self.heard.get_mut(id)) {
                let its = event.method == "Network.requestWillBeSent"
                    && said("/type") == "Document"
                    && said("/frameId") == *tab;
                if its && *first.get_or_insert_with(|| said("/requestId")) == said("/requestId") {
                    return Some(Asked::new(
                        said("/request/url"),
                        said("/request/method"),
                        "document",
                    ));
                }
                continue;
            }
            if event.method.starts_with("Target.target") {
                let tab = said("/targetInfo/targetId");
                if event.method == "Target.targetCreated"
                    && said("/targetInfo/openerId") == self.session.target_id.as_str()
                {
                    self.tabs.insert(tab.clone());
                }
                let url = said("/targetInfo/url");
                if url.starts_with("http") && self.tabs.remove(&tab) {
                    return Some(Asked::new(url, "GET".to_owned(), "document"));
                }
                continue;
            }
            let workers = self.workers.as_ref();
            if !self.session.hears(&event) && !workers.is_some_and(|(all, _)| all.hears(&event)) {
                continue;
            }
            if event.method == "Fetch.requestPaused" {
                let Some(asked) = self.paused.paused(&event) else {
                    continue;
                };
                return Some(asked);
            }
            if event.method == "Network.webSocketCreated" {
                return Some(Asked::new(said("/url"), "GET".to_owned(), "websocket"));
            }
            if event.method == "Network.webTransportCreated" {
                let kind = "webtransport";
                return Some(Asked::new(said("/url"), "CONNECT".to_owned(), kind));
            }
            // The request of a `download` link is told by its file alone.
            if event.method == "Page.downloadWillBegin" {
                let url = said("/url");
                // What a form sent brings its answer, and asks for nothing.
                if !url.starts_with("http") || self.asked.contains(&url) || self.sent.remove(&url) {
                    continue;
                }
                return Some(Asked::new(url, "GET".to_owned(), "document"));
            }
            self.paused.told(&said("/requestId"), &said("/request/url"));
            if said("/request/method") == "GET" {
                self.asked.insert(said("/request/url"));
            } else if said("/type") == "Document" {
                self.sent.insert(said("/request/url"));
            }
            return Some(Asked::new(
                said("/request/url"),
                said("/request/method"),
                &said("/type"),
            ));
        }
        None
    }
}

impl Drop for RequestWatch {
    fn drop(&mut self) {
        if let Some(held) = self.held.take() {
            held.end();
        }
    }
}

/// The browser's new tabs, each held at its start until its requests are
/// told, whoever opened it.
struct Held {
    session: Session,
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

impl Held {
    fn start(session: &Session) -> Result<Self, PageError> {
        let events = session.subscribe("Target.attachedToTarget");
        let stop = Arc::new(AtomicBool::new(false));
        let (page, stopped) = (session.clone(), Arc::clone(&stop));
        let hold = crate::workers::Hold::new(session.transport());
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::Acquire) {
                let Ok(event) = events.recv_timeout(POLL) else {
                    continue;
                };
                let said = |at: &str| event.params.pointer(at).and_then(Value::as_str);
                let (None, Some(tab)) = (&event.session_id, said("/sessionId")) else {
                    continue;
                };
                let send = |method| page.transport().send(method, json!({}), Some(tab));
                if said("/targetInfo/openerId") == Some(page.target_id.as_str()) {
                    let _ = send("Network.enable");
                }
                let _ = send("Runtime.runIfWaitingForDebugger");
                hold.done(said("/targetInfo/targetId").unwrap_or_default());
            }
        });
        let held = Self {
            session: session.clone(),
            stop,
            thread,
        };
        match held.hold(true) {
            Ok(_) => Ok(held),
            Err(error) => {
                held.end();
                Err(PageError::Backend(error))
            }
        }
    }

    fn hold(&self, on: bool) -> Result<Value, crate::Error> {
        let attach = crate::popup::auto_attach(on);
        let transport = self.session.transport();
        transport.call("Target.setAutoAttach", attach, None, CALL_TIMEOUT)
    }

    /// The hold ends before the thread that releases does.
    fn end(self) {
        let _ = self.hold(false);
        self.stop.store(true, Ordering::Release);
        let _ = self.thread.join();
    }
}
