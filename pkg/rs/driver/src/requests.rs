//! What an `expect-no-request` block hears: every request the page sends,
//! from its own document, a frame of another site, a worker, a socket or a
//! tab it opens. The browser tells each of these in a place of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::time::Duration;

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
}

impl RequestWatch {
    /// `tabs` says that a tab may be held at its start until it is heard.
    pub(crate) fn arm(session: &Session, tabs: bool) -> Result<Self, PageError> {
        let events = session.transport().subscribe_all(&[
            "Network.requestWillBeSent",
            "Network.webSocketCreated",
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
        })
    }

    /// How many tabs opened without coming to an address.
    pub(crate) fn unheard(&self) -> usize {
        self.tabs.len()
    }

    /// The next request of the page that came since the arm.
    pub(crate) fn next(&mut self) -> Option<Asked> {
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
                continue;
            }
            // Of a tab, the address it goes to and each it is sent on to.
            let tab = event.session_id.as_ref();
            if let Some((tab, first)) = tab.and_then(|id| self.heard.get_mut(id)) {
                let its = event.method == "Network.requestWillBeSent"
                    && said("/type") == "Document"
                    && said("/frameId") == *tab;
                if its && *first.get_or_insert_with(|| said("/requestId")) == said("/requestId") {
                    return Some(Asked {
                        url: said("/request/url"),
                        method: said("/request/method"),
                        kind: "document".to_owned(),
                    });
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
                    return Some(Asked {
                        url,
                        method: "GET".to_owned(),
                        kind: "document".to_owned(),
                    });
                }
                continue;
            }
            if !self.session.hears(&event) {
                continue;
            }
            if event.method == "Network.webSocketCreated" {
                return Some(Asked {
                    url: said("/url"),
                    method: "GET".to_owned(),
                    kind: "websocket".to_owned(),
                });
            }
            // The request of a `download` link is told by its file alone.
            if event.method == "Page.downloadWillBegin" {
                let url = said("/url");
                // What a form sent brings its answer, and asks for nothing.
                if !url.starts_with("http") || self.asked.contains(&url) || self.sent.remove(&url) {
                    continue;
                }
                return Some(Asked {
                    url,
                    method: "GET".to_owned(),
                    kind: "document".to_owned(),
                });
            }
            if said("/request/method") == "GET" {
                self.asked.insert(said("/request/url"));
            } else if said("/type") == "Document" {
                self.sent.insert(said("/request/url"));
            }
            return Some(Asked {
                url: said("/request/url"),
                method: said("/request/method"),
                kind: said("/type"),
            });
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
