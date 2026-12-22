//! What an `expect-no-request` block hears: every request the page sends,
//! from its own document, a frame of another site, a worker, a socket or a
//! tab it opens. The browser tells each of these in a place of its own.

use std::collections::BTreeSet;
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
    /// Their sessions, where they have one.
    heard: BTreeSet<String>,
    held: Option<Held>,
}

impl RequestWatch {
    /// `tabs` says that a tab may be held at its start until it is heard.
    pub(crate) fn arm(session: &Session, tabs: bool) -> Result<Self, PageError> {
        let events = session.transport().subscribe_all(&[
            "Network.requestWillBeSent",
            "Network.webSocketCreated",
            "Target.attachedToTarget",
            "Target.targetCreated",
            "Target.targetInfoChanged",
        ]);
        Ok(Self {
            events,
            session: session.clone(),
            tabs: BTreeSet::new(),
            heard: BTreeSet::new(),
            held: tabs.then(|| Held::start(session)).transpose()?,
        })
    }

    /// A `popup` block holds and releases the tabs from here on.
    pub(crate) fn leave_tabs(&self) {
        if let Some(held) = &self.held {
            held.ours.store(false, Ordering::Release);
        }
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
                    self.heard.insert(said("/sessionId"));
                }
                continue;
            }
            // Of a tab, the address it goes to and each it is sent on to.
            let tab = event.session_id.as_ref();
            if tab.is_some_and(|id| self.heard.contains(id)) {
                if event.method == "Network.requestWillBeSent" && said("/type") == "Document" {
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
                if self.tabs.contains(&tab) && url.starts_with("http") {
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
    /// Whether a tab is this watch's to release.
    ours: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

impl Held {
    fn start(session: &Session) -> Result<Self, PageError> {
        let events = session.subscribe("Target.attachedToTarget");
        let ours = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let (page, releases, stopped) = (session.clone(), Arc::clone(&ours), Arc::clone(&stop));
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
                if releases.load(Ordering::Acquire) {
                    let _ = send("Runtime.runIfWaitingForDebugger");
                }
            }
        });
        let held = Self {
            session: session.clone(),
            ours,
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
        if self.ours.load(Ordering::Acquire) {
            let _ = self.hold(false);
        }
        self.stop.store(true, Ordering::Release);
        let _ = self.thread.join();
    }
}
