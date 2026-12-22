//! What an `expect-no-request` block hears: every request the page sends,
//! from its own document, a frame of another site, a worker, a socket or a
//! tab it opens. The browser tells each of these in a place of its own.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::context::worker_auto_attach;
use crate::page::PageError;
use crate::session::{CALL_TIMEOUT, Session};
use crate::transport::{Event, Sent};

/// How long a frame or a worker that runs already may take to say that it
/// tells its requests from now on.
const HEARD: Duration = Duration::from_secs(1);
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
    /// The page's session, and those of its frames and workers.
    family: BTreeSet<String>,
    /// The tabs the page opened since.
    tabs: BTreeSet<String>,
    /// Their sessions, where they have one.
    heard: BTreeSet<String>,
    follow: Option<Follow>,
}

impl RequestWatch {
    /// `identity` says that a watch of its own attaches the page's workers
    /// and releases them, `tabs` that a tab may be held at its start until
    /// it is heard.
    pub(crate) fn arm(
        session: &Session,
        light: bool,
        identity: bool,
        tabs: bool,
    ) -> Result<Self, PageError> {
        let events = session.transport().subscribe_all(&[
            "Network.requestWillBeSent",
            "Network.webSocketCreated",
            "Target.attachedToTarget",
            "Target.targetCreated",
            "Target.targetInfoChanged",
        ]);
        // The light engine has neither workers nor frames of their own.
        let follow = (!light)
            .then(|| Follow::start(session, identity, tabs))
            .transpose()?;
        Ok(Self {
            events,
            session: session.clone(),
            family: BTreeSet::from([session.session_id.clone()]),
            tabs: BTreeSet::new(),
            heard: BTreeSet::new(),
            follow,
        })
    }

    /// A `popup` block holds and releases the tabs from here on.
    pub(crate) fn leave_tabs(&self) {
        if let Some(follow) = &self.follow {
            follow.tabs.store(false, Ordering::Release);
        }
    }

    /// The next request of the page that came since the arm.
    pub(crate) fn next(&mut self) -> Option<Asked> {
        while let Ok(event) = self.events.try_recv() {
            let said = |at: &str| {
                let said = event.params.pointer(at).and_then(Value::as_str);
                said.unwrap_or_default().to_owned()
            };
            if event.method == "Target.attachedToTarget" && event.session_id.is_none() {
                if said("/targetInfo/openerId") == self.session.target_id.as_str() {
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
            let ours = event.session_id.as_deref().is_none_or(|id| {
                self.family.contains(id) || self.session.workers.lock().unwrap().contains(id)
            });
            if !ours {
                continue;
            }
            match event.method.as_str() {
                "Target.attachedToTarget" => {
                    if matches!(&*said("/targetInfo/type"), "iframe" | "worker") {
                        self.family.insert(said("/sessionId"));
                    }
                }
                "Network.webSocketCreated" => {
                    return Some(Asked {
                        url: said("/url"),
                        method: "GET".to_owned(),
                        kind: "websocket".to_owned(),
                    });
                }
                _ => {
                    return Some(Asked {
                        url: said("/request/url"),
                        method: said("/request/method"),
                        kind: said("/type"),
                    });
                }
            }
        }
        None
    }
}

impl Drop for RequestWatch {
    fn drop(&mut self) {
        if let Some(follow) = self.follow.take() {
            follow.end();
        }
    }
}

/// The frames of other sites and the workers of a page, attached while the
/// watch stands so that their requests are told.
struct Follow {
    session: Session,
    identity: bool,
    /// Tabs are held at their start; a `popup` block takes that over.
    tabs: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<Vec<String>>,
}

impl Follow {
    fn start(session: &Session, identity: bool, tabs: bool) -> Result<Self, PageError> {
        let holds = Arc::new(AtomicBool::new(tabs));
        let mut page = Attached {
            events: session.subscribe("Target.attachedToTarget"),
            session: session.clone(),
            identity,
            tabs: Arc::clone(&holds),
            family: BTreeSet::from([session.session_id.clone()]),
            frames: Vec::new(),
        };
        session
            .call("Target.setAutoAttach", page.auto_attach())
            .map_err(PageError::Backend)?;
        if tabs {
            hold_tabs(session, true).map_err(PageError::Backend)?;
        }
        // Those that run already are heard before the steps begin.
        let until = Instant::now() + HEARD;
        while let Ok(event) = page.events.try_recv() {
            for sent in page.hear(&event) {
                let _ = sent.wait(until.saturating_duration_since(Instant::now()));
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        // One that starts later is paused until it is heard, and the page
        // may wait for it.
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::Acquire) {
                if let Ok(event) = page.events.recv_timeout(POLL) {
                    page.hear(&event);
                }
            }
            page.frames
        });
        Ok(Self {
            session: session.clone(),
            identity,
            tabs: holds,
            stop,
            thread,
        })
    }

    fn end(self) {
        self.stop.store(true, Ordering::Release);
        let frames = self.thread.join().unwrap_or_default();
        if self.tabs.load(Ordering::Acquire) {
            let _ = hold_tabs(&self.session, false);
        }
        let back = if self.identity {
            worker_auto_attach()
        } else {
            json!({ "autoAttach": false, "waitForDebuggerOnStart": false, "flatten": true })
        };
        let _ = self.session.call("Target.setAutoAttach", back);
        if self.identity {
            for frame in frames {
                let gone = json!({ "sessionId": frame });
                let _ = self.session.call("Target.detachFromTarget", gone);
            }
        }
    }
}

fn hold_tabs(session: &Session, on: bool) -> Result<Value, crate::Error> {
    let attach = crate::popup::auto_attach(on);
    let transport = session.transport();
    transport.call("Target.setAutoAttach", attach, None, CALL_TIMEOUT)
}

struct Attached {
    events: Receiver<Event>,
    session: Session,
    identity: bool,
    tabs: Arc<AtomicBool>,
    family: BTreeSet<String>,
    /// The sessions of the page's own frames.
    frames: Vec<String>,
}

impl Attached {
    fn auto_attach(&self) -> Value {
        let mut attach = worker_auto_attach();
        let mut filter = vec![json!({ "type": "iframe" }), json!({ "type": "worker" })];
        if self.identity {
            filter.push(json!({ "type": "service_worker" }));
            filter.push(json!({ "type": "shared_worker" }));
        }
        attach["filter"] = Value::Array(filter);
        attach
    }

    /// Have an attached frame or worker tell its requests, and those of
    /// what it starts, and let it run.
    fn hear(&mut self, event: &Event) -> Vec<Sent> {
        let said = |at: &str| event.params.pointer(at).and_then(Value::as_str);
        let Some(child) = said("/sessionId") else {
            return Vec::new();
        };
        let send = |method, params| {
            let transport = self.session.transport();
            transport.send(method, params, Some(child)).ok()
        };
        let Some(parent) = event.session_id.as_deref() else {
            // Each tab is held at its start, whoever opened it.
            let page = self.session.target_id.as_str();
            let ours = said("/targetInfo/openerId") == Some(page);
            let hears = ours.then(|| send("Network.enable", json!({}))).flatten();
            let holds = self.tabs.load(Ordering::Acquire);
            let runs = holds.then(|| send("Runtime.runIfWaitingForDebugger", json!({})));
            return hears.into_iter().chain(runs.flatten()).collect();
        };
        let frame = said("/targetInfo/type") == Some("iframe");
        // The identity watch has the page's workers, and theirs.
        let theirs = self.identity
            && !frame
            && (parent == self.session.session_id
                || self.session.workers.lock().unwrap().contains(parent));
        if theirs || !self.family.contains(parent) {
            return Vec::new();
        }
        self.family.insert(child.to_owned());
        if frame && parent == self.session.session_id {
            self.frames.push(child.to_owned());
        }
        let mut attach = self.auto_attach();
        attach["filter"] = json!([{ "type": "iframe" }, { "type": "worker" }]);
        [
            send("Network.enable", json!({})),
            send("Target.setAutoAttach", attach),
            send("Runtime.runIfWaitingForDebugger", json!({})),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}
