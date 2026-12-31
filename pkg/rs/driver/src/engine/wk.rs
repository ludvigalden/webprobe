//! The webkit protocol adapter: the remote-inspector automation
//! protocol on the one connection, probed live against the pinned
//! WPE build 2.55.0 (2026-11-08): browser `Playwright.*`, page
//! proxies by envelope, page domains tunneled.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::Error;
use crate::engine::{Arrival, CALL, loads};
use crate::transport::Transport;
use webprobe_kdl::types::LoadState;

/// How long a new page may take to name its (paused) page target.
const TARGET_WAIT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(100);
const REPLACED: &str = "another document took the page's place before it answered";
/// How long after a page is ready the network may take to say how its
/// load ended.
const LOAD_END: Duration = Duration::from_secs(2);

/// Adapter state: each page's tunnel address, the two event channels,
/// and the inner-id counter. Recorded probe facts ride the methods.
pub(crate) struct Wk {
    /// Each live page proxy's page target, the tunnel's address.
    targets: HashMap<String, String>,
    /// The paused page targets `Target.targetCreated` announces.
    created: Receiver<crate::transport::Event>,
    /// The pages that moved to another target, as one does whose
    /// navigation leaves its site.
    swapped: Receiver<crate::transport::Event>,
    /// The tunneled replies, in arrival order.
    inbox: Receiver<crate::transport::Event>,
    /// The navigations that failed before any document came, and what
    /// was told of them: page, load and why.
    refused: Receiver<crate::transport::Event>,
    refusals: Vec<(String, Option<String>, String)>,
    next_inner: u64,
    /// What the network told of documents since the last navigation
    /// began, kept as the tunnel's replies are read.
    heard: Vec<Value>,
    /// The request the page's own document came by.
    document: Option<String>,
    /// The loads a step has waited out, not to be waited for again.
    waited_out: HashSet<String>,
}

/// Answer what holds a page still until someone does, on a thread of the
/// transport's own, since the call that raised it is still waiting: a
/// dialog, answered as chromium's are (`alert` and `beforeunload` taken,
/// `confirm` and `prompt` told no), and a popup, which opens paused.
fn answer(t: &Transport) {
    let t = t.clone();
    let told = t.subscribe_all(&[
        "Dialog.javascriptDialogOpening",
        "Playwright.pageProxyCreated",
        "Target.targetCreated",
    ]);
    std::thread::spawn(move || {
        let mut popups = HashSet::new();
        while let Ok(event) = told.recv() {
            let text = |at: &str| event.params.pointer(at).and_then(Value::as_str);
            let page = event
                .page_proxy_id
                .as_deref()
                .or_else(|| text("/pageProxyId"));
            let Some(page) = page else {
                continue;
            };
            match event.method.as_str() {
                "Playwright.pageProxyCreated" => {
                    if text("/openerId").is_some() {
                        popups.insert(page.to_owned());
                    }
                }
                "Target.targetCreated" => {
                    if popups.contains(page)
                        && let Some(target) = text("/targetInfo/targetId")
                    {
                        let resume = json!({ "targetId": target });
                        let _ = t.call_routed("Target.resume", resume, None, Some(page), CALL);
                    }
                }
                _ => {
                    let kind = text("/type").unwrap_or_default();
                    let accept = matches!(kind, "alert" | "beforeunload");
                    if !accept {
                        let asked = t.brief(text("/message").unwrap_or_default());
                        t.refuse(
                            page,
                            format!("; the page asked {kind} {asked:?} and was told no"),
                        );
                    }
                    let _ = t.call_routed(
                        "Dialog.handleJavaScriptDialog",
                        json!({ "accept": accept }),
                        None,
                        Some(page),
                        CALL,
                    );
                }
            }
        }
    });
}

/// Whether a load WebKit gave up on was one that brings no page: stopped
/// or superseded, an answer that is no document (a 204, a file), or a
/// scheme it does not show (`tel:`, `ftp:`).
fn brings_no_page(why: &str) -> bool {
    [
        "cancel",
        "Frame load interrupted",
        "can\u{2019}t be shown",
        "FTP URLs",
    ]
    .iter()
    .any(|of| why.contains(of))
}

/// What a page stood on when a navigation began.
struct Standing {
    target: Option<String>,
    frame: Option<String>,
    load: Option<String>,
    /// Whether the navigation is a step through the history.
    steps: bool,
}

/// One evaluate's inner result: a string value (the page layer's
/// bodies answer JSON strings), a primitive serialized, or a thrown
/// error with its description.
fn inner_string(inner: &Value) -> Result<String, Error> {
    let Some(result) = inner.get("result") else {
        return Err(Error::Protocol(
            "Runtime.evaluate named no result".to_owned(),
        ));
    };
    if result.get("wasThrown").and_then(Value::as_bool) == Some(true) {
        let why = result
            .get("result")
            .and_then(|held| held.get("description"))
            .or_else(|| result.get("result").and_then(|held| held.get("value")))
            .and_then(Value::as_str)
            .unwrap_or("an unnamed exception");
        return Err(Error::Threw(why.to_owned()));
    }
    match result.get("result").and_then(|held| held.get("value")) {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(other) => Ok(other.to_string()),
        None => Ok("null".to_owned()),
    }
}

impl Wk {
    /// Subscribe the two channels before any page exists, so no
    /// announcement is missed.
    pub(crate) fn new(t: &Transport) -> Self {
        answer(t);
        Self {
            targets: HashMap::new(),
            created: t.subscribe("Target.targetCreated"),
            swapped: t.subscribe("Target.didCommitProvisionalTarget"),
            inbox: t.subscribe("Target.dispatchMessageFromTarget"),
            refused: t.subscribe("Playwright.provisionalLoadFailed"),
            next_inner: 0,
            heard: Vec::new(),
            document: None,
            refusals: Vec::new(),
            waited_out: HashSet::new(),
        }
    }

    fn browser(t: &Transport, method: &str, params: Value) -> Result<Value, Error> {
        t.call(method, params, None, CALL)
    }

    fn proxy(t: &Transport, page: &str, method: &str, params: Value) -> Result<Value, Error> {
        t.call_routed(method, params, None, Some(page), CALL)
    }

    /// Hand one command to a page's target; the id its reply carries.
    fn post(
        &mut self,
        t: &Transport,
        page: &str,
        target: &str,
        method: &str,
        params: &Value,
    ) -> Result<u64, Error> {
        self.next_inner += 1;
        let id = self.next_inner;
        let inner = json!({ "id": id, "method": method, "params": params });
        Self::proxy(
            t,
            page,
            "Target.sendMessageToTarget",
            json!({ "targetId": target, "message": inner.to_string() }),
        )?;
        Ok(id)
    }

    /// Let a target begin whose page is known: it waits, paused, for its
    /// domains and the word to go on. One that is gone already needs
    /// neither.
    fn begin(&mut self, t: &Transport, page: &str, target: &str) {
        for method in ["Runtime.enable", "Page.enable", "Network.enable"] {
            let _ = self.post(t, page, target, method, &json!({}));
        }
        let _ = Self::proxy(t, page, "Target.resume", json!({ "targetId": target }));
    }

    /// The target of a new page an announcement names, once those of a
    /// known page's next document have begun.
    fn announced(&mut self, t: &Transport, wanted: &str) -> Option<String> {
        while let Ok(event) = self.created.try_recv() {
            let info = &event.params["targetInfo"];
            let (Some(page), Some("page"), Some(target)) = (
                event.page_proxy_id.as_deref(),
                info["type"].as_str(),
                info["targetId"].as_str(),
            ) else {
                continue;
            };
            if info["isProvisional"].as_bool() == Some(true) {
                self.begin(t, page, target);
            } else if page == wanted {
                return Some(target.to_owned());
            }
        }
        None
    }

    /// Follow each page to the target it stands on now.
    fn follow(&mut self, t: &Transport) {
        self.announced(t, "");
        while let Ok(event) = self.swapped.try_recv() {
            if let Some(page) = event.page_proxy_id
                && let Some(target) = event.params["newTargetId"].as_str()
            {
                self.targets.insert(page, target.to_owned());
            }
        }
    }

    /// One tunneled page command: the inner id correlates the reply
    /// among the inbox's events; everything else stays buffered for
    /// its own waiter (the page layer is sequential).
    fn tunnel(
        &mut self,
        t: &Transport,
        page: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, Error> {
        self.answered(t, page, method, &params)?
            .ok_or_else(|| Error::Protocol(format!("{REPLACED} ({method})")))
    }

    /// As [`Self::tunnel`], for what changes nothing: asked again of the
    /// document that took the page's place meanwhile.
    fn ask(
        &mut self,
        t: &Transport,
        page: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, Error> {
        loop {
            if let Some(answer) = self.answered(t, page, method, &params)? {
                return Ok(answer);
            }
        }
    }

    /// The answer to one command; none when the page moved to another
    /// target before it came.
    fn answered(
        &mut self,
        t: &Transport,
        page: &str,
        method: &str,
        params: &Value,
    ) -> Result<Option<Value>, Error> {
        /// How often a wait looks whether the page moved.
        const LOOK: Duration = Duration::from_millis(50);
        let waited = Instant::now();
        let (target, id) = loop {
            self.follow(t);
            let target = self
                .targets
                .get(page)
                .cloned()
                .ok_or_else(|| Error::Protocol(format!("the page {page} names no target")))?;
            match self.post(t, page, &target, method, params) {
                Ok(id) => break (target, id),
                // Refused, so never run: the page may be moving.
                Err(Error::Protocol(_)) if waited.elapsed() < Duration::from_secs(1) => {
                    std::thread::sleep(LOOK);
                }
                Err(other) => return Err(other),
            }
        };
        loop {
            let left = CALL.saturating_sub(waited.elapsed());
            if left.is_zero() {
                return Err(Error::CallDeadline(format!(
                    "{method} answered nothing within {} ms",
                    CALL.as_millis()
                )));
            }
            match self.inbox.recv_timeout(left.min(LOOK)) {
                Ok(event) => {
                    let Some(message) = event.params.get("message").and_then(Value::as_str) else {
                        continue;
                    };
                    let Ok(parsed) = serde_json::from_str::<Value>(message) else {
                        continue;
                    };
                    if parsed.get("id").and_then(Value::as_u64) == Some(id) {
                        if let Some(error) = parsed.get("error") {
                            let why = error
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("an unnamed protocol error");
                            return Err(Error::Protocol(why.to_owned()));
                        }
                        return Ok(Some(parsed.get("result").cloned().unwrap_or(Value::Null)));
                    }
                    // Another page's too: what is told of its load while
                    // this one is driven is not said again.
                    if let Some(of) = event.page_proxy_id.as_deref() {
                        self.hear(of, parsed);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.follow(t);
                    if self.targets.get(page) != Some(&target) {
                        return Ok(None);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(Error::BackendCrashed(
                        "the tunneled reply channel ended".to_owned(),
                    ));
                }
            }
        }
    }

    pub(crate) fn new_context(&mut self, t: &Transport) -> Result<String, Error> {
        let answer = Self::browser(t, "Playwright.createContext", json!({}))?;
        answer
            .get("browserContextId")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::Protocol("createContext named no context".to_owned()))
    }

    pub(crate) fn remove_context(&mut self, t: &Transport, context: &str) -> Result<(), Error> {
        Self::browser(
            t,
            "Playwright.deleteContext",
            json!({ "browserContextId": context }),
        )?;
        Ok(())
    }

    /// Pages arrive paused (`Target.targetCreated` with `isPaused`):
    /// the proxy enables and the tunnel stand first, then the resume
    /// releases the page.
    pub(crate) fn new_page(&mut self, t: &Transport, context: &str) -> Result<String, Error> {
        let answer = Self::browser(
            t,
            "Playwright.createPage",
            json!({ "browserContextId": context }),
        )?;
        let page = answer
            .get("pageProxyId")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::Protocol("createPage named no page proxy".to_owned()))?;
        // The page target arrives paused; nothing the page does lands
        // until the tunnel stands and the target resumes.
        let waited = Instant::now();
        let target = loop {
            if let Some(target) = self.announced(t, &page) {
                break target;
            }
            if waited.elapsed() >= TARGET_WAIT {
                return Err(Error::BackendLaunchFailed(format!(
                    "the page {page} named no page target within {} ms",
                    TARGET_WAIT.as_millis()
                )));
            }
            std::thread::sleep(POLL);
        };
        // The tunnel resolves the page through this table, so the
        // target registers before the first tunneled command.
        self.targets.insert(page.clone(), target.clone());
        Self::proxy(t, &page, "Dialog.enable", json!({}))?;
        Self::proxy(
            t,
            &page,
            "Emulation.setActiveAndFocused",
            json!({ "active": true }),
        )?;
        self.tunnel(t, &page, "Runtime.enable", json!({}))?;
        self.tunnel(t, &page, "Page.enable", json!({}))?;
        self.tunnel(t, &page, "Network.enable", json!({}))?;
        Self::proxy(t, &page, "Target.resume", json!({ "targetId": target }))?;
        Ok(page)
    }

    pub(crate) fn close_page(&mut self, t: &Transport, page: &str) -> Result<(), Error> {
        let closed = Self::browser(
            t,
            "Playwright.closePage",
            json!({ "pageProxyId": page, "runBeforeUnload": false }),
        );
        self.targets.remove(page);
        closed.map(|_| ())
    }

    /// Keep what tells how a document's load went.
    fn hear(&mut self, page: &str, mut event: Value) {
        let kept = match event.get("method").and_then(Value::as_str) {
            Some("Network.requestWillBeSent" | "Network.responseReceived") => {
                event.pointer("/params/type").and_then(Value::as_str) == Some("Document")
            }
            Some(
                "Network.loadingFailed"
                | "Network.loadingFinished"
                | "Page.frameNavigated"
                | "Page.navigatedWithinDocument",
            ) => true,
            _ => false,
        };
        if kept {
            event["pageProxy"] = Value::from(page);
            self.heard.push(event);
        }
    }

    /// As [`Self::landed`], once the load of the document ended: a page
    /// that breaks off is ready before the network tells of it.
    pub(crate) fn landed_whole(
        &mut self,
        t: &Transport,
        page: &str,
    ) -> Result<Option<Result<u64, String>>, Error> {
        let waited = Instant::now();
        loop {
            let landed = self.landed(t, page)?;
            let request = self.document.as_deref();
            let ended = self.heard.iter().any(|event| {
                event["pageProxy"] == page
                    && event.get("method").and_then(Value::as_str)
                        == Some("Network.loadingFinished")
                    && event.pointer("/params/requestId").and_then(Value::as_str) == request
            });
            if ended {
                return Ok(match self.missing() {
                    Some(why) => Some(Err(why)),
                    None => landed,
                });
            }
            if !matches!(landed, Some(Ok(_))) || waited.elapsed() >= LOAD_END {
                return Ok(landed);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// What the document lacks of the length its server named. The engine
    /// calls a page finished whose connection the server closed early.
    fn missing(&self) -> Option<String> {
        let of = |method: &str| {
            self.heard.iter().rev().find(|event| {
                event.get("method").and_then(Value::as_str) == Some(method)
                    && event.pointer("/params/requestId").and_then(Value::as_str)
                        == self.document.as_deref()
            })
        };
        let response = of("Network.responseReceived")?.pointer("/params/response")?;
        if response.get("source").and_then(Value::as_str) != Some("network")
            || response.get("status").and_then(Value::as_u64) == Some(304)
        {
            return None;
        }
        let (_, named) = response
            .get("headers")?
            .as_object()?
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))?;
        let named: u64 = named.as_str()?.trim().parse().ok()?;
        let came = of("Network.loadingFinished")?
            .pointer("/params/metrics/responseBodyBytesReceived")?
            .as_u64()?;
        (came < named).then(|| format!("the page broke off: {came} of {named} bytes came"))
    }

    /// How the page's own document was answered since the last navigation
    /// began: its status, or why its load failed; none where nothing was
    /// asked of a server.
    pub(crate) fn landed(
        &mut self,
        t: &Transport,
        page: &str,
    ) -> Result<Option<Result<u64, String>>, Error> {
        // A call of its own also reads what the network said before it.
        let tree = self.ask(t, page, "Page.getResourceTree", json!({}))?;
        let main = tree.pointer("/frameTree/frame/id").and_then(Value::as_str);
        let said =
            |event: &Value, at: &str| event.pointer(at).and_then(Value::as_str).map(str::to_owned);
        let Some(request) = self
            .heard
            .iter()
            .rev()
            .filter(|event| event["pageProxy"] == page && said(event, "/params/type").is_some())
            .find(|event| said(event, "/params/frameId").as_deref() == main)
            .and_then(|event| said(event, "/params/requestId"))
        else {
            self.document = None;
            return Ok(None);
        };
        self.document = Some(request.clone());
        let own = |event: &&Value| {
            event["pageProxy"] == page
                && said(event, "/params/requestId").as_ref() == Some(&request)
        };
        if let Some(why) = self
            .heard
            .iter()
            .filter(own)
            .find_map(|event| said(event, "/params/errorText"))
        {
            return Ok(Some(Err(why)));
        }
        Ok(self
            .heard
            .iter()
            .rev()
            .filter(own)
            .find_map(|event| event.pointer("/params/response/status")?.as_u64())
            .map(Ok))
    }

    pub(crate) fn navigate(
        &mut self,
        t: &Transport,
        page: &str,
        url: &str,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), Error> {
        let before = self.start(t, page)?;
        Self::browser(
            t,
            "Playwright.navigate",
            json!({ "url": url, "pageProxyId": page }),
        )?;
        let waited = Instant::now();
        self.wait_moved(t, page, &before, timeout)?;
        self.wait_ready(t, page, until, timeout.saturating_sub(waited.elapsed()))
    }

    /// The load state as a readyState the page's document must reach.
    fn wait_ready(
        &mut self,
        t: &Transport,
        page: &str,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), Error> {
        let wanted = match until {
            LoadState::Commit => return Ok(()),
            LoadState::Domcontentloaded => ["interactive", "complete"],
            LoadState::Load => ["complete", "complete"],
        };
        let waited = Instant::now();
        loop {
            let asked = json!({ "expression": "document.readyState", "returnByValue": true });
            let inner = self.ask(t, page, "Runtime.evaluate", asked)?;
            let state = inner_string(&json!({ "result": inner }))?;
            if wanted.contains(&state.as_str()) {
                return Ok(());
            }
            // One that broke off never gets there.
            if let Some(Err(why)) = self.landed(t, page)? {
                return Err(Error::Protocol(why));
            }
            if waited.elapsed() >= timeout {
                return Err(Error::CallDeadline(format!(
                    "the navigation reached only {state:?} within {} ms",
                    timeout.as_millis()
                )));
            }
            std::thread::sleep(POLL);
        }
    }

    /// The page's main frame and the load that brought its document.
    fn standing(&mut self, t: &Transport, page: &str) -> Result<Standing, Error> {
        let tree = self.ask(t, page, "Page.getResourceTree", json!({}))?;
        let of = |at: &str| tree.pointer(at).and_then(Value::as_str).map(str::to_owned);
        Ok(Standing {
            target: self.targets.get(page).cloned(),
            frame: of("/frameTree/frame/id"),
            load: of("/frameTree/frame/loaderId"),
            steps: false,
        })
    }

    /// Where the page stands as a navigation begins; what was heard of
    /// earlier ones is forgotten.
    fn start(&mut self, t: &Transport, page: &str) -> Result<Standing, Error> {
        let standing = self.standing(t, page)?;
        // Only of this page: another's load is still its own to judge.
        self.gather();
        self.heard.retain(|event| event["pageProxy"] != page);
        self.refusals.retain(|(of, ..)| of != page);
        Ok(standing)
    }

    /// How the last document the page's main frame asked for stands. One
    /// that never came leaves the earlier document where it was.
    pub(crate) fn arrival(&mut self, t: &Transport, page: &str) -> Arrival {
        // Asking also reads what the browser said before it answered.
        let Ok(standing) = self.standing(t, page) else {
            return Arrival::Stands;
        };
        let at =
            |event: &Value, at: &str| event.pointer(at).and_then(Value::as_str).map(str::to_owned);
        self.gather();
        let own = |event: &&Value| at(event, "/pageProxy").as_deref() == Some(page);
        let Some(asked) = self.heard.iter().filter(own).rev().find(|event| {
            at(event, "/method").as_deref() == Some("Network.requestWillBeSent")
                && at(event, "/params/frameId") == standing.frame
        }) else {
            return Arrival::Stands;
        };
        if !at(asked, "/params/request/url").is_some_and(|url| loads(&url)) {
            return Arrival::Stands;
        }
        let request = at(asked, "/params/requestId");
        let load = at(asked, "/params/loaderId");
        // A name that does not resolve is told of here alone. Only for the
        // load the page asked for: a frame's is told of the same way.
        if let Some((.., why)) = self
            .refusals
            .iter()
            .find(|(of, lost, why)| of == page && *lost == load && !brings_no_page(why))
        {
            let to = at(asked, "/params/request/url").unwrap_or_default();
            return Arrival::Failed(format!("{why} ({to})"));
        }
        for event in self.heard.iter().filter(own) {
            match at(event, "/method").as_deref() {
                Some("Page.frameNavigated") if at(event, "/params/frame/loaderId") == load => {
                    return Arrival::Stands;
                }
                Some("Network.loadingFinished") if at(event, "/params/requestId") == request => {
                    return Arrival::Stands;
                }
                // A canceled one was given up on purpose: an answer with
                // no document, a download, a stop, another navigation.
                Some("Network.loadingFailed") if at(event, "/params/requestId") == request => {
                    if event.pointer("/params/canceled") == Some(&Value::Bool(true)) {
                        return Arrival::Stands;
                    }
                    let why = at(event, "/params/errorText").unwrap_or_default();
                    let to = at(asked, "/params/request/url").unwrap_or_default();
                    return Arrival::Failed(format!("{why} ({to})"));
                }
                _ => {}
            }
        }
        if load.is_some_and(|load| self.waited_out.contains(&load)) {
            return Arrival::Stands;
        }
        Arrival::Coming
    }

    /// Stop waiting for the load the page is in.
    pub(crate) fn forget(&mut self, page: &str) {
        let asked = self.heard.iter().rev().find(|event| {
            event["method"] == "Network.requestWillBeSent" && event["pageProxy"] == page
        });
        let load = asked.and_then(|event| event.pointer("/params/loaderId")?.as_str());
        self.waited_out.extend(load.map(str::to_owned));
    }

    /// Why the page's navigation failed before a document came.
    fn gather(&mut self) {
        for event in self.refused.try_iter() {
            let text = |key: &str| event.params.get(key).and_then(Value::as_str);
            let page = text("pageProxyId").or(event.page_proxy_id.as_deref());
            let why = text("error").unwrap_or("no document came").to_owned();
            if let Some(page) = page {
                let load = text("loaderId").map(str::to_owned);
                self.refusals.push((page.to_owned(), load, why));
            }
        }
    }

    fn refusal(&mut self, page: &str) -> Option<String> {
        self.gather();
        let last = self.refusals.iter().rev().find(|(of, ..)| of == page);
        last.map(|(.., why)| why.clone())
    }

    /// Wait until the page moved on from where it stood: to the document
    /// of another load, or within its own. Neither its address nor its
    /// readiness tells: a load can end where it began.
    fn wait_moved(
        &mut self,
        t: &Transport,
        page: &str,
        before: &Standing,
        timeout: Duration,
    ) -> Result<(), Error> {
        let waited = Instant::now();
        loop {
            let now = self.standing(t, page)?;
            if now.target != before.target || now.load != before.load {
                return Ok(());
            }
            let told = |method: &str, frame: &str, own: bool| {
                self.heard.iter().any(|event| {
                    event["pageProxy"] == page
                        && event.get("method").and_then(Value::as_str) == Some(method)
                        && (event.pointer(frame).and_then(Value::as_str) == now.frame.as_deref())
                            == own
                })
            };
            if told("Page.navigatedWithinDocument", "/params/frameId", true) {
                return Ok(());
            }
            // A step through the history can be a frame's alone.
            let asked = told("Network.requestWillBeSent", "/params/frameId", true);
            if !asked
                && (told("Page.frameNavigated", "/params/frame/id", false)
                    || told("Page.navigatedWithinDocument", "/params/frameId", false))
                && before.steps
            {
                return Ok(());
            }
            if let Some(why) = self.refusal(page) {
                return Err(Error::Protocol(why));
            }
            if waited.elapsed() >= timeout {
                return Err(Error::CallDeadline(format!(
                    "no other document within {} ms",
                    timeout.as_millis()
                )));
            }
            std::thread::sleep(POLL);
        }
    }

    pub(crate) fn history(
        &mut self,
        t: &Transport,
        page: &str,
        back: bool,
        timeout: Duration,
    ) -> Result<(), Error> {
        let method = match back {
            true => "Page.goBack",
            false => "Page.goForward",
        };
        let before = Standing {
            steps: true,
            ..self.start(t, page)?
        };
        // The page it was asked of may be gone before it answers.
        self.answered(t, page, method, &json!({}))?;
        self.wait_moved(t, page, &before, timeout)
    }

    pub(crate) fn reload(
        &mut self,
        t: &Transport,
        page: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        let before = self.start(t, page)?;
        self.answered(t, page, "Page.reload", &json!({ "ignoreCache": false }))?;
        self.wait_moved(t, page, &before, timeout)
    }

    pub(crate) fn evaluate(
        &mut self,
        t: &Transport,
        page: &str,
        expression: &str,
    ) -> Result<String, Error> {
        let inner = self.tunnel(
            t,
            page,
            "Runtime.evaluate",
            json!({ "expression": expression, "returnByValue": true }),
        )?;
        inner_string(&json!({ "result": inner }))
    }

    /// Input lives on the page proxy, not the page: one move, one
    /// press, one release, in the proxy's own verb spellings.
    pub(crate) fn mouse(
        &mut self,
        t: &Transport,
        page: &str,
        kind: &str,
        x: i64,
        y: i64,
    ) -> Result<(), Error> {
        let (button, buttons) = match kind {
            "down" => ("left", 1),
            "up" => ("left", 1),
            _ => ("none", 0),
        };
        Self::proxy(
            t,
            page,
            "Input.dispatchMouseEvent",
            json!({ "type": kind, "x": x, "y": y, "button": button, "buttons": buttons, "clickCount": 1 }),
        )?;
        Ok(())
    }

    pub(crate) fn click_at(
        &mut self,
        t: &Transport,
        page: &str,
        x: i64,
        y: i64,
    ) -> Result<(), Error> {
        self.mouse(t, page, "move", x, y)?;
        self.mouse(t, page, "down", x, y)?;
        self.mouse(t, page, "up", x, y)?;
        Ok(())
    }

    /// One key press: `key` is the WebDriver raw character. WebKit takes
    /// the key's name and code; the character alone reaches the page as a
    /// key with neither, and a named one does nothing.
    pub(crate) fn key(&mut self, t: &Transport, page: &str, key: &str) -> Result<(), Error> {
        let (name, code, text) = match key {
            "\u{E006}" => ("Enter", 13, "\r"),
            "\u{E004}" => ("Tab", 9, "\t"),
            "\u{E00C}" => ("Escape", 27, ""),
            "\u{E003}" => ("Backspace", 8, ""),
            "\u{E017}" => ("Delete", 46, ""),
            "\u{E012}" => ("ArrowLeft", 37, ""),
            "\u{E013}" => ("ArrowUp", 38, ""),
            "\u{E014}" => ("ArrowRight", 39, ""),
            "\u{E015}" => ("ArrowDown", 40, ""),
            "\u{E00E}" => ("PageUp", 33, ""),
            "\u{E00F}" => ("PageDown", 34, ""),
            "\u{E010}" => ("End", 35, ""),
            "\u{E011}" => ("Home", 36, ""),
            " " => (" ", 32, " "),
            other => {
                let letter = other.chars().next().filter(char::is_ascii_alphanumeric);
                let code = letter.map_or(0, |c| u32::from(c.to_ascii_uppercase()));
                (other, code, other)
            }
        };
        let physical = match name {
            " " => "Space",
            name if name.len() > 1 => name,
            _ => "",
        };
        let mut down = json!({
            "type": "keyDown",
            "key": name,
            "code": physical,
            "windowsVirtualKeyCode": code,
        });
        if !text.is_empty() {
            down["text"] = Value::from(text);
            down["unmodifiedText"] = Value::from(text);
        }
        Self::proxy(t, page, "Input.dispatchKeyEvent", down)?;
        Self::proxy(
            t,
            page,
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyUp",
                "key": name,
                "code": physical,
                "windowsVirtualKeyCode": code,
            }),
        )?;
        Ok(())
    }

    pub(crate) fn insert_text(
        &mut self,
        t: &Transport,
        page: &str,
        text: &str,
    ) -> Result<(), Error> {
        self.tunnel(t, page, "Page.insertText", json!({ "text": text }))?;
        Ok(())
    }

    pub(crate) fn set_viewport(
        &mut self,
        t: &Transport,
        page: &str,
        width: u64,
        height: u64,
    ) -> Result<(), Error> {
        Self::proxy(
            t,
            page,
            "Emulation.setDeviceMetricsOverride",
            json!({ "width": width, "height": height, "fixedLayout": false, "deviceScaleFactor": 0 }),
        )?;
        Ok(())
    }
}
