//! The webkit protocol adapter: the remote-inspector automation
//! protocol on the one connection, probed live against the pinned
//! WPE build 2.55.0 (2026-11-08): browser `Playwright.*`, page
//! proxies by envelope, page domains tunneled.

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::Error;
use crate::engine::CALL;
use crate::transport::Transport;
use webprobe_kdl::types::LoadState;

/// How long a new page may take to name its (paused) page target.
const TARGET_WAIT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(100);

/// Adapter state: each page's tunnel address, the two event channels,
/// and the inner-id counter. Recorded probe facts ride the methods.
pub(crate) struct Wk {
    /// Each live page proxy's page target, the tunnel's address.
    targets: HashMap<String, String>,
    /// The paused page targets `Target.targetCreated` announces.
    created: Receiver<crate::transport::Event>,
    /// The tunneled replies, in arrival order.
    inbox: Receiver<crate::transport::Event>,
    next_inner: u64,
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
        return Err(Error::Protocol(format!("the page read threw: {why}")));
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
        Self {
            targets: HashMap::new(),
            created: t.subscribe("Target.targetCreated"),
            inbox: t.subscribe("Target.dispatchMessageFromTarget"),
            next_inner: 0,
        }
    }

    fn browser(t: &Transport, method: &str, params: Value) -> Result<Value, Error> {
        t.call(method, params, None, CALL)
    }

    fn proxy(t: &Transport, page: &str, method: &str, params: Value) -> Result<Value, Error> {
        t.call_routed(method, params, None, Some(page), CALL)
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
        let target = self
            .targets
            .get(page)
            .cloned()
            .ok_or_else(|| Error::Protocol(format!("the page {page} names no target")))?;
        self.next_inner += 1;
        let id = self.next_inner;
        let inner = json!({ "id": id, "method": method, "params": params });
        let outer = Self::proxy(
            t,
            page,
            "Target.sendMessageToTarget",
            json!({ "targetId": target, "message": inner.to_string() }),
        )?;
        let _ = outer;
        let waited = Instant::now();
        loop {
            let left = CALL.saturating_sub(waited.elapsed());
            if left.is_zero() {
                return Err(Error::CallDeadline(format!(
                    "{method} answered nothing within {} ms",
                    CALL.as_millis()
                )));
            }
            match self.inbox.recv_timeout(left) {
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
                        return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(Error::CallDeadline(format!(
                        "{method} answered nothing within {} ms",
                        CALL.as_millis()
                    )));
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
            let announced = self.created.try_recv().ok().and_then(|event| {
                let info = event
                    .params
                    .get("targetInfo")
                    .cloned()
                    .unwrap_or(Value::Null);
                if info.get("type").and_then(Value::as_str) == Some("page") {
                    info.get("targetId")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                } else {
                    None
                }
            });
            if let Some(target) = announced {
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

    pub(crate) fn navigate(
        &mut self,
        t: &Transport,
        page: &str,
        url: &str,
        until: LoadState,
    ) -> Result<(), Error> {
        // The href the page holds before the navigation: a navigation
        // that never commits (an origin the build cannot load, say)
        // leaves it exactly here, and the blank page's readyState is
        // already "complete", so readiness alone proves nothing.
        let before = self.evaluate(t, page, "location.href")?;
        Self::browser(
            t,
            "Playwright.navigate",
            json!({ "url": url, "pageProxyId": page }),
        )?;
        self.wait_ready(t, page, until, url, &before)
    }

    /// The load state as a readyState the page must reach, behind
    /// proof the navigation committed: the href moved, or already
    /// names the target (a same-URL navigation has no href move to
    /// observe, so it keeps readiness as its best proof, as before).
    fn wait_ready(
        &mut self,
        t: &Transport,
        page: &str,
        until: LoadState,
        url: &str,
        before: &str,
    ) -> Result<(), Error> {
        let wanted = match until {
            LoadState::Commit => None,
            LoadState::Domcontentloaded => Some(["interactive", "complete"]),
            LoadState::Load => Some(["complete", "complete"]),
        };
        let waited = Instant::now();
        loop {
            let href = self.evaluate(t, page, "location.href")?;
            let committed = href != before || href == url;
            if !committed {
                if waited.elapsed() >= CALL {
                    return Err(Error::Protocol(format!(
                        "the navigation to {url} never committed; the page stayed at {href} \
                         within {} ms",
                        CALL.as_millis()
                    )));
                }
                std::thread::sleep(POLL);
                continue;
            }
            let Some(wanted) = wanted else {
                return Ok(());
            };
            let state = self.evaluate(t, page, "document.readyState")?;
            if wanted.contains(&state.as_str()) {
                return Ok(());
            }
            if waited.elapsed() >= CALL {
                return Err(Error::CallDeadline(format!(
                    "the navigation reached only {state:?} within {} ms",
                    CALL.as_millis()
                )));
            }
            std::thread::sleep(POLL);
        }
    }

    pub(crate) fn history(&mut self, t: &Transport, page: &str, back: bool) -> Result<(), Error> {
        let method = match back {
            true => "Page.goBack",
            false => "Page.goForward",
        };
        self.tunnel(t, page, method, json!({}))?;
        Ok(())
    }

    pub(crate) fn reload(&mut self, t: &Transport, page: &str) -> Result<(), Error> {
        self.tunnel(t, page, "Page.reload", json!({ "ignoreCache": false }))?;
        Ok(())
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
    fn mouse(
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

    /// One key press: `key` is the mapped character; the event pair
    /// carries it as text, the channel playwright uses for printable
    /// keys.
    pub(crate) fn key(&mut self, t: &Transport, page: &str, key: &str) -> Result<(), Error> {
        Self::proxy(
            t,
            page,
            "Input.dispatchKeyEvent",
            json!({ "type": "keyDown", "text": key }),
        )?;
        Self::proxy(
            t,
            page,
            "Input.dispatchKeyEvent",
            json!({ "type": "keyUp" }),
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
