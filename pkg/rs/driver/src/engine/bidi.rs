//! The firefox protocol adapter: WebDriver BiDi over the shared
//! transport, probed live against the pinned build 159.0 (2026-11-08).
//! The proof (`session.new`) happened at the connect.

use std::collections::HashMap;
use std::sync::mpsc::Receiver;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::Error;
use crate::engine::{Arrival, CALL, loads};
use crate::transport::{Event, Transport};
use webprobe_kdl::types::LoadState;

/// What the browser tells of an answer once its head is in.
const ANSWER: &str = "network.responseStarted";

/// The page stands on a document it has read whole.
const READ: &str = "browsingContext.domContentLoaded";

/// A page began to navigate.
const STARTED: &str = "browsingContext.navigationStarted";

/// What ends a navigation that began, however it went.
const ENDED: [&str; 6] = [
    // An image shown on its own says this and no more.
    "browsingContext.load",
    READ,
    "network.fetchError",
    "browsingContext.navigationFailed",
    "browsingContext.fragmentNavigated",
    "browsingContext.downloadWillBegin",
];

fn events() -> Vec<&'static str> {
    [ANSWER, STARTED].into_iter().chain(ENDED).collect()
}

/// The firefox adapter: the documents' answers its one channel of
/// events carries, and no other state of its own — contexts and pages are
/// protocol ids the page layer owns. Recorded probe facts: `expression`
/// is the evaluate parameter (not the spec's `function`), pages are
/// browsing contexts, contexts are user contexts, input is action
/// sequences, and one BiDi session stands per browser process.
pub(crate) struct Bidi {
    answers: Receiver<Event>,
    /// The status of the last document heard of.
    status: Option<u64>,
    /// The navigation each page is in the middle of.
    coming: HashMap<String, String>,
    /// The navigations that failed, until the context starts another.
    failed: HashMap<String, String>,
}

/// One string-answering evaluate: the page layer's bodies answer JSON
/// strings, so a non-string result is a protocol break, never a guess.
fn string_of(result: &Value) -> Result<String, Error> {
    let Some(inner) = result.get("result") else {
        return Err(Error::Protocol(
            "script.evaluate named no result".to_owned(),
        ));
    };
    match inner.get("value") {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(other) => Ok(other.to_string()),
        None if inner.get("type").and_then(Value::as_str) == Some("undefined") => {
            Ok("null".to_owned())
        }
        None => Err(Error::Protocol(format!(
            "script.evaluate answered {}",
            serde_json::to_string(inner).unwrap_or_default()
        ))),
    }
}

/// A thrown script: the exception's text, when the answer carried it.
fn thrown(result: &Value) -> Option<String> {
    result
        .get("exceptionDetails")
        .and_then(|details| details.get("text"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

impl Bidi {
    /// Subscribed before any page exists, so no answer is missed.
    pub(crate) fn new(t: &Transport) -> Self {
        Self {
            answers: t.subscribe_all(&events()),
            status: None,
            coming: HashMap::new(),
            failed: HashMap::new(),
        }
    }

    /// The status the page's last document was answered with since the
    /// last navigation began; none where nothing was asked of a server.
    pub(crate) fn landed(&mut self, page: &str) -> Option<u64> {
        while let Ok(event) = self.answers.try_recv() {
            self.hear(page, &event);
        }
        self.status
    }

    fn hear(&mut self, page: &str, event: &Event) {
        let text = |key: &str| event.params.get(key).and_then(Value::as_str);
        if let (Some(context), Some(navigation)) = (text("context"), text("navigation")) {
            // An answer that carries no document ends it too.
            let empty = matches!(
                event
                    .params
                    .pointer("/response/status")
                    .and_then(Value::as_u64),
                Some(204 | 205)
            );
            if event.method == STARTED {
                if text("url").is_none_or(loads) {
                    self.failed.remove(context);
                    self.coming
                        .insert(context.to_owned(), navigation.to_owned());
                }
            } else if (empty || ENDED.contains(&event.method.as_str()))
                && self.coming.get(context).is_some_and(|at| at == navigation)
            {
                self.coming.remove(context);
                // Told before the browser's error page stands, so the
                // page still reads as the one before it.
                let why = text("errorText").unwrap_or_default();
                if event.method == "network.fetchError"
                    && !why.contains("ABORT")
                    && !why.contains("UNKNOWN_PROTOCOL")
                {
                    let url = event.params.pointer("/request/url");
                    let url = url.and_then(Value::as_str).unwrap_or_default();
                    self.failed
                        .insert(context.to_owned(), format!("{why} ({url})"));
                }
            }
        }
        if event.method == ANSWER
            && event.params.get("context").and_then(Value::as_str) == Some(page)
            && event.params.get("navigation").is_some_and(Value::is_string)
        {
            self.status = event
                .params
                .pointer("/response/status")
                .and_then(Value::as_u64);
        }
    }

    /// Forget the answers before a navigation.
    fn begin(&mut self, page: &str) {
        self.answers.try_iter().for_each(drop);
        self.status = None;
        // Another page's load is still its own to judge.
        self.coming.remove(page);
        self.failed.remove(page);
    }

    fn call(t: &Transport, method: &str, params: Value) -> Result<Value, Error> {
        t.call(method, params, None, CALL)
    }

    /// One action sequence, released at once: firefox refuses a
    /// second `performActions` while a prior sequence stands open
    /// (recorded probe, 2026-11-08), so no state outlives a call.
    fn perform(t: &Transport, page: &str, sequence: Value) -> Result<(), Error> {
        Self::call(
            t,
            "input.performActions",
            json!({ "context": page, "actions": sequence }),
        )?;
        Self::call(t, "input.releaseActions", json!({ "context": page }))?;
        Ok(())
    }

    pub(crate) fn new_context(&mut self, t: &Transport) -> Result<String, Error> {
        Self::call(t, "session.subscribe", json!({ "events": events() }))?;
        let answer = Self::call(t, "browser.createUserContext", json!({}))?;
        answer
            .get("userContext")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::Protocol("createUserContext named no user context".to_owned()))
    }

    pub(crate) fn remove_context(&mut self, t: &Transport, context: &str) -> Result<(), Error> {
        Self::call(
            t,
            "browser.removeUserContext",
            json!({ "userContext": context }),
        )?;
        Ok(())
    }

    pub(crate) fn new_page(&mut self, t: &Transport, context: &str) -> Result<String, Error> {
        let answer = Self::call(
            t,
            "browsingContext.create",
            json!({ "type": "window", "userContext": context }),
        )?;
        answer
            .get("context")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::Protocol("browsingContext.create named no context".to_owned()))
    }

    pub(crate) fn close_page(&mut self, t: &Transport, page: &str) -> Result<(), Error> {
        match Self::call(t, "browsingContext.close", json!({ "context": page })) {
            Ok(_) => Ok(()),
            Err(Error::Protocol(why)) if why.contains("no such browsing context") => Ok(()),
            Err(other) => Err(other),
        }
    }

    pub(crate) fn navigate(
        &mut self,
        t: &Transport,
        page: &str,
        url: &str,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.begin(page);
        let wait = match until {
            LoadState::Load => "complete",
            LoadState::Domcontentloaded => "interactive",
            LoadState::Commit => "none",
        };
        let answer = t.call(
            "browsingContext.navigate",
            json!({ "context": page, "url": url, "wait": wait }),
            None,
            timeout,
        )?;
        if let Some(why) = answer.get("errorText").and_then(Value::as_str)
            && !why.is_empty()
        {
            return Err(Error::Protocol(why.to_owned()));
        }
        Ok(())
    }

    pub(crate) fn history(
        &mut self,
        t: &Transport,
        page: &str,
        delta: i32,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.begin(page);
        let started = Instant::now();
        let gone = Self::call(
            t,
            "browsingContext.traverseHistory",
            json!({ "context": page, "delta": delta }),
        );
        match gone {
            Ok(_) => Ok(()),
            // The browser gives up its own wait after a second, while the
            // page is still asked for: once read, it ends the wait here.
            Err(Error::Protocol(why)) if why.contains("History was not updated") => loop {
                let left = timeout.saturating_sub(started.elapsed());
                match self.answers.recv_timeout(left) {
                    Ok(event) => {
                        self.hear(page, &event);
                        let context = event.params.get("context").and_then(Value::as_str);
                        if event.method == READ && context == Some(page) {
                            return Ok(());
                        }
                    }
                    Err(_) => return Err(Error::CallDeadline(why)),
                }
            },
            Err(other) => Err(other),
        }
    }

    pub(crate) fn reload(
        &mut self,
        t: &Transport,
        page: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.begin(page);
        // The document in front is ready already: only the browser knows
        // when the next one is.
        t.call(
            "browsingContext.reload",
            json!({ "context": page, "wait": "interactive" }),
            None,
            timeout,
        )?;
        Ok(())
    }

    /// Stop waiting for a navigation the browser told no end of.
    pub(crate) fn forget(&mut self, page: &str) {
        self.coming.remove(page);
    }

    /// How the page's last navigation stands. A page that did not load
    /// shows the browser's own error page, which only it can tell.
    pub(crate) fn arrival(&mut self, t: &Transport, page: &str) -> Arrival {
        // Asking first also reads what the browser said before it answered.
        // Not of the document: a script sent into one on its way is held.
        let _ = Self::call(t, "browsingContext.getTree", json!({ "root": page }));
        self.landed(page);
        if self.coming.contains_key(page) {
            return Arrival::Coming;
        }
        if let Some(why) = self.failed.get(page).cloned() {
            // A navigation sent into an error page on its way is refused,
            // so wait for the page. A failed download, or a redirect to an
            // app's scheme, brings none: the page was never left.
            let until = Instant::now() + Duration::from_secs(3);
            let standing = "String(document.documentURI.startsWith('about:'))";
            while Instant::now() < until {
                if !self
                    .evaluate(t, page, standing)
                    .is_ok_and(|at| at != "true")
                {
                    return Arrival::Failed(why);
                }
                thread::sleep(Duration::from_millis(20));
            }
            self.failed.remove(page);
        }
        let asked = "/^about:(neterror|certerror)/.test(document.documentURI)\
                     ?location.href:''";
        let shown = self.evaluate(t, page, asked);
        match shown {
            Ok(at) if !at.is_empty() => Arrival::Failed(at),
            _ => Arrival::Stands,
        }
    }

    /// One turn of the page's loop, waited for in a realm of webprobe's
    /// own: the page may have replaced its `setTimeout`.
    pub(crate) fn turn(t: &Transport, page: &str) {
        let _ = Self::call(
            t,
            "script.evaluate",
            json!({
                "expression": "new Promise(r=>setTimeout(r,0))",
                "target": { "context": page, "sandbox": "webprobe" },
                "awaitPromise": true,
            }),
        );
    }

    pub(crate) fn evaluate(
        &mut self,
        t: &Transport,
        page: &str,
        expression: &str,
    ) -> Result<String, Error> {
        let answer = Self::call(
            t,
            "script.evaluate",
            json!({
                "expression": expression,
                "target": { "context": page },
                "awaitPromise": true,
                "resultOwnership": "root",
            }),
        )?;
        if let Some(why) = thrown(&answer) {
            return Err(Error::Threw(why));
        }
        string_of(&answer)
    }

    /// The pointer to a point, and no press.
    pub(crate) fn come(&mut self, t: &Transport, page: &str, x: i64, y: i64) -> Result<(), Error> {
        let actions = json!([
            { "type": "pointer", "id": "webprobe", "parameters": { "pointerType": "mouse" },
              "actions": [{ "type": "pointerMove", "x": x, "y": y, "duration": 0 }] }
        ]);
        Self::perform(t, page, actions)
    }

    pub(crate) fn click_at(
        &mut self,
        t: &Transport,
        page: &str,
        x: i64,
        y: i64,
    ) -> Result<(), Error> {
        let actions = json!([
            { "type": "pointer", "id": "webprobe", "parameters": { "pointerType": "mouse" },
              "actions": [
                { "type": "pointerMove", "x": x, "y": y, "duration": 0 },
                { "type": "pointerDown", "button": 0 },
                { "type": "pointerUp", "button": 0 },
              ] }
        ]);
        Self::perform(t, page, actions)
    }

    /// One key press: `key` is the WebDriver raw-key character the
    /// page layer mapped the document's spelling to.
    pub(crate) fn key(&mut self, t: &Transport, page: &str, key: &str) -> Result<(), Error> {
        let actions = json!([
            { "type": "key", "id": "webprobe",
              "actions": [
                { "type": "keyDown", "value": key },
                { "type": "keyUp", "value": key },
              ] }
        ]);
        Self::perform(t, page, actions)
    }

    /// Shift+Enter: a new line, where Enter alone may send a message.
    pub(crate) fn new_line(&mut self, t: &Transport, page: &str) -> Result<(), Error> {
        let keys = [
            ("keyDown", "\u{E008}"),
            ("keyDown", "\u{E006}"),
            ("keyUp", "\u{E006}"),
            ("keyUp", "\u{E008}"),
        ]
        .map(|(kind, value)| json!({ "type": kind, "value": value }));
        let actions = json!([{ "type": "key", "id": "webprobe", "actions": keys }]);
        Self::perform(t, page, actions)
    }

    /// Typing a string: one key sequence per character — firefox's BiDi
    /// has no insert-text command.
    pub(crate) fn insert_text(
        &mut self,
        t: &Transport,
        page: &str,
        text: &str,
    ) -> Result<(), Error> {
        // The keys of a long text take longer than one call may.
        const KEYS: usize = 200;
        let chars: Vec<char> = text.chars().collect();
        for part in chars.chunks(KEYS) {
            let mut seq = Vec::new();
            for char in part {
                let spelling = char.to_string();
                seq.push(json!({ "type": "keyDown", "value": spelling }));
                seq.push(json!({ "type": "keyUp", "value": spelling }));
            }
            let actions = json!([{ "type": "key", "id": "webprobe", "actions": seq }]);
            Self::perform(t, page, actions)?;
        }
        Ok(())
    }

    pub(crate) fn set_viewport(
        &mut self,
        t: &Transport,
        page: &str,
        width: u64,
        height: u64,
    ) -> Result<(), Error> {
        Self::call(
            t,
            "browsingContext.setViewport",
            json!({ "context": page, "viewport": { "width": width, "height": height } }),
        )?;
        Ok(())
    }
}
