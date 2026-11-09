//! The firefox protocol adapter: WebDriver BiDi over the shared
//! transport, probed live against the pinned build 159.0 (2026-11-08).
//! The proof (`session.new`) happened at the connect.

use serde_json::{Value, json};

use crate::Error;
use crate::engine::CALL;
use crate::transport::Transport;
use webprobe_kdl::types::LoadState;

/// The firefox adapter: no state of its own — contexts and pages are
/// protocol ids the page layer owns. Recorded probe facts: `expression`
/// is the evaluate parameter (not the spec's `function`), pages are
/// browsing contexts, contexts are user contexts, input is action
/// sequences, and one BiDi session stands per browser process.
pub(crate) struct Bidi;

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
    pub(crate) fn new() -> Self {
        Self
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
    ) -> Result<(), Error> {
        let wait = match until {
            LoadState::Load => "complete",
            LoadState::Domcontentloaded => "interactive",
            LoadState::Commit => "none",
        };
        let answer = Self::call(
            t,
            "browsingContext.navigate",
            json!({ "context": page, "url": url, "wait": wait }),
        )?;
        if let Some(why) = answer.get("errorText").and_then(Value::as_str)
            && !why.is_empty()
        {
            return Err(Error::Protocol(why.to_owned()));
        }
        Ok(())
    }

    pub(crate) fn history(&mut self, t: &Transport, page: &str, delta: i32) -> Result<(), Error> {
        Self::call(
            t,
            "browsingContext.traverseHistory",
            json!({ "context": page, "delta": delta }),
        )?;
        Ok(())
    }

    pub(crate) fn reload(&mut self, t: &Transport, page: &str) -> Result<(), Error> {
        Self::call(
            t,
            "browsingContext.reload",
            json!({ "context": page, "wait": "none" }),
        )?;
        Ok(())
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
            return Err(Error::Protocol(format!("the page read threw: {why}")));
        }
        string_of(&answer)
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

    /// Typing a string: one key sequence per character — firefox's BiDi
    /// has no insert-text command.
    pub(crate) fn insert_text(
        &mut self,
        t: &Transport,
        page: &str,
        text: &str,
    ) -> Result<(), Error> {
        let mut seq = Vec::new();
        for char in text.chars() {
            let spelling = char.to_string();
            seq.push(json!({ "type": "keyDown", "value": spelling }));
            seq.push(json!({ "type": "keyUp", "value": spelling }));
        }
        let actions = json!([{ "type": "key", "id": "webprobe", "actions": seq }]);
        Self::perform(t, page, actions)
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
