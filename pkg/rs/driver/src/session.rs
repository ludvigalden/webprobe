//! Sessions: one target, attached explicitly with `flatten`, its
//! domains enabled by name, its commands wrapped in the session id
//! (flat demux over one websocket).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use webprobe_lease::Class;

use crate::Error;
use crate::protocol::Command;
use crate::protocol::runtime::EvaluateParams;
use crate::protocol::target::{
    AttachToTargetParams, CreateTargetParams, CreateTargetReturns, TargetId,
};
use crate::transport::Transport;

/// The per-call deadline every session command carries unless its
/// caller names another.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the accessibility inventory may take: it names every node of
/// the document, some seconds for a table of ten thousand rows.
const INVENTORY_TIMEOUT: Duration = Duration::from_secs(30);

/// One attached target's session.
#[derive(Clone)]
pub struct Session {
    transport: Transport,
    /// The flat-mode session id every session-scoped command carries.
    pub session_id: String,
    /// The target the session is attached to.
    pub target_id: TargetId,
    /// Whether a router already answers the session's paused requests.
    routed: Arc<AtomicBool>,
}

impl Session {
    pub(crate) fn new(transport: Transport, session_id: String, target_id: TargetId) -> Self {
        Self {
            transport,
            session_id,
            target_id,
            routed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Take the session's one router seat: `true` for the first caller,
    /// `false` for every later one, whichever clone it asks through.
    pub(crate) fn take_router_seat(&self) -> bool {
        !self.routed.swap(true, Ordering::AcqRel)
    }

    /// The transport the session's commands ride.
    pub(crate) fn transport(&self) -> &Transport {
        &self.transport
    }

    /// One session-scoped command with the default deadline.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, Error> {
        self.transport
            .call(method, params, Some(&self.session_id), CALL_TIMEOUT)
    }

    /// One session-scoped command with the caller's deadline.
    pub fn call_within(
        &self,
        method: &str,
        params: Value,
        deadline: Duration,
    ) -> Result<Value, Error> {
        self.transport
            .call(method, params, Some(&self.session_id), deadline)
    }

    /// Evaluate an expression in the session, its value returned
    /// by-value when there is one.
    pub fn evaluate(&self, expression: &str) -> Result<Value, Error> {
        Ok(self.outcome(expression)?.unwrap_or(Value::Null))
    }

    /// The same, with what the expression threw where it threw.
    pub(crate) fn outcome(&self, expression: &str) -> Result<Result<Value, String>, Error> {
        let params = EvaluateParams {
            expression: expression.to_owned(),
            return_by_value: Some(true),
            ..EvaluateParams::default()
        };
        let returned = self.command(&params)?;
        // The page's own scripts throw a SyntaxError too, from a getter a
        // read calls: only the browser's words for a selector count.
        let thrown = returned
            .pointer("/exceptionDetails/exception")
            .filter(|thrown| {
                thrown.get("className").and_then(Value::as_str) == Some("DOMException")
            })
            .and_then(|thrown| thrown.get("description").and_then(Value::as_str))
            .and_then(|thrown| thrown.strip_prefix("SyntaxError: "))
            .filter(|thrown| {
                thrown.contains("is not a valid selector")
                    || thrown.starts_with("The string did not match the expected pattern")
            });
        if let Some(thrown) = thrown {
            let first = thrown.lines().next().unwrap_or_default();
            return Err(Error::Selector(first.to_owned()));
        }
        if let Some(threw) = threw(&returned) {
            return Ok(Err(threw));
        }
        Ok(Ok(returned
            .get("result")
            .and_then(|result| result.get("value"))
            .cloned()
            .unwrap_or(Value::Null)))
    }

    /// Send a typed command and return its decoded result object.
    pub fn command<C: Command>(&self, params: &C) -> Result<Value, Error> {
        let params = serde_json::to_value(params)
            .map_err(|error| Error::Protocol(format!("{}: {error}", C::METHOD)))?;
        self.call(C::METHOD, params)
    }

    /// The no-filter accessibility inventory of the page's document:
    /// the flat subtree `Accessibility.queryAXTree` answers for the
    /// document root, ignored nodes included. Callers filter and match
    /// client-side; chromium answers nothing without a node, so the
    /// document root names the scope on every backend. The root and
    /// the query over it can straddle a navigation commit; one bounded
    /// re-fetch answers from the new document.
    pub fn ax_inventory(&self) -> Result<Vec<crate::protocol::accessibility::AxNode>, Error> {
        self.ax_inventory_attempt().or_else(|error| {
            if crate::page::stale_node(&error) {
                std::thread::sleep(crate::page::STALE_RETRY);
                self.ax_inventory_attempt()
            } else {
                Err(error)
            }
        })
    }

    /// One inventory read, no retry.
    fn ax_inventory_attempt(&self) -> Result<Vec<crate::protocol::accessibility::AxNode>, Error> {
        let document = self.call("DOM.getDocument", json!({ "depth": 0 }))?;
        let root = document
            .pointer("/root/nodeId")
            .cloned()
            .ok_or_else(|| Error::Protocol("DOM.getDocument named no root node".to_owned()))?;
        let answered = self.call_within(
            "Accessibility.queryAXTree",
            json!({ "nodeId": root }),
            INVENTORY_TIMEOUT,
        )?;
        let nodes = answered
            .get("nodes")
            .cloned()
            .ok_or_else(|| Error::Protocol("queryAXTree answered no nodes".to_owned()))?;
        serde_json::from_value(nodes)
            .map_err(|error| Error::Protocol(format!("the ax inventory: {error}")))
    }

    /// The events of one method, for this session only.
    pub fn subscribe(&self, method: &str) -> std::sync::mpsc::Receiver<crate::transport::Event> {
        self.transport.subscribe(method)
    }
}

/// What a script threw, in the engine's words, from an evaluation's answer.
pub(crate) fn threw(answer: &Value) -> Option<String> {
    let details = answer.get("exceptionDetails")?;
    let said = details
        .pointer("/exception/description")
        .or_else(|| details.pointer("/exception/value"))
        .or_else(|| details.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("an unnamed exception");
    Some(said.lines().next().unwrap_or_default().to_owned())
}

/// Create a target at `url` inside `context` (a browser context id) and
/// return its id. Explicit attach, not auto-attach. `apart` gives
/// it a window of its own that opens behind the person's: a tab among
/// theirs is hidden by the next one they open, and chromium neither
/// paints nor photographs a hidden tab.
pub(crate) fn create(
    transport: &Transport,
    url: &str,
    context: Option<&str>,
    apart: bool,
) -> Result<String, Error> {
    let created = transport.call(
        <CreateTargetParams as Command>::METHOD,
        command_value(&CreateTargetParams {
            url: url.to_owned(),
            browser_context_id: context.map(str::to_owned),
            background: apart.then_some(true),
            new_window: apart.then_some(true),
            ..CreateTargetParams::default()
        })?,
        None,
        CALL_TIMEOUT,
    )?;
    let created: CreateTargetReturns = decode(created, "Target.createTarget")?;
    Ok(created.target_id)
}

/// Attach to a target the browser already holds with `flatten`, and
/// enable the domains the driver runs on: `Runtime` and `Page` on both
/// classes, `Log` where layout exists.
pub(crate) fn attach_existing(
    transport: &Transport,
    target: &str,
    class: Class,
) -> Result<Session, Error> {
    let attached = transport.call(
        <AttachToTargetParams as Command>::METHOD,
        command_value(&AttachToTargetParams {
            target_id: target.to_owned(),
            flatten: Some(true),
        })?,
        None,
        CALL_TIMEOUT,
    )?;
    let session_id = attached
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Protocol("Target.attachToTarget named no session".to_owned()))?
        .to_owned();
    let session = Session::new(transport.clone(), session_id, target.to_owned());
    let enables: &[&str] = match class {
        Class::Light => &["Runtime.enable", "Page.enable"],
        _ => &["Runtime.enable", "Page.enable", "Log.enable"],
    };
    if class != Class::Light {
        answer_dialogs(&session);
    }
    for method in enables {
        session.call(method, json!({}))?;
    }
    Ok(session)
}

/// Answer the page's dialogs, which hold it still until someone does:
/// an `alert` and the question before leaving a page are accepted, a
/// `confirm` and a `prompt` cancelled, as the light class does. One
/// thread answers for every page of the connection and ends with it.
pub(crate) fn answer_dialogs(session: &Session) {
    let transport = session.transport().clone();
    if !transport.keep(&session.session_id) {
        return;
    }
    let opened = transport.subscribe("Page.javascriptDialogOpening");
    std::thread::spawn(move || {
        while let Ok(event) = opened.recv() {
            let Some(page) = event.session_id.as_deref().filter(|id| transport.keeps(id)) else {
                continue;
            };
            let kind = event.params.get("type").and_then(Value::as_str);
            let accept = matches!(kind, Some("alert" | "beforeunload"));
            let _ = transport.call(
                "Page.handleJavaScriptDialog",
                json!({ "accept": accept }),
                Some(page),
                CALL_TIMEOUT,
            );
        }
    });
}

fn command_value<C: Command>(params: &C) -> Result<Value, Error> {
    serde_json::to_value(params).map_err(|error| Error::Protocol(format!("{}: {error}", C::METHOD)))
}

fn decode<R: serde::de::DeserializeOwned>(value: Value, what: &str) -> Result<R, Error> {
    serde_json::from_value(value).map_err(|error| Error::Protocol(format!("{what}: {error}")))
}
