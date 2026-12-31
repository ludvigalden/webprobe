//! Sessions: one target, attached explicitly with `flatten`, its
//! domains enabled by name, its commands wrapped in the session id
//! (flat demux over one websocket).

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher as _, RandomState};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
    /// The world of webprobe's own scripts in the document that stands.
    world: Arc<World>,
    /// The sessions of the page's frames of other sites and of its
    /// workers, which the browser runs apart from it.
    pub(crate) kin: Arc<Mutex<BTreeSet<String>>>,
    /// Those of them that are frames, and what each is given.
    pub(crate) frames: Arc<Mutex<Frames>>,
    /// Of a frame of another origin a block entered: how its steps say that
    /// the one document it was entered on is gone.
    pinned: Option<Arc<str>>,
}

/// The name of the world webprobe's own scripts run in: it shares the
/// page's document and none of its globals, so a page that replaces
/// `JSON.stringify` or `querySelector` decides nothing a script here
/// answers.
pub(crate) const WORLD: &str = "webprobe";

/// How often a script is sent again whose world went with its document
/// before it ran.
const WORLD_TRIES: usize = 5;
/// The pause before it is, longer each time.
const WORLD_PAUSE: Duration = Duration::from_millis(10);

/// The frames of other sites a page holds, and the commands of the page
/// that reach a frame only on a session of its own, in the order sent.
#[derive(Default)]
pub(crate) struct Frames {
    pub(crate) setup: Vec<(&'static str, Value)>,
    /// Each frame's session, and the frame.
    pub(crate) sessions: BTreeMap<String, String>,
    /// How many of them have gone.
    pub(crate) left: usize,
}

struct World {
    /// The execution context, until its document goes.
    context: Mutex<Option<i64>>,
    /// The mark the world carries, and what it says. A browser may give a
    /// later document's context the number of one that is gone: a script
    /// that does not find the mark is in another world and runs nothing. A
    /// page could answer any name, but does not know what to say.
    mark: String,
    says: String,
}

impl Session {
    pub(crate) fn new(transport: Transport, session_id: String, target_id: TargetId) -> Self {
        Self {
            transport,
            session_id,
            target_id,
            routed: Arc::new(AtomicBool::new(false)),
            kin: Arc::default(),
            frames: Arc::default(),
            pinned: None,
            world: Arc::new(World {
                context: Mutex::new(None),
                mark: format!("webprobe-{}", crate::netcount::own_token()),
                says: format!(
                    "{:x}",
                    RandomState::new().hash_one(crate::netcount::own_token())
                ),
            }),
        }
    }

    /// A frame of another origin as a page of its own, served by `session`:
    /// its world is made once, in the document that stands then, and what is
    /// asked of it later ends with `gone` where that document went.
    pub(crate) fn of_frame(&self, session: String, frame: String, gone: String) -> Self {
        Self {
            pinned: Some(gone.into()),
            ..Self::new(self.transport.clone(), session, frame)
        }
    }

    /// Make the world of a frame [`Session::of_frame`] names.
    pub(crate) fn open_world(&self, deadline: Duration) -> Result<(), Error> {
        let id = self.world_of(&self.target_id, deadline)?;
        *self.world.context.lock().unwrap() = Some(id);
        Ok(())
    }

    /// The session of the page's own that serves `frame`, where the browser
    /// runs that apart.
    pub(crate) fn serving(&self, frame: &str) -> Option<String> {
        let frames = self.frames.lock().unwrap();
        let served = frames.sessions.iter().find(|(_, of)| *of == frame);
        served.map(|(session, _)| session.clone())
    }

    /// That the document a block entered is there no more.
    pub(crate) fn gone(&self) -> Error {
        Error::Protocol(self.pinned.as_deref().unwrap_or_default().to_owned())
    }

    /// An answer of a frame's session, where the document entered may have
    /// gone, with its world and the objects of it.
    fn settled(&self, answer: Result<Value, Error>) -> Result<Value, Error> {
        const GONE: [&str; 7] = [
            "Cannot find context",
            "Execution context was destroyed",
            "Inspected target navigated or closed",
            "Could not find object with given id",
            "Session with given id not found",
            "No frame",
            "Target crashed",
        ];
        match answer {
            Err(Error::Protocol(why))
                if self.pinned.is_some() && GONE.iter().any(|gone| why.contains(gone)) =>
            {
                Err(self.gone())
            }
            answer => answer,
        }
    }

    /// Take the session's one router seat: `true` for the first caller,
    /// `false` for every later one, whichever clone it asks through.
    pub(crate) fn take_router_seat(&self) -> bool {
        !self.routed.swap(true, Ordering::AcqRel)
    }

    /// Give a command of the page to its frames of other sites too: those
    /// that stand, and each that comes. A frame a command fails on is gone,
    /// or shares its process with one that has it.
    pub(crate) fn give(&self, method: &'static str, params: &Value) {
        let mut frames = self.frames.lock().unwrap();
        if frames.setup.is_empty() {
            // Scripts of a document run where its page domain is on.
            frames.setup.push(("Page.enable", json!({})));
        }
        // A script adds to those before it, any other command replaces.
        if method == "Fetch.disable" {
            frames.setup.retain(|(given, _)| *given != "Fetch.enable");
        }
        if method != "Page.addScriptToEvaluateOnNewDocument" {
            frames.setup.retain(|(given, _)| *given != method);
        }
        if method != "Fetch.disable" {
            frames.setup.push((method, params.clone()));
        }
        for frame in frames.sessions.keys() {
            let _ = self.transport.send(method, params.clone(), Some(frame));
        }
    }

    /// [`Session::call`], for the page's frames of other sites too.
    pub(crate) fn call_all(&self, method: &'static str, params: Value) -> Result<Value, Error> {
        self.give(method, &params);
        self.call(method, params)
    }

    /// Answer a request that the page, or a frame of another site, waits
    /// with, where it does.
    pub(crate) fn answer(
        &self,
        event: &crate::transport::Event,
        method: &str,
        params: Value,
    ) -> Result<Value, Error> {
        let from = event.session_id.as_deref().unwrap_or(&self.session_id);
        self.transport
            .call(method, params, Some(from), CALL_TIMEOUT)
    }

    /// Whether the page told of this event, itself or by a frame of another
    /// site or a worker of its own.
    pub(crate) fn hears(&self, event: &crate::transport::Event) -> bool {
        event
            .session_id
            .as_deref()
            .is_none_or(|from| from == self.session_id || self.kin.lock().unwrap().contains(from))
    }

    /// The transport the session's commands ride.
    pub(crate) fn transport(&self) -> &Transport {
        &self.transport
    }

    /// One session-scoped command with the default deadline.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, Error> {
        self.call_within(method, params, self.patience())
    }

    /// How long the page may take over one answer.
    pub(crate) fn patience(&self) -> Duration {
        self.transport.patience()
    }

    /// One session-scoped command with the caller's deadline.
    pub fn call_within(
        &self,
        method: &str,
        params: Value,
        deadline: Duration,
    ) -> Result<Value, Error> {
        self.settled(
            self.transport
                .call(method, params, Some(&self.session_id), deadline),
        )
    }

    /// The execution context of webprobe's own scripts in the document that
    /// stands, made on first use.
    pub(crate) fn world(&self, deadline: Duration) -> Result<i64, Error> {
        let mut context = self.world.context.lock().unwrap();
        if let Some(id) = *context {
            return Ok(id);
        }
        if self.pinned.is_some() {
            return Err(self.gone());
        }
        let id = self.world_of(&self.target_id, deadline)?;
        *context = Some(id);
        Ok(id)
    }

    /// webprobe's own world in the document a frame holds now, marked.
    fn world_of(&self, frame: &str, deadline: Duration) -> Result<i64, Error> {
        let make = || {
            let made = self.call_within(
                "Page.createIsolatedWorld",
                json!({ "frameId": frame, "worldName": WORLD }),
                deadline,
            )?;
            made.get("executionContextId")
                .and_then(Value::as_i64)
                .ok_or_else(|| Error::Protocol("the isolated world has no context".to_owned()))
        };
        let mut id = make()?;
        for _ in 0..WORLD_TRIES {
            let mark = format!(
                "Object.defineProperty(this,{},{{value:{}}})&&1",
                Value::from(self.world.mark.as_str()),
                Value::from(self.world.says.as_str())
            );
            self.call_within(
                "Runtime.evaluate",
                json!({ "expression": mark, "contextId": id }),
                deadline,
            )?;
            // A document has one world of the name: the same number again
            // says the mark went to it, and to no page that came between.
            let again = make()?;
            if again == id {
                break;
            }
            id = again;
        }
        Ok(id)
    }

    /// Whether a remote object lives in webprobe's own world.
    pub(crate) fn is_ours(&self, object: &Value) -> Result<bool, Error> {
        let asked = format!(
            "function(){{return globalThis[{}]==={};}}",
            Value::from(self.world.mark.as_str()),
            Value::from(self.world.says.as_str())
        );
        let answer = self.call(
            "Runtime.callFunctionOn",
            json!({ "functionDeclaration": asked, "objectId": object, "returnByValue": true }),
        )?;
        Ok(answer.pointer("/result/value") == Some(&Value::Bool(true)))
    }

    /// Forget the world a document took with it, unless it is the only one
    /// there may be.
    pub(crate) fn leave_world(&self) {
        if self.pinned.is_some() {
            return;
        }
        *self.world.context.lock().unwrap() = None;
    }

    /// `Runtime.evaluate` in webprobe's own world. A script whose world was
    /// gone before it ran is sent to the next document's; one that began
    /// is never sent again.
    pub(crate) fn evaluate_in_world(
        &self,
        params: Value,
        deadline: Duration,
    ) -> Result<Value, Error> {
        self.evaluate_in(None, params, deadline)
    }

    /// The same in the world of a frame inside the page, or of the page.
    pub(crate) fn evaluate_in(
        &self,
        frame: Option<&str>,
        mut params: Value,
        deadline: Duration,
    ) -> Result<Value, Error> {
        let until = Instant::now() + deadline;
        let mark = Value::from(self.world.mark.as_str());
        let says = Value::from(self.world.says.as_str());
        let script = params["expression"].as_str().unwrap_or_default();
        let script = script.trim_end().trim_end_matches(';');
        params["expression"] = json!(format!("this[{mark}]==={says}?({script}\n):{mark}"));
        let mut tried = 0;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            tried += 1;
            let world = match frame {
                Some(frame) => self.world_of(frame, left),
                None => self.world(left),
            };
            let answer = world.and_then(|id| {
                params["contextId"] = json!(id);
                self.call_within("Runtime.evaluate", params.clone(), left)
            });
            let elsewhere = match &answer {
                Ok(answer) => answer.pointer("/result/value") == Some(&mark),
                Err(Error::Protocol(why)) => {
                    why.contains("Cannot find context") || why.contains("No frame")
                }
                Err(_) => false,
            };
            if !elsewhere {
                return answer;
            }
            if self.pinned.is_some() && frame.is_none() {
                return Err(self.gone());
            }
            self.leave_world();
            if tried >= WORLD_TRIES {
                return answer.and(Err(Error::Protocol(
                    "Cannot find context with specified id".to_owned(),
                )));
            }
            std::thread::sleep(WORLD_PAUSE * tried as u32);
        }
    }

    /// Evaluate an expression in webprobe's own world, its value returned
    /// by-value when there is one.
    pub(crate) fn read(&self, expression: &str) -> Result<Value, Error> {
        Ok(self.outcome(expression)?.unwrap_or(Value::Null))
    }

    /// The same, with what the expression threw where it threw.
    pub(crate) fn outcome(&self, expression: &str) -> Result<Result<Value, String>, Error> {
        let params = json!({ "expression": expression, "returnByValue": true });
        value_of(
            &self.evaluate_in_world(params, self.patience())?,
            &self.transport,
        )
    }

    /// Evaluate an expression in the page's own world, which the page
    /// governs: for what only the page's scripts know.
    pub fn evaluate(&self, expression: &str) -> Result<Value, Error> {
        let params = EvaluateParams {
            expression: expression.to_owned(),
            return_by_value: Some(true),
            ..EvaluateParams::default()
        };
        Ok(value_of(&self.command(&params)?, &self.transport)?.unwrap_or(Value::Null))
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

/// An evaluation's value, or what it threw; a selector the browser refused
/// is an error of its own.
pub(crate) fn value_of(returned: &Value, t: &Transport) -> Result<Result<Value, String>, Error> {
    // The page's own scripts throw a SyntaxError too, from a getter a
    // read calls: only the browser's words for a selector count.
    let thrown = returned
        .pointer("/exceptionDetails/exception")
        .filter(|thrown| thrown.get("className").and_then(Value::as_str) == Some("DOMException"))
        .and_then(|thrown| thrown.get("description").and_then(Value::as_str))
        .and_then(|thrown| thrown.strip_prefix("SyntaxError: "))
        .filter(|thrown| {
            thrown.contains("is not a valid selector")
                || thrown.starts_with("The string did not match the expected pattern")
        });
    if let Some(thrown) = thrown {
        return Err(Error::Selector(first_line(&t.redacted(thrown))));
    }
    if let Some(threw) = threw(returned, t) {
        return Ok(Err(threw));
    }
    Ok(Ok(returned
        .get("result")
        .and_then(|result| result.get("value"))
        .cloned()
        .unwrap_or(Value::Null)))
}

/// What a script threw, in the engine's words, from an evaluation's answer.
///
/// The first line only, cut after the run's secrets are redacted: a cut
/// before would leave a line of a secret of several.
pub(crate) fn threw(answer: &Value, t: &Transport) -> Option<String> {
    let details = answer.get("exceptionDetails")?;
    let said = details
        .pointer("/exception/description")
        .or_else(|| details.pointer("/exception/value"))
        .or_else(|| details.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("an unnamed exception");
    Some(first_line(&t.redacted(said)))
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or_default().to_owned()
}

/// Where a new target opens.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// As the browser likes: nobody is looking.
    Any,
    /// A tab behind the one in front of its window. A click in a window's
    /// front tab brings the window forward and takes the keyboard from
    /// whoever is typing; one in a tab behind it does neither.
    Behind,
    /// A window of its own, behind the others.
    Window,
}

/// Keep a page awake that nobody sees. chromium neither paints a tab
/// behind another or a covered window nor gives it a click or a key, and
/// says nothing of it.
pub(crate) const AWAKE: (&str, &str) = ("Emulation.setFocusEmulationEnabled", "enabled");

/// Create a target at `url` inside `context` (a browser context id) and
/// return its id. Explicit attach, not auto-attach.
pub(crate) fn create(
    transport: &Transport,
    url: &str,
    context: Option<&str>,
    place: Place,
) -> Result<String, Error> {
    let created = transport.call(
        <CreateTargetParams as Command>::METHOD,
        command_value(&CreateTargetParams {
            url: url.to_owned(),
            browser_context_id: context.map(str::to_owned),
            background: (place != Place::Any).then_some(true),
            new_window: (place == Place::Window).then_some(true),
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
    answer_dialogs(&session, class != Class::Light);
    for method in enables {
        session.call(method, json!({}))?;
    }
    Ok(session)
}

/// Answer the page's dialogs, which hold it still until someone does:
/// an `alert` and the question before leaving a page are accepted, a
/// `confirm` and a `prompt` cancelled, as the light class does by itself
/// (`answer` false: its dialogs are only heard). One thread answers for
/// every page of the connection and ends with it.
pub(crate) fn answer_dialogs(session: &Session, answer: bool) {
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
            if !accept {
                let asked = event.params.get("message").and_then(Value::as_str);
                let asked = transport.brief(asked.unwrap_or_default());
                let kind = kind.unwrap_or_default();
                let clause = format!("; the page asked {kind} {asked:?} and was told no");
                transport.refuse(page, clause);
            }
            if !answer {
                continue;
            }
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
