//! The shared and service workers of the run's contexts. A page never
//! tells of them: the browser runs them for a whole context, and announces
//! them to a session of the browser itself.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::Error;
use crate::context::RouteRule;
use crate::hostguard::HostGuard;
use crate::session::{CALL_TIMEOUT, Session};
use crate::transport::{Event, Transport};

/// What went past a `route` that cannot hold it, for the next guard drain.
pub(crate) type Past = Arc<Mutex<Vec<String>>>;

/// The new pages the follower of the workers was announced, while a `popup`
/// block or an `expect-no-request` holds each at its start on a session of
/// its own. The browser lets a page go for every session at the first one's
/// word, so the follower's comes after theirs.
#[derive(Default)]
pub(crate) struct Holds(Mutex<Held>);

#[derive(Default)]
struct Held {
    holders: usize,
    /// Announced and not let go: the page, its session and the announcer's.
    waiting: Vec<(String, String, String)>,
    /// Let go by its holder before the follower heard of it.
    done: BTreeSet<String>,
}

/// New pages are held as long as it lives.
pub(crate) struct Hold(Transport);

impl Hold {
    pub(crate) fn new(transport: &Transport) -> Self {
        transport.holds.0.lock().unwrap().holders += 1;
        Self(transport.clone())
    }

    pub(crate) fn transport(&self) -> &Transport {
        &self.0
    }

    /// The holder has let `page` go.
    pub(crate) fn done(&self, page: &str) {
        let mut held = self.0.holds.0.lock().unwrap();
        match held.waiting.iter().position(|(held, ..)| held == page) {
            Some(at) => {
                let (_, session, announcer) = held.waiting.swap_remove(at);
                let_go(&self.0, &session, &announcer);
            }
            None => {
                held.done.insert(page.to_owned());
            }
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let mut held = self.0.holds.0.lock().unwrap();
        held.holders -= 1;
        if held.holders == 0 {
            held.done.clear();
            for (_, session, announcer) in std::mem::take(&mut held.waiting) {
                let_go(&self.0, &session, &announcer);
            }
        }
    }
}

/// Let a page of the follower's go on, and out of its sight.
fn let_go(transport: &Transport, session: &str, announcer: &str) {
    let go = "Runtime.runIfWaitingForDebugger";
    let _ = transport.send(go, json!({}), Some(session));
    let leave = json!({ "sessionId": session });
    let _ = transport.send("Target.detachFromTarget", leave, Some(announcer));
}

/// The follower of every shared and service worker, from its start on.
pub(crate) struct Workers {
    transport: Transport,
    /// The browser's own session the workers are announced to.
    announced: String,
    contexts: Arc<Mutex<BTreeMap<String, Given>>>,
}

/// The workers of one context, and what each is given.
struct Given {
    /// A session no target has: its kin are the workers.
    session: Session,
    /// The service workers that came, by target: one that is started again
    /// keeps its own, one registered anew has another.
    services: BTreeSet<String>,
    /// The sessions of the service workers.
    serving: Arc<Mutex<BTreeSet<String>>>,
    routes: Option<Routes>,
    /// What gives one the context's declared identity.
    identity: Option<Value>,
}

#[derive(Clone)]
struct Routes {
    /// The patterns of the rules, as the browser takes them.
    asked: Vec<Value>,
    rules: Arc<Mutex<Vec<RouteRule>>>,
    guard: Option<Arc<HostGuard>>,
    /// Whether the context leaves its service workers unrouted.
    spares_services: bool,
}

/// The context workers of the browser's own profile are filed under.
const OWN: &str = "";

fn of<'a>(
    contexts: &'a mut BTreeMap<String, Given>,
    transport: &Transport,
    context: &str,
) -> &'a mut Given {
    contexts.entry(context.to_owned()).or_insert_with(|| {
        let name = format!("the workers of {context:?}");
        let session = Session::new(transport.clone(), name, String::new());
        Given {
            session,
            services: BTreeSet::new(),
            serving: Arc::default(),
            routes: None,
            identity: None,
        }
    })
}

/// What pauses no request, and keeps every page and worker that starts from
/// then on within reach of a later `route`: chromium decides at the start of
/// one whether what it asks for can be paused.
fn nothing_paused() -> Value {
    json!({ "urlPattern": "webprobe-pauses-nothing:*" })
}

fn text<'a>(event: &'a Event, at: &str) -> &'a str {
    let text = event.params.pointer(at).and_then(Value::as_str);
    text.unwrap_or_default()
}

impl Workers {
    /// `contexts` are those the run made: a worker of any other is of the
    /// browser's own profile.
    pub(crate) fn start(transport: &Transport, contexts: &[String]) -> Result<Self, Error> {
        let own = transport.call(
            "Target.attachToBrowserTarget",
            json!({}),
            None,
            CALL_TIMEOUT,
        )?;
        let announced = own.get("sessionId").and_then(Value::as_str);
        let announced = announced
            .ok_or_else(|| {
                Error::Protocol("Target.attachToBrowserTarget named no session".to_owned())
            })?
            .to_owned();
        let workers = Self {
            transport: transport.clone(),
            announced: announced.clone(),
            contexts: Arc::default(),
        };
        for context in contexts {
            workers.join(Some(context));
        }
        workers.follow();
        workers.hold_back();
        workers.ask()?;
        transport.call(
            "Target.setAutoAttach",
            json!({
                "autoAttach": true,
                "waitForDebuggerOnStart": true,
                "flatten": true,
                // Where a page is left out, the browser holds the opener of
                // a new one for good.
                "filter": [
                    { "type": "page" },
                    { "type": "shared_worker" },
                    { "type": "service_worker" },
                ],
            }),
            Some(&announced),
            CALL_TIMEOUT,
        )?;
        Ok(workers)
    }

    /// Make a context known; answers the session its workers are kin of.
    pub(crate) fn join(&self, context: Option<&str>) -> Session {
        let mut contexts = self.contexts.lock().unwrap();
        of(&mut contexts, &self.transport, context.unwrap_or(OWN))
            .session
            .clone()
    }

    pub(crate) fn leave(&self, context: Option<&str>) {
        let mut contexts = self.contexts.lock().unwrap();
        contexts.remove(context.unwrap_or(OWN));
    }

    /// Whether a worker of any context told of this event.
    pub(crate) fn heard(&self, event: &Event) -> bool {
        let contexts = self.contexts.lock().unwrap();
        event.session_id.is_some() && contexts.values().any(|given| given.session.hears(event))
    }

    /// Give each worker of a context that comes from here on its identity.
    pub(crate) fn identify(&self, context: Option<&str>, identity: &Value) {
        let mut contexts = self.contexts.lock().unwrap();
        let given = of(&mut contexts, &self.transport, context.unwrap_or(OWN));
        given.identity = Some(identity.clone());
    }

    /// Hold by `rules`, whose patterns are `asked`, what the sessions of a
    /// context's pages do not: see [`Self::hold_back`].
    pub(crate) fn route(
        &self,
        context: Option<&str>,
        asked: Vec<Value>,
        rules: &Arc<Mutex<Vec<RouteRule>>>,
        past: &Past,
        guard: Option<&Arc<HostGuard>>,
        spares_services: bool,
    ) -> Result<(), Error> {
        let (session, serving) = {
            let mut contexts = self.contexts.lock().unwrap();
            let given = of(&mut contexts, &self.transport, context.unwrap_or(OWN));
            given.routes = Some(Routes {
                asked,
                rules: Arc::clone(rules),
                guard: guard.cloned(),
                spares_services,
            });
            (given.session.clone(), Arc::clone(&given.serving))
        };
        // For the sockets of its workers, which nothing holds.
        crate::context::spawn_router(
            session,
            Arc::clone(rules),
            guard.cloned(),
            Arc::clone(past),
            spares_services.then_some(serving),
        );
        self.ask()
    }

    /// Have the browser pause what the routes of any context are about.
    fn ask(&self) -> Result<(), Error> {
        let mut patterns = vec![nothing_paused()];
        for given in self.contexts.lock().unwrap().values() {
            patterns.extend(given.routes.iter().flat_map(|to| to.asked.clone()));
        }
        let params = json!({ "patterns": patterns });
        let on = Some(self.announced.as_str());
        self.transport
            .call("Fetch.enable", params, on, CALL_TIMEOUT)
            .map(drop)
    }

    /// Answer what the browser's own session pauses. It holds what no
    /// session of a page can: the requests of shared and service workers and
    /// their scripts, of a frame of another site or a page as it goes, and of
    /// a page nobody attached to. What a page's session let through comes by
    /// here again, and is judged by the same rules.
    fn hold_back(&self) {
        let events = self.transport.subscribe_all(&[
            "Target.attachedToTarget",
            "Page.frameAttached",
            "Fetch.requestPaused",
        ]);
        let contexts = Arc::clone(&self.contexts);
        let session = Session::new(
            self.transport.clone(),
            self.announced.clone(),
            String::new(),
        );
        std::thread::spawn(move || {
            // Whose each page, worker and frame is; whether it is a service
            // worker's.
            let mut places: BTreeMap<String, (String, bool)> = BTreeMap::new();
            // The context of the page that opened last.
            let mut last = OWN.to_owned();
            while let Ok(event) = events.recv() {
                let ours = event.session_id.as_deref() == Some(&session.session_id);
                match event.method.as_str() {
                    "Target.attachedToTarget" if ours => {
                        let of = text(&event, "/targetInfo/browserContextId").to_owned();
                        let kind = text(&event, "/targetInfo/type");
                        let service = kind == "service_worker";
                        if kind == "page" {
                            last.clone_from(&of);
                        }
                        let target = text(&event, "/targetInfo/targetId").to_owned();
                        places.insert(target, (of, service));
                    }
                    "Page.frameAttached" => {
                        if let Some(place) = places.get(text(&event, "/parentFrameId")).cloned() {
                            places.insert(text(&event, "/frameId").to_owned(), place);
                        }
                    }
                    "Fetch.requestPaused" if ours => {
                        let place = places.get(text(&event, "/frameId"));
                        let service = place.is_some_and(|(_, service)| *service);
                        let routes = {
                            let contexts = contexts.lock().unwrap();
                            // Only of a window nobody attached to are the
                            // frames not told, and such a one is closed soon.
                            let of = place.map_or(last.as_str(), |(of, _)| of.as_str());
                            let given = contexts.get(of).or_else(|| contexts.get(OWN));
                            given.and_then(|given| given.routes.clone())
                        };
                        match routes.filter(|to| !(service && to.spares_services)) {
                            Some(to) => crate::context::answer_paused(
                                &session,
                                &event,
                                &to.rules,
                                to.guard.as_deref(),
                            ),
                            None => {
                                let go = json!({ "requestId": text(&event, "/requestId") });
                                let _ = session.answer(&event, "Fetch.continueRequest", go);
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
    }

    /// The service workers a context has had, and how to know a new one.
    pub(crate) fn services(&self, context: Option<&str>) -> Services {
        let context = context.unwrap_or(OWN);
        let contexts = self.contexts.lock().unwrap();
        let known = contexts.get(context);
        Services {
            announced: self.announced.clone(),
            context: context.to_owned(),
            others: contexts.keys().cloned().collect(),
            known: known.map_or_else(BTreeSet::new, |given| given.services.clone()),
        }
    }

    fn follow(&self) {
        let attached = self.transport.subscribe("Target.attachedToTarget");
        let contexts = Arc::clone(&self.contexts);
        let transport = self.transport.clone();
        let announced = self.announced.clone();
        std::thread::spawn(move || {
            while let Ok(event) = attached.recv() {
                let session = text(&event, "/sessionId");
                let mut contexts = contexts.lock().unwrap();
                let kind = text(&event, "/targetInfo/type");
                let context = if event.session_id.as_deref() == Some(&announced) {
                    // An extension's worker is no page's.
                    let own = text(&event, "/targetInfo/url").starts_with("chrome-extension:");
                    if own || !matches!(kind, "shared_worker" | "service_worker") {
                        let page = text(&event, "/targetInfo/targetId").to_owned();
                        let mut held = transport.holds.0.lock().unwrap();
                        if held.holders == 0 || held.done.remove(&page) {
                            let_go(&transport, session, &announced);
                        } else {
                            let wait = (page, session.to_owned(), announced.clone());
                            held.waiting.push(wait);
                        }
                        continue;
                    }
                    let named = text(&event, "/targetInfo/browserContextId");
                    let known = contexts.contains_key(named);
                    if known { named } else { OWN }.to_owned()
                } else {
                    // A worker one of them started.
                    let parent = contexts.iter().find(|(_, given)| {
                        event.session_id.is_some() && given.session.hears(&event)
                    });
                    let Some((context, _)) = parent else {
                        continue;
                    };
                    context.clone()
                };
                let given = of(&mut contexts, &transport, &context);
                let service = kind == "service_worker";
                if service {
                    let target = text(&event, "/targetInfo/targetId");
                    given.services.insert(target.to_owned());
                    given.serving.lock().unwrap().insert(session.to_owned());
                }
                given.session.kin.lock().unwrap().insert(session.to_owned());
                let send = |method: &str, params: Value| {
                    let _ = transport.send(method, params, Some(session));
                };
                if let Some(identity) = given.identity.clone() {
                    let id = Some(session);
                    let sent = transport.send("Emulation.setUserAgentOverride", identity, id);
                    let target = text(&event, "/targetInfo/targetId").to_owned();
                    let transport = transport.clone();
                    // Read behind the release, as one still held may not
                    // answer; one that refused it is closed.
                    std::thread::spawn(move || {
                        if let Ok(sent) = sent
                            && matches!(sent.wait(CALL_TIMEOUT), Err(Error::Protocol(_)))
                        {
                            let close = json!({ "targetId": target });
                            let _ = transport.send("Target.closeTarget", close, None);
                        }
                    });
                }
                send("Network.enable", json!({}));
                send(
                    "Target.setAutoAttach",
                    crate::context::kin_auto_attach(false),
                );
                send("Runtime.runIfWaitingForDebugger", json!({}));
            }
        });
    }
}

/// The service workers a context had when a watch began.
pub(crate) struct Services {
    announced: String,
    context: String,
    others: BTreeSet<String>,
    known: BTreeSet<String>,
}

impl Services {
    /// The address of a service worker the context did not have, where the
    /// event announces one: the browser asks for its script, and tells of
    /// the request on no session.
    pub(crate) fn asked(&mut self, event: &Event) -> Option<String> {
        let named = text(event, "/targetInfo/browserContextId");
        let ours = if self.context == OWN {
            !self.others.contains(named)
        } else {
            named == self.context
        };
        let url = text(event, "/targetInfo/url");
        (event.session_id.as_deref() == Some(&self.announced)
            && text(event, "/targetInfo/type") == "service_worker"
            && ours
            && self
                .known
                .insert(text(event, "/targetInfo/targetId").to_owned()))
        .then(|| url.to_owned())
    }
}
