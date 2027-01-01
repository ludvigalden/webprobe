//! The context and page model: each browser context owns a jar and its
//! pages share it; the default and the named contexts stand beside each
//! other, and pages park and re-enter by name inside their own.

use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};
use webprobe_kdl::types::{RouteAction, StorageArea};
use webprobe_plan::Capability;

use crate::Error;
use crate::page::{BrowserDriver as _, CdpPage, PageError};
use crate::session::Session;
use crate::transport::Event;

/// One route rule, as the router thread answers paused requests with.
#[derive(Clone, Debug)]
pub struct RouteRule {
    pub pattern: String,
    pub action: RouteAction,
    pub status: u64,
    pub body: Vec<u8>,
    pub content_type: Option<String>,
    /// Only requests of this method match; `None` matches any.
    pub method: Option<String>,
}

/// What a request watch could not hear, of what it saw.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Unheard {
    /// Tabs the page opened that came to no address.
    pub tabs: usize,
    /// Frames of another site that left: the browser tells of nothing they
    /// ask for as they do.
    pub frames: usize,
}

/// One cookie of the context jar, as a `cookies` read reports it.
#[derive(Clone, Debug)]
pub struct CookieRecord {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: String,
    /// When the cookie expires, in seconds since the epoch; `None` for a
    /// session cookie (CDP reports one as -1).
    pub expires: Option<f64>,
}

/// A CDP cookie's expiry: seconds since the epoch, or `None` for a
/// session cookie, which CDP reports as -1 (or with `session` set).
fn expiry(cookie: &Json) -> Option<f64> {
    if cookie.get("session").and_then(Json::as_bool) == Some(true) {
        return None;
    }
    cookie
        .get("expires")
        .and_then(Json::as_f64)
        .filter(|expires| *expires > 0.0)
}

/// One cookie a `set-cookie` (or a response's `Set-Cookie`) writes.
#[derive(Clone, Debug, Default)]
pub struct CookieWrite {
    pub name: String,
    pub value: String,
    pub url: Option<String>,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub secure: Option<bool>,
    pub http_only: Option<bool>,
    pub same_site: Option<String>,
    /// When the cookie expires, in seconds since the epoch; `None` writes
    /// a session cookie.
    pub expires: Option<f64>,
}

/// One response a `response` container read back.
#[derive(Clone, Debug)]
pub struct ResponseRecord {
    pub url: String,
    pub status: u64,
    /// The body, or why the browser could not read it back.
    pub body: Result<String, String>,
    /// The response's headers as the browser received them, names
    /// lower-cased; a header the browser folded holds its joined value.
    pub headers: Vec<(String, String)>,
}

/// One request an `expect-no-request` watch saw sent.
#[derive(Clone, Debug)]
pub struct RequestRecord {
    pub url: String,
    pub method: String,
}

/// A parked page of one context: everything a live page holds, saved
/// while another page is current.
pub(crate) struct Parked {
    pub(crate) name: Option<String>,
    pub(crate) session: Session,
    frames: crate::frames::Nest,
    pointer: (f64, f64),
    pub(crate) watch: Vec<Receiver<Event>>,
    console: Vec<Receiver<Event>>,
    console_lines: Vec<(String, String)>,
    net: Option<crate::waits::NetWatch>,
    net_error: Option<String>,
    /// The parked page's driver sheet and whether its CSS channel is
    /// on: per-session state, so parking saves it with the rest.
    sheet: Option<String>,
    css_on: bool,
    /// The time zone the parked page emulates.
    zone: Option<String>,
    /// The text zoom its document was last given.
    zoom: Option<u64>,
    /// Whether it left a step without an answer.
    unanswered: bool,
}

/// One browser context the run or session holds: the name a session
/// re-enters it by (`None` for the default), the CDP context id (`None`
/// where the browser's own default context is shared), its parked
/// pages, and the settings its pages open under. The jar belongs to
/// the context; its pages share it.
pub(crate) struct ContextState {
    pub(crate) name: Option<String>,
    pub(crate) id: Option<String>,
    pub(crate) parked: Vec<Parked>,
    /// The context's route rules, shared with its router threads.
    pub(crate) routes: Arc<Mutex<Vec<RouteRule>>>,
    /// The context's extra request headers.
    pub(crate) extra_headers: Vec<(String, String)>,
    /// Whether the session command now running set them, rather than
    /// one before it.
    pub(crate) extra_headers_fresh: bool,
    /// The context's init scripts, installed on every page it opens.
    pub(crate) init_scripts: Vec<String>,
    /// The context's viewport, applied at every page open.
    pub(crate) viewport: Option<(u64, u64, Option<String>)>,
    /// The policy the context opened with, applied to every page it
    /// opens; a session re-entry compares against it.
    pub(crate) policy: crate::page::ContextPolicy,
    /// The context's text zoom, a percent of the root font size; 100
    /// is the unaugmented size. The sheet lives in one document, so
    /// every navigation re-applies it.
    pub(crate) text_zoom: Option<u64>,
    /// What an `emulate` of the context asks of each page it opens.
    emulated: Vec<Emulated>,
}

/// One `emulate` step's properties.
#[derive(Clone, Default)]
struct Emulated {
    color_scheme: Option<String>,
    reduced_motion: Option<String>,
    media: Option<String>,
    touch: Option<bool>,
    javascript: Option<bool>,
    locale: Option<String>,
    timezone: Option<String>,
}

impl Parked {
    /// The target the parked page's session is attached to.
    pub(crate) fn target_id(&self) -> &str {
        &self.session.target_id
    }
}

impl ContextState {
    fn new(name: Option<String>, id: Option<String>, policy: crate::page::ContextPolicy) -> Self {
        Self {
            name,
            id,
            parked: Vec::new(),
            routes: Arc::new(Mutex::new(Vec::new())),
            extra_headers: Vec::new(),
            extra_headers_fresh: false,
            init_scripts: Vec::new(),
            viewport: None,
            policy,
            text_zoom: None,
            emulated: Vec::new(),
        }
    }
}

/// The network events a `response` container reads its match from.
pub(crate) struct ResponseWatch {
    requests: Receiver<Event>,
    responses: Receiver<Event>,
    finished: Receiver<Event>,
    failed: Receiver<Event>,
}

/// The download a `download` container watches for. The full class
/// reads CDP download events; the light engine emits none at all
/// (recorded probe, lightpanda 1.0.4), so its watch polls the sink for
/// a file that was not there at the arm and whose size has stopped
/// moving.
pub(crate) enum DownloadWatch {
    Events {
        dir: std::path::PathBuf,
        begin: Receiver<Event>,
        progress: Receiver<Event>,
        /// What the server answers, to tell a refusal from a slow file.
        answered: Receiver<Event>,
        coming: Coming,
    },
    /// In an attached browser, whose own folder is left alone: the file
    /// is followed there and moved to the run once whole.
    Attached {
        answered: Receiver<Event>,
        coming: Coming,
        /// What is asked for from here on is the step's.
        mark: u64,
    },
    Poll {
        dir: std::path::PathBuf,
        present: Vec<String>,
        /// Whether the transfer that writes it has ended.
        transfers: Transfers,
    },
}

impl CdpPage {
    /// The proxy a context opened now takes: the host guard's sink, on
    /// the full class (chromium) when the launch has no proxy of the
    /// document's own; `None` without a guard, on light (whose router
    /// alone guards) and beside a declared proxy (which the router alone
    /// guards too, so as not to unseat it).
    ///
    /// # Errors
    ///
    /// A guard on the full class whose sink could not listen: the
    /// context is not opened unguarded at the network.
    fn context_proxy(&self) -> Result<Option<(String, String)>, PageError> {
        let Some(guard) = self.host_guard.as_ref().filter(|guard| guard.keeps_hosts()) else {
            return Ok(None);
        };
        if !self.driver.is_full() || self.driver.launch_proxy() {
            return Ok(None);
        }
        guard.context_proxy().map(Some).ok_or_else(|| {
            PageError::Backend(Error::Protocol(
                "the allow-hosts sink could not listen on loopback".into(),
            ))
        })
    }

    /// Refuses the browser's own default context (a persistent
    /// profile's) under a host guard on the full class: no proxy of the
    /// guard's can be given to a context webprobe does not create, and
    /// the router alone would leave a worker's or a socket's request
    /// free.
    fn shared_profile_guarded(&self) -> Result<(), PageError> {
        let hosts = self
            .host_guard
            .as_ref()
            .is_some_and(|guard| guard.keeps_hosts());
        if hosts && self.driver.is_full() && !self.driver.launch_proxy() {
            return Err(PageError::Backend(Error::Protocol(
                "allow-hosts cannot guard a persistent profile's context: webprobe gives its \
                 network no proxy"
                    .into(),
            )));
        }
        Ok(())
    }

    /// Open the run's next browser context: the jar and storage
    /// partition belong to the context, never to the run. One context
    /// at a time — a context opened while another is live is refused —
    /// and a persistent-profile run instead uses the browser's own
    /// default context, whose jar is the reused profile's. In an
    /// attached browser only an unnamed context does.
    pub(crate) fn open_context_impl(&mut self, name: Option<&str>) -> Result<(), PageError> {
        if !self.contexts.is_empty() {
            return Err(PageError::Backend(Error::Protocol(
                "a context opened while another is live".into(),
            )));
        }
        let own = name.is_some() && self.driver.is_attached();
        let id = if self.shared_profile && !own {
            self.shared_profile_guarded()?;
            None
        } else {
            let proxy = self.context_proxy()?;
            Some(self.make_context(proxy)?)
        };
        let policy = self.pending_policy.clone();
        self.contexts.push(ContextState::new(None, id, policy));
        self.current = self.contexts.len() - 1;
        Ok(())
    }

    /// Open the session's context `name` names, or re-enter the context
    /// that name already opened (the answer says which); an unnamed
    /// context addresses the session's persistent default. A named
    /// context persists until the session ends — nothing here closes
    /// one. Re-entry carries exactly the options the context opened
    /// with, and the browser-process options freeze at the session's
    /// first context.
    pub(crate) fn open_named_context_impl(
        &mut self,
        name: Option<&str>,
    ) -> Result<bool, PageError> {
        let policy = self.pending_policy.clone();
        match policy.ignore_https_errors {
            stance if self.process_stance.is_none() => self.process_stance = Some(stance),
            stance if self.process_stance != Some(stance) => {
                return Err(PageError::ProcessOptionsFrozen(match name {
                    Some(name) => format!("context {name:?}"),
                    None => "the default context".to_owned(),
                }));
            }
            _ => {}
        }
        let reenter = |page: &mut Self, at: usize| {
            if page.contexts[at].policy != policy {
                return Err(PageError::ContextOptionsDiffer(
                    page.contexts[at]
                        .name
                        .clone()
                        .unwrap_or_else(|| "the default context".to_owned()),
                ));
            }
            page.park_current_into_context();
            page.current = at;
            Ok(true)
        };
        let create = |page: &mut Self, name: Option<String>| -> Result<bool, PageError> {
            if !page.contexts.is_empty() {
                page.gate(Capability::MultiBrowserContext)?;
            }
            // A persistent-profile run shares the browser's own default
            // context only; a named context beside it is its own.
            let id = if page.shared_profile && name.is_none() {
                page.shared_profile_guarded()?;
                None
            } else {
                let proxy = page.context_proxy()?;
                Some(page.make_context(proxy)?)
            };
            // The page in front stays its own context's.
            page.park_current_into_context();
            page.contexts
                .push(ContextState::new(name, id, policy.clone()));
            page.current = page.contexts.len() - 1;
            Ok(false)
        };
        match name {
            Some(name) => match self
                .contexts
                .iter()
                .position(|context| context.name.as_deref() == Some(name))
            {
                Some(at) => reenter(self, at),
                None => create(self, Some(name.to_owned())),
            },
            None => match self.default_at() {
                Some(at) => reenter(self, at),
                None => create(self, None),
            },
        }
    }

    /// A browser context, known to the follower of the workers before a page
    /// of it can start one.
    fn make_context(&mut self, proxy: Option<(String, String)>) -> Result<String, PageError> {
        let id = self.driver.create_context(proxy).map_err(backend)?;
        if let Some(workers) = &self.workers {
            workers.join(Some(&id));
        }
        Ok(id)
    }

    /// Close the current context: every page it holds, then the context
    /// itself. The one-shot context block runs this on every way out; a
    /// session never does — its named contexts persist to session end.
    pub(crate) fn close_context_impl(&mut self) -> Result<(), PageError> {
        let mut first = None;
        let parked = self
            .context()
            .into_iter()
            .flat_map(|context| &context.parked);
        let pages = self.session.iter().chain(parked.map(|page| &page.session));
        let pages: Vec<String> = pages.map(|page| page.session_id.clone()).collect();
        for page in &pages {
            self.await_files(page);
        }
        if let Some(session) = self.session.take() {
            self.current_name = None;
            self.frames.clear();
            self.pointer = (0.0, 0.0);
            self.watch.clear();
            self.net = None;
            self.net_error = None;
            if let Err(error) = self.close_left(&session) {
                first.get_or_insert(error);
            }
        }
        let context = if self.current < self.contexts.len() {
            Some(self.contexts.remove(self.current))
        } else {
            None
        };
        self.current = 0;
        if let Some(context) = context {
            for page in context.parked {
                if let Err(error) = self.close_left(&page.session) {
                    first.get_or_insert(error);
                }
            }
            if let Some(id) = context.id {
                if let Err(error) = self.driver.dispose_context(&id) {
                    first.get_or_insert(error);
                }
                if let Some(workers) = &self.workers {
                    workers.leave(Some(&id));
                }
            }
        }
        first.map_or(Ok(()), |error| Err(backend(error)))
    }

    /// A session's `reset`: close every context it holds, each one's
    /// pages first, so the jar, storage, routes, extra headers, init
    /// scripts and viewport that belonged to them go too, and forget
    /// the per-page state a later segment would otherwise inherit. The
    /// browser process, its frozen certificate stance and its network
    /// counter stay. Every context is tried; the first failure answers.
    pub fn reset_contexts(&mut self) -> Result<(), PageError> {
        self.park_current_into_context();
        let mut first = None;
        while !self.contexts.is_empty() {
            self.current = self.contexts.len() - 1;
            if let Err(error) = self.close_context_impl() {
                first.get_or_insert(error);
            }
        }
        self.current = 0;
        self.current_name = None;
        self.responses = None;
        self.request_watch = None;
        self.past.lock().unwrap().clear();
        self.download = None;
        self.popup = None;
        self.frames.clear();
        self.pointer = (0.0, 0.0);
        self.watch.clear();
        self.console.clear();
        self.console_lines.clear();
        self.net = None;
        self.net_error = None;
        self.requests = None;
        self.last_download = None;
        self.inspector_sheet = None;
        self.css_on = false;
        // The document responses a `source=#true` read looked up belong
        // to the closed pages; the next read arms its watch afresh.
        self.source = None;
        // A popup the old contexts opened is no stray of the next
        // fetch's pages.
        self.forget_popups();
        first.map_or(Ok(()), Err)
    }

    /// Open one page of the current context, or re-enter the live page
    /// `name` names. The context's routes, extra headers and viewport
    /// apply at open. Returns whether an existing page was re-entered.
    pub(crate) fn open_page_named(&mut self, name: Option<&str>) -> Result<bool, PageError> {
        if self.contexts.is_empty() {
            return Err(PageError::Backend(Error::Protocol(
                "a page opened with no context".into(),
            )));
        }
        // A named page stays current past its block, until another opens.
        if name.is_some() && self.session.is_some() && self.current_name.as_deref() == name {
            return Ok(true);
        }
        self.park_current_into_context();
        if let Some(name) = name
            && let Some(at) = self.contexts[self.current]
                .parked
                .iter()
                .position(|page| page.name.as_deref() == Some(name))
        {
            // Re-entry switches the current page; it opens no target, so
            // it needs no concurrency the class may lack.
            self.restore(at)?;
            self.sync_light_zone()?;
            return Ok(true);
        }
        // The session's parked default page re-enters the same way: the
        // target the last segment left, its navigation and jar intact.
        if name.is_none()
            && self.sticky_default
            && let Some(at) = self.contexts[self.current]
                .parked
                .iter()
                .position(|page| page.name.is_none())
        {
            self.restore(at)?;
            self.sync_light_zone()?;
            return Ok(true);
        }
        if !self.contexts[self.current].parked.is_empty() {
            self.gate(Capability::MultiPageContext)?;
        }
        // A shared-profile run opens its pages in the browser's own
        // default context, whose jar is the reused profile's.
        let context = self.contexts[self.current].id.clone();
        let session = self
            .driver
            .attach("about:blank", context.as_deref())
            .map_err(backend)?;
        self.session = Some(session);
        self.current_name = name.map(str::to_owned);
        self.setup_current_page()?;
        Ok(false)
    }

    /// Everything a freshly attached page of the current context gets
    /// before its first step, then made the current page's state.
    pub(crate) fn setup_current_page(&mut self) -> Result<(), PageError> {
        let session = self.page_mut()?.clone();
        let light = self.driver.class() == webprobe_lease::Class::Light;
        let identity = self
            .context()
            .is_some_and(|context| context.policy.identity.is_some());
        if light && identity && self.own_agent.is_none() {
            // Read before any override of this browser: lightpanda's
            // override outlives the page that set it, within its context.
            self.own_agent = Some(page_agent(&session)?.0);
        }
        let setup = self.page_setup();
        self.watch_popups()?;
        if self.hears_external || self.hears_requests || identity {
            self.follow_workers()?;
        }
        if let (Some(workers), Some(identity)) = (&self.workers, &setup.identity) {
            let context = self.context().and_then(|context| context.id.as_deref());
            workers.identify(context, identity);
        }
        let prepared = prepare(&session, &setup)?;
        self.install_prepared(prepared);
        if light && let Some(sent) = &setup.identity {
            verify_identity(&session, sent)?;
        }
        // A fresh page emulates no zone, whatever an earlier page of
        // the light browser set.
        self.zone = None;
        self.sync_light_zone()?;
        self.apply_text_zoom()?;
        self.apply_emulated()
    }

    /// Emulate on the page now current what its context was given.
    pub(crate) fn apply_emulated(&mut self) -> Result<(), PageError> {
        let given = self.context().map(|context| context.emulated.clone());
        for one in given.unwrap_or_default() {
            self.emulate_impl(
                one.color_scheme.as_deref(),
                one.reduced_motion.as_deref(),
                one.media.as_deref(),
                one.touch,
                one.javascript,
                one.locale.as_deref(),
                one.timezone.as_deref(),
                None,
                true,
            )?;
        }
        Ok(())
    }

    /// Move the light browser's process-wide time zone to the current
    /// page's own: an earlier page's or context's override never
    /// reaches it. The empty zone id restores the browser's own zone.
    /// The full class's override is per page and needs no move.
    pub(crate) fn sync_light_zone(&mut self) -> Result<(), PageError> {
        if self.driver.class() != webprobe_lease::Class::Light || self.zone == self.light_zone {
            return Ok(());
        }
        let id = self.zone.clone().unwrap_or_default();
        self.page_mut()?
            .call("Emulation.setTimezoneOverride", json!({ "timezoneId": id }))
            .map_err(backend)?;
        self.light_zone = self.zone.clone();
        Ok(())
    }

    /// What the current context applies to every page it opens.
    pub(crate) fn page_setup(&self) -> PageSetup {
        let layout = self.declaration().support(Capability::Layout) == webprobe_plan::Support::Yes;
        match self.context() {
            Some(context) => PageSetup {
                init_scripts: context.init_scripts.clone(),
                layout,
                says_assert: self.driver.class() == webprobe_lease::Class::Light,
                extra_headers: self.sent_headers(context),
                // A proxy credential rides the Fetch domain's auth
                // handling, which pauses every request for the router
                // to continue, so a run with one always routes.
                // So does a host guard, which judges every request.
                routes: (!context.routes.lock().unwrap().is_empty()
                    || self.proxy_auth.is_some()
                    || self.host_guard.is_some()
                    || self.tells_whole())
                .then(|| Arc::clone(&context.routes)),
                told_whole: self.tells_whole(),
                past: Arc::clone(&self.past),
                viewport: context.viewport.clone(),
                policy: context.policy.clone(),
                identity: context.policy.identity.as_ref().map(|identity| {
                    // Lightpanda's version proof names a chromium agent
                    // it never sends (and would refuse as one naming
                    // Mozilla), so light sends the agent its page reads.
                    let own = if self.driver.class() == webprobe_lease::Class::Light {
                        self.own_agent.as_deref()
                    } else {
                        self.driver.proof.get("userAgent").and_then(Json::as_str)
                    };
                    identity_param(identity, own)
                }),
                proxy_auth: self.proxy_auth.clone(),
                host_guard: self.host_guard.clone(),
                awake: self.driver.owned().is_some(),
                webdriver_patch: !webprobe_solver::automation_reported(
                    self.solver.as_ref().map(webprobe_solver::Solver::launch),
                ),
            },
            None => PageSetup {
                layout,
                says_assert: self.driver.class() == webprobe_lease::Class::Light,
                webdriver_patch: !webprobe_solver::automation_reported(
                    self.solver.as_ref().map(webprobe_solver::Solver::launch),
                ),
                ..PageSetup::default()
            },
        }
    }

    /// Make a prepared page's watches the current page's, with a fresh
    /// frame stack, pointer and stylesheet channel.
    pub(crate) fn install_prepared(&mut self, prepared: crate::waits::Watches) {
        self.frames.clear();
        self.pointer = (0.0, 0.0);
        self.install_watches(prepared);
        // A fresh session has no CSS channel and no sheet; the zoom, if
        // the context set one, reaches this page's document after.
        self.css_on = false;
        self.inspector_sheet = None;
    }

    /// Make the parked page at `at` of the current context current.
    pub(crate) fn restore_parked(&mut self, at: usize) -> Result<(), PageError> {
        self.restore(at)
    }

    /// Park the current page, when one is current, and make the parked
    /// page at `at` of the current context current.
    fn restore(&mut self, at: usize) -> Result<(), PageError> {
        self.park_current_into_context();
        let page = self.contexts[self.current].parked.swap_remove(at);
        self.session = Some(page.session);
        self.current_name = page.name;
        self.frames = page.frames;
        self.pointer = page.pointer;
        self.watch = page.watch;
        self.console = page.console;
        self.console_lines = page.console_lines;
        self.net = page.net;
        self.net_error = page.net_error;
        self.inspector_sheet = page.sheet;
        self.css_on = page.css_on;
        self.zone = page.zone;
        self.unanswered = page.unanswered;
        self.show_current();
        // The zoom lives in a page's own document, so one set while
        // another page was current reaches this one now.
        if self
            .context()
            .is_some_and(|context| context.text_zoom != page.zoom)
        {
            self.apply_text_zoom()?;
        }
        Ok(())
    }

    /// The pages of the current context that are open and not current: what
    /// the context is given holds for them too.
    pub(crate) fn beside(&self) -> Vec<Session> {
        self.context().map_or_else(Vec::new, |context| {
            context
                .parked
                .iter()
                .map(|page| page.session.clone())
                .collect()
        })
    }

    /// Bring the re-entered page to the front: the one opened since hides
    /// it, and a hidden page draws no frame. A person's own browser keeps
    /// the tab it shows.
    fn show_current(&self) {
        if let Some(session) = &self.session
            && !self.light()
            && self.driver.owned().is_none()
        {
            // A page that is gone says so at its first step.
            let _ = session.call("Page.bringToFront", json!({}));
        }
    }

    /// Whether the current page, when one is open, is anonymous.
    pub(crate) fn page_is_anonymous(&self) -> bool {
        self.session.is_some() && self.current_name.is_none()
    }

    /// Park the current page into its own context, when one is current,
    /// keeping its name, frames and watches for the re-entry that
    /// restores it.
    pub(crate) fn park_current_into_context(&mut self) {
        let Some(context) = self.contexts.get_mut(self.current) else {
            return;
        };
        if let Some(session) = self.session.take() {
            context.parked.push(Parked {
                name: self.current_name.take(),
                session,
                frames: std::mem::take(&mut self.frames),
                pointer: self.pointer,
                watch: std::mem::take(&mut self.watch),
                console: std::mem::take(&mut self.console),
                console_lines: std::mem::take(&mut self.console_lines),
                net: self.net.take(),
                net_error: self.net_error.take(),
                sheet: self.inspector_sheet.take(),
                css_on: self.css_on,
                zone: self.zone.take(),
                zoom: context.text_zoom,
                unanswered: std::mem::take(&mut self.unanswered),
            });
        }
    }

    /// Park the current page, when one is current, keeping its name,
    /// frames and watches for the re-entry that restores it.
    pub(crate) fn park_current_impl(&mut self) {
        self.park_current_into_context();
    }

    /// Close one named page of the current context.
    /// Wait for the files a page asked for before it closes: an attached
    /// browser tells no more of one its page asked for once the page is
    /// gone, and the last page of a context the run made takes the
    /// context's downloads with it.
    pub(crate) fn await_files(&self, page: &str) {
        if let Some(owned) = self.driver.owned() {
            let apart = self.context().is_some_and(|context| context.id.is_some());
            let files = owned.files();
            files.wait(&owned, Some(page), apart, || !self.cancel.tripped());
        }
    }

    pub(crate) fn close_named_page_impl(&mut self, name: &str) -> Result<(), PageError> {
        if self.current_name.as_deref() == Some(name) {
            self.current_name = None;
            self.frames.clear();
            self.pointer = (0.0, 0.0);
            self.watch.clear();
            self.net = None;
            self.net_error = None;
            if let Some(session) = self.session.take() {
                self.await_files(&session.session_id);
                return self.close_left(&session).map_err(backend);
            }
            return Ok(());
        }
        let at = self
            .contexts
            .get(self.current)
            .ok_or_else(|| {
                PageError::Backend(Error::Protocol("a page closed with no context".into()))
            })?
            .parked
            .iter()
            .position(|page| page.name.as_deref() == Some(name))
            .ok_or_else(|| PageError::LocatorZero(format!("a page {name:?} to close")))?;
        let page = self.contexts[self.current].parked.remove(at);
        self.await_files(&page.session.session_id);
        self.close_left(&page.session).map_err(backend)
    }

    /// Close a page. Under `guard external=block` it is left first: its
    /// session tells of nothing that it asks for as it closes.
    pub(crate) fn close_left(&mut self, session: &Session) -> Result<(), Error> {
        let told = self.hears_external && !self.light() && self.driver.owned().is_none();
        if !told {
            return self.driver.close_target(session);
        }
        let arrives = session.subscribe("Page.frameNavigated");
        let until = Instant::now() + LEAVES;
        let blank = json!({ "url": "about:blank" });
        // One that cannot be left is closed as it is.
        if session.call_within("Page.navigate", blank, LEAVES).is_ok() {
            // The browser answers before the page it had is gone.
            while let Ok(event) =
                arrives.recv_timeout(until.saturating_duration_since(Instant::now()))
            {
                let its = event.session_id.as_deref() == Some(&session.session_id);
                if its && event.params.pointer("/frame/parentId").is_none() {
                    std::thread::sleep(TELLS);
                    break;
                }
            }
        }
        // Heard now, while it is known whose it is.
        self.closing = Some(session.clone());
        let asked = self.take_request_urls();
        self.closing = None;
        self.closed_urls.extend(asked.unwrap_or_default());
        self.driver.close_target(session)?;
        // A close that comes as the blank page does is lost now and then,
        // though the browser answered it.
        let until = Instant::now() + LEAVES;
        let mut tries = 0;
        while self.driver.stands(session) && Instant::now() < until {
            tries += 1;
            if tries % 10 == 0 {
                self.driver.close_target(session)?;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    /// A session of the current context for jar operations: the current
    /// page's, or a transient page opened and closed around the call
    /// (the jar survives close and re-create; the context does not).
    pub(crate) fn with_jar<T>(
        &mut self,
        op: impl FnOnce(&Session) -> Result<T, PageError>,
    ) -> Result<T, PageError> {
        let transient = self.session.is_none();
        if transient {
            self.open_page_named(None)?;
        }
        let session = self
            .session
            .clone()
            .ok_or_else(|| PageError::Backend(Error::Protocol("no page for the jar".into())))?;
        let answer = op(&session);
        if transient {
            let _ = self.close_page();
        }
        answer
    }

    /// The context's cookies, filtered by `name` and matched to `url` by
    /// the browser's own jar semantics. A `name` that matches zero or
    /// several cookies is an error, not a null value.
    pub(crate) fn read_cookies_impl(
        &mut self,
        name: Option<&str>,
        url: Option<&str>,
    ) -> Result<Vec<CookieRecord>, PageError> {
        self.gate(Capability::CookieJar)?;
        // Vet refuses the step there; no other way leads to a person's jar.
        if self.driver.owned().is_some() {
            return Err(PageError::AttachRefused(
                "the cookies of an attached browser are not read".to_owned(),
            ));
        }
        let mut params = json!({});
        if let Some(url) = url {
            params["urls"] = json!([url]);
        }
        // Without an address the page answers for its own; with no page
        // open the whole of the context's jar is meant.
        let read = if url.is_none() && self.session.is_none() {
            let mut whole = json!({});
            if let Some(id) = self.context().and_then(|context| context.id.clone()) {
                whole["browserContextId"] = json!(id);
            }
            self.driver
                .transport()
                .call(
                    "Storage.getCookies",
                    whole,
                    None,
                    crate::session::CALL_TIMEOUT,
                )
                .map_err(backend)?
        } else {
            self.with_jar(|session| session.call("Network.getCookies", params).map_err(backend))?
        };
        let mut cookies = Vec::new();
        for cookie in read
            .get("cookies")
            .and_then(Json::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            let text = |key: &str| {
                cookie
                    .get(key)
                    .and_then(Json::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            cookies.push(CookieRecord {
                name: text("name"),
                value: text("value"),
                domain: text("domain"),
                path: text("path"),
                secure: cookie
                    .get("secure")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                http_only: cookie
                    .get("httpOnly")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                same_site: text("sameSite"),
                expires: expiry(cookie),
            });
        }
        match name {
            None => Ok(cookies),
            Some(name) => match cookies.iter().filter(|cookie| cookie.name == name).count() {
                1 => Ok(cookies
                    .into_iter()
                    .filter(|cookie| cookie.name == name)
                    .collect()),
                other => Err(PageError::CookieUnmatched(name.to_owned(), other)),
            },
        }
    }

    /// Write one cookie into the context's jar.
    pub(crate) fn write_cookie_impl(&mut self, cookie: &CookieWrite) -> Result<(), PageError> {
        self.gate(Capability::CookieJar)?;
        if cookie.value.contains([';', '\r', '\n', '\0']) {
            return Err(PageError::CookieWriteFailed(format!(
                "{} (a cookie's value holds no `;` and no line break)",
                cookie.name
            )));
        }
        let mut params = json!({
            "name": cookie.name,
            "value": cookie.value,
        });
        if let Some(url) = &cookie.url {
            params["url"] = json!(url);
        }
        if let Some(domain) = &cookie.domain {
            params["domain"] = json!(domain);
        }
        if let Some(path) = &cookie.path {
            params["path"] = json!(path);
        }
        if let Some(secure) = cookie.secure {
            params["secure"] = json!(secure);
        }
        if let Some(http_only) = cookie.http_only {
            params["httpOnly"] = json!(http_only);
        }
        if let Some(same_site) = &cookie.same_site {
            params["sameSite"] = json!(same_site);
        }
        if let Some(expires) = cookie.expires {
            params["expires"] = json!(expires);
        }
        let written = self.with_jar(|session| {
            let written = session.call("Network.setCookie", params);
            written.map_err(|error| match error {
                Error::Protocol(why) if why.contains("cookie") || why.contains("URL must") => {
                    PageError::CookieWriteFailed(format!("{} ({why})", cookie.name))
                }
                error => backend(error),
            })
        })?;
        if written.get("success").and_then(Json::as_bool) != Some(true) {
            return Err(PageError::CookieWriteFailed(cookie.name.clone()));
        }
        Ok(())
    }

    /// Clear the context's jar, or one cookie of it by name. CDP's
    /// deleteCookies refuses a name with no scope, so the jar itself
    /// supplies each match's own domain and path; a name the jar does
    /// not hold is already cleared.
    pub(crate) fn clear_cookies_impl(&mut self, name: Option<&str>) -> Result<(), PageError> {
        self.gate(Capability::CookieJar)?;
        self.with_jar(|session| match name {
            None => session
                .call("Network.clearBrowserCookies", json!({}))
                .map_err(backend)
                .map(|_| ()),
            Some(name) => {
                let read = session
                    .call("Network.getCookies", json!({}))
                    .map_err(backend)?;
                for cookie in read
                    .get("cookies")
                    .and_then(Json::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
                {
                    let text =
                        |key: &str| cookie.get(key).and_then(Json::as_str).unwrap_or_default();
                    if text("name") != name {
                        continue;
                    }
                    session
                        .call(
                            "Network.deleteCookies",
                            json!({
                                "name": name,
                                "domain": text("domain"),
                                "path": text("path"),
                            }),
                        )
                        .map_err(backend)?;
                }
                Ok(())
            }
        })
    }

    /// The browser's own default-context jar, read browser-wide through
    /// `Storage.getCookies`: no page, no created context, the jar the
    /// reused profile itself holds.
    pub(crate) fn profile_jar_impl(&mut self) -> Result<Vec<CookieRecord>, PageError> {
        self.gate(Capability::CookieJar)?;
        let params = serde_json::to_value(crate::protocol::storage::GetCookiesParams::default())
            .map_err(|error| backend(Error::Protocol(error.to_string())))?;
        let read = self
            .driver
            .transport()
            .call(
                "Storage.getCookies",
                params,
                None,
                crate::session::CALL_TIMEOUT,
            )
            .map_err(backend)?;
        let mut cookies = Vec::new();
        for cookie in read
            .get("cookies")
            .and_then(Json::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            let text = |key: &str| {
                cookie
                    .get(key)
                    .and_then(Json::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            cookies.push(CookieRecord {
                name: text("name"),
                value: text("value"),
                domain: text("domain"),
                path: text("path"),
                secure: cookie
                    .get("secure")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                http_only: cookie
                    .get("httpOnly")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                same_site: text("sameSite"),
                expires: expiry(cookie),
            });
        }
        Ok(cookies)
    }

    /// The url each live page of the current context stands at: the
    /// parked pages in the order they were opened, then the current
    /// page. A page that cannot answer fails the read, never drops out
    /// of it; the blank page is not listed.
    pub(crate) fn page_urls_impl(&mut self) -> Result<Vec<String>, PageError> {
        let mut sessions: Vec<Session> = Vec::new();
        if let Some(context) = self.context() {
            sessions.extend(context.parked.iter().map(|page| page.session.clone()));
        }
        sessions.extend(self.session.clone());
        let mut urls = Vec::new();
        for session in sessions {
            let answer = session.read("location.href").map_err(backend)?;
            if let Some(url) = answer.as_str()
                && url != "about:blank"
            {
                urls.push(url.to_owned());
            }
        }
        Ok(urls)
    }

    /// One storage area of the current page's origin, key to value.
    pub(crate) fn read_storage_impl(
        &mut self,
        area: StorageArea,
    ) -> Result<Vec<(String, String)>, PageError> {
        self.gate(Capability::Dom)?;
        self.gate(Capability::Js)?;
        let store = match area {
            StorageArea::Local => "localStorage",
            StorageArea::Session => "sessionStorage",
        };
        // By position: a key that `Storage` has a member of the same name
        // for, as `key` or `length`, is no property of it.
        let script = format!(
            "(function(){{const s={store},a=[];for(let i=0;i<s.length;i++)\
             a.push([s.key(i),s.getItem(s.key(i))]);return JSON.stringify(a);}})()"
        );
        let read = self.on_page(|page| page.evaluate_json(&script))?;
        let mut rows = Vec::new();
        for entry in read.as_array().map(Vec::as_slice).unwrap_or(&[]) {
            let mut cells = entry.as_array().map(Vec::as_slice).unwrap_or(&[]).iter();
            let key = cells.next().and_then(Json::as_str).unwrap_or_default();
            let value = cells.next().and_then(Json::as_str).unwrap_or_default();
            rows.push((key.to_owned(), value.to_owned()));
        }
        Ok(rows)
    }

    /// The current context's extra request headers, applied to every
    /// page it opens and to the current page now.
    pub(crate) fn set_extra_headers_impl(
        &mut self,
        headers: &[(String, String)],
    ) -> Result<(), PageError> {
        let token = |name: &str| {
            let plain =
                |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
            !name.is_empty() && name.bytes().all(plain)
        };
        if let Some((name, _)) = headers
            .iter()
            .find(|(name, value)| !token(name) || value.contains(['\r', '\n', '\0']))
        {
            return Err(PageError::Unusable(format!(
                "header {name:?}: a name is letters, digits and `-`, and a value one line"
            )));
        }
        self.gate(Capability::NetworkEvents)?;
        if let Some(context) = self.context_mut() {
            context.extra_headers = headers.to_vec();
            context.extra_headers_fresh = true;
        }
        if let Some(context) = self.context() {
            let sent = self.sent_headers(context);
            for page in self.beside() {
                extra_headers_on(&page, &sent)?;
            }
        }
        if self.session.is_some() {
            self.apply_extra_headers()?;
        }
        Ok(())
    }

    /// Add one route rule; the current context's pages route by every rule.
    pub(crate) fn add_route_impl(&mut self, rule: RouteRule) -> Result<(), PageError> {
        self.gate(Capability::FetchRouting)?;
        if let Some(context) = self.context_mut() {
            context.routes.lock().unwrap().push(rule);
        }
        self.arm_routes()
    }

    /// Intercept by every rule's pattern on each page of the context, and
    /// on its workers, and start the routers that answer paused requests by
    /// the rules.
    fn arm_routes(&mut self) -> Result<(), PageError> {
        self.follow_workers()?;
        let whole = self.tells_whole();
        let Some(context) = self.context() else {
            return Ok(());
        };
        let rules = Arc::clone(&context.routes);
        let routed = !rules.lock().unwrap().is_empty();
        let needed = routed || whole || self.proxy_auth.is_some() || self.host_guard.is_some();
        let bypass = routed
            && self.driver.class() == webprobe_lease::Class::Full
            && context.policy.service_workers.is_none();
        for page in self.session.clone().into_iter().chain(self.beside()) {
            if !needed {
                page.call_all("Fetch.disable", json!({})).map_err(backend)?;
                continue;
            }
            arm_routes_on(
                &page,
                Arc::clone(&rules),
                self.proxy_auth.is_some(),
                self.host_guard.clone(),
                whole,
                &self.past,
            )?;
            if bypass {
                page.call_all("Network.setBypassServiceWorker", json!({ "bypass": true }))
                    .map_err(backend)?;
            }
        }
        if routed && let Some(workers) = &self.workers {
            workers
                .route(
                    context.id.as_deref(),
                    asked_by(&rules),
                    &rules,
                    &self.past,
                    self.host_guard.as_ref(),
                    context.policy.service_workers
                        == Some(webprobe_kdl::types::ServiceWorkers::Allow),
                )
                .map_err(backend)?;
        }
        Ok(())
    }

    /// Whether every request of the current page is paused to be told.
    fn tells_whole(&self) -> bool {
        !self.light() && (self.hears_external || self.request_watch.is_some())
    }

    /// Follow the shared and service workers of the run's contexts from
    /// here on, where the browser is the run's own: one somebody uses has
    /// workers that are not to be held.
    fn follow_workers(&mut self) -> Result<(), PageError> {
        if self.workers.is_some() || self.light() || self.driver.owned().is_some() {
            return Ok(());
        }
        let contexts: Vec<String> = self
            .contexts
            .iter()
            .filter_map(|context| context.id.clone())
            .collect();
        let transport = self.driver.transport();
        let workers = crate::workers::Workers::start(transport, &contexts).map_err(backend)?;
        self.workers = Some(workers);
        Ok(())
    }

    /// `guard external=block` judges every request of the run.
    pub(crate) fn hear_external_impl(&mut self) {
        self.hears_external = true;
    }

    /// The run routes requests or watches for one: what its pages start is
    /// within reach only where it is followed from their own start on.
    pub(crate) fn hear_requests_impl(&mut self) {
        self.hears_requests = true;
    }

    /// End the watch of an `expect-no-request`, and pause again only what
    /// the page's routes ask for.
    pub(crate) fn end_request_watch(&mut self) {
        if self.request_watch.take().is_some() && !self.light() {
            // A page that is gone needs none.
            let _ = self.arm_routes();
        }
    }

    /// Apply the current context's extra headers to the current page's
    /// session.
    fn apply_extra_headers(&mut self) -> Result<(), PageError> {
        let Some(session) = self.session.clone() else {
            return Ok(());
        };
        let Some(context) = self.context() else {
            return Ok(());
        };
        extra_headers_on(&session, &self.sent_headers(context))
    }

    /// The extra headers a page of `context` sends: the session
    /// command's own and the context's `extra-headers`. Of a name both
    /// give, in any case, the later one wins: `extra-headers` of the
    /// command itself, but never those an earlier command left.
    fn sent_headers(&self, context: &ContextState) -> Vec<(String, String)> {
        let (under, over) = if context.extra_headers_fresh {
            (&self.command_headers, &context.extra_headers)
        } else {
            (&context.extra_headers, &self.command_headers)
        };
        under
            .iter()
            .filter(|(name, _)| !over.iter().any(|(own, _)| own.eq_ignore_ascii_case(name)))
            .chain(over)
            .cloned()
            .collect()
    }

    /// The request headers a session's command gives every page it
    /// uses, in every context, until the next call replaces them: on
    /// the pages open now, and on each page opened from here on. Every
    /// page is tried; the first failure answers.
    pub fn set_command_headers(&mut self, headers: &[(String, String)]) -> Result<(), PageError> {
        for context in &mut self.contexts {
            context.extra_headers_fresh = false;
        }
        if self.command_headers == headers {
            return Ok(());
        }
        self.gate(Capability::NetworkEvents)?;
        self.command_headers = headers.to_vec();
        let mut first = None;
        for context in &self.contexts {
            let sent = self.sent_headers(context);
            for page in &context.parked {
                if let Err(error) = extra_headers_on(&page.session, &sent) {
                    first.get_or_insert(error);
                }
            }
        }
        if let Err(error) = self.apply_extra_headers() {
            first.get_or_insert(error);
        }
        first.map_or(Ok(()), Err)
    }

    /// The current context's viewport, applied to every page it opens
    /// and to the current page now.
    pub(crate) fn set_viewport_impl(
        &mut self,
        width: u64,
        height: u64,
        dpr: Option<String>,
    ) -> Result<(), PageError> {
        self.gate(Capability::EmulationViewport)?;
        if let Some(context) = self.context_mut() {
            context.viewport = Some((width, height, dpr.clone()));
        }
        for page in self.beside() {
            viewport_on(&page, width, height, dpr.as_deref())?;
        }
        if self.session.is_some() {
            self.apply_viewport(width, height, dpr.as_deref())?;
            self.next_frame()?;
        }
        Ok(())
    }

    fn apply_viewport(
        &mut self,
        width: u64,
        height: u64,
        dpr: Option<&str>,
    ) -> Result<(), PageError> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| PageError::Backend(Error::Protocol("no page".into())))?;
        viewport_on(session, width, height, dpr)
    }

    /// The rule the current context's text zoom asks of the current
    /// document: a root font size in percent, or nothing at 100, where
    /// an empty sheet restores the unaugmented size.
    pub(crate) fn zoom_rule(&self) -> String {
        match self.context().and_then(|context| context.text_zoom) {
            Some(pct) if pct != 100 => format!(":root{{font-size:{pct}% !important}}"),
            _ => String::new(),
        }
    }

    /// Write `text` into the page's one driver sheet, creating the
    /// sheet for the current document when there is none. The channel
    /// is the DevTools inspector stylesheet: the browser applies the
    /// sheet itself, so no page script runs and no page CSP is
    /// consulted — verified against the pinned full build, including a
    /// `style-src 'none'` page, on 2026-11-08.
    pub(crate) fn set_inspector_sheet(&mut self, text: &str) -> Result<(), PageError> {
        let page = self.page_mut()?.clone();
        if !self.css_on {
            page.call("DOM.enable", json!({})).map_err(backend)?;
            page.call("CSS.enable", json!({})).map_err(backend)?;
            self.css_on = true;
        }
        // A page that goes on by itself, as at a click, takes its sheet
        // along: the document that stands is given one of its own.
        let mut left = 3;
        loop {
            left -= 1;
            let sheet = match self.inspector_sheet.clone() {
                Some(sheet) => sheet,
                None => {
                    let made = make_sheet(&page)?;
                    // A document that `back` or the page itself came back to
                    // was kept with the sheet it had: that one holds no more.
                    let of = self.zoomed.entry(page.session_id.clone()).or_default();
                    for sheet in of.sheets.iter().rev().take(KEPT_SHEETS) {
                        let empty = json!({ "styleSheetId": sheet, "text": "" });
                        let _ = page.call("CSS.setStyleSheetText", empty);
                    }
                    of.sheets.push(made.clone());
                    made
                }
            };
            self.inspector_sheet = Some(sheet.clone());
            let params = json!({ "styleSheetId": sheet, "text": text });
            match page.call("CSS.setStyleSheetText", params) {
                Err(Error::Protocol(why))
                    if left > 0 && why.contains("No style sheet with given id") =>
                {
                    self.inspector_sheet = None;
                }
                written => return written.map(drop).map_err(backend),
            }
        }
    }

    /// Apply the current context's text zoom to the current document.
    /// The sheet lives in one document, so every navigation re-applies.
    pub(crate) fn apply_text_zoom(&mut self) -> Result<(), PageError> {
        if self
            .context()
            .and_then(|context| context.text_zoom)
            .is_none()
        {
            return Ok(());
        }
        let page = self.page_mut()?.clone();
        // Read before the sheet is made: a page that goes on meanwhile is
        // given another at the next step.
        let at = page.transport().documents(&page.session_id);
        let rule = self.zoom_rule();
        self.set_inspector_sheet(&rule)?;
        self.zoomed.entry(page.session_id).or_default().at = at;
        Ok(())
    }

    /// Give the text zoom to the document the page went to by itself, by a
    /// link or a script: the sheet stayed with the one it left. A page that
    /// is closed needs none, and a later step says that it is.
    pub(crate) fn keep_text_zoom(&mut self) -> Result<(), PageError> {
        let Some(page) = self.session.clone() else {
            return Ok(());
        };
        let Some(zoomed) = self.zoomed.get(&page.session_id) else {
            return Ok(());
        };
        let (transport, id) = (page.transport(), &page.session_id);
        if transport.documents(id) == zoomed.at || transport.closed(id) {
            return Ok(());
        }
        // A page that redirects moves again as its sheet is made.
        let mut left = 3;
        loop {
            left -= 1;
            let at = transport.documents(id);
            self.inspector_sheet = None;
            match self.apply_text_zoom() {
                Err(_) if transport.closed(id) => return Ok(()),
                // Refused: it moved, or is moving and has not said so.
                Err(error)
                    if transport.documents(id) != at
                        || matches!(error, PageError::Backend(Error::Protocol(_))) =>
                {
                    if left == 0 {
                        return Err(PageError::PageGone(
                            "the page went to another document each time it was given its text \
                             zoom; wait for the page it ends at first (`wait-url`)"
                                .to_owned(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                done => return done,
            }
        }
    }

    /// The static and media emulation forms, gated per property; `again`
    /// where a page takes what its context was given.
    #[allow(clippy::too_many_arguments)] // one parameter per emulation property
    pub(crate) fn emulate_impl(
        &mut self,
        color_scheme: Option<&str>,
        reduced_motion: Option<&str>,
        media: Option<&str>,
        touch: Option<bool>,
        javascript: Option<bool>,
        locale: Option<&str>,
        timezone: Option<&str>,
        text_zoom: Option<u64>,
        again: bool,
    ) -> Result<String, PageError> {
        let mut observed = Vec::new();
        if color_scheme.is_some() || reduced_motion.is_some() || media.is_some() {
            self.gate(Capability::MediaEmulation)?;
        }
        if locale.is_some() || javascript.is_some() {
            self.gate(Capability::EmulationEnvironment)?;
        }
        if timezone.is_some() {
            self.gate(Capability::EmulationTimezone)?;
            // A light build launched without the override flag (an
            // override binary, whose identity is probed beside the
            // launch) would answer the zone and ignore it.
            if self.light() && !self.driver.light_timezone() {
                return Err(PageError::CapabilityRefused(
                    Capability::EmulationTimezone.spelling(),
                ));
            }
        }
        // In a context, before a page of it is open: for each that opens.
        let ahead = self.session.is_none();
        if ahead {
            if touch.is_some() {
                self.gate(Capability::EmulationViewport)?;
            }
            if text_zoom.is_some() {
                self.gate(Capability::TextZoom)?;
            }
            let own = |text: Option<&str>| text.map(str::to_owned);
            let asked = Emulated {
                color_scheme: own(color_scheme),
                reduced_motion: own(reduced_motion),
                media: own(media),
                touch,
                javascript,
                locale: own(locale),
                timezone: own(timezone),
            };
            if let Some(context) = self.context_mut() {
                context.emulated.push(asked);
                context.text_zoom = text_zoom.or(context.text_zoom);
            }
            return Ok("emulated in every page the context opens".to_owned());
        }
        let mut features = Vec::new();
        if let Some(scheme) = color_scheme {
            features.push(json!({ "name": "prefers-color-scheme", "value": scheme }));
            observed.push(format!("color-scheme={scheme}"));
        }
        if let Some(motion) = reduced_motion {
            features.push(json!({ "name": "prefers-reduced-motion", "value": motion }));
            observed.push(format!("reduced-motion={motion}"));
        }
        if !features.is_empty() || media.is_some() {
            if let Some(media) = media {
                observed.push(format!("media={media}"));
            }
            // The browser takes the media whole: what an earlier step set
            // on the page is given again.
            let page = self.page_mut()?.target_id.clone();
            let known = self.media.entry(page).or_default();
            known.1 = media.map(str::to_owned).or(known.1.take());
            for feature in features {
                known.0.retain(|other| other["name"] != feature["name"]);
                known.0.push(feature);
            }
            let mut params = json!({ "features": known.0 });
            if let Some(media) = &known.1 {
                params["media"] = json!(media);
            }
            self.page_mut()?
                .call_all("Emulation.setEmulatedMedia", params)
                .map_err(backend)?;
            self.next_frame()?;
        }
        if let Some(enabled) = touch {
            self.gate(Capability::EmulationViewport)?;
            self.page_mut()?
                .call_all(
                    "Emulation.setTouchEmulationEnabled",
                    json!({ "enabled": enabled }),
                )
                .map_err(backend)?;
            observed.push(format!("touch={enabled}"));
        }
        if let Some(disabled) = javascript.map(|enabled| !enabled) {
            self.page_mut()?
                .call_all(
                    "Emulation.setScriptExecutionDisabled",
                    json!({ "value": disabled }),
                )
                .map_err(backend)?;
            observed.push(format!("javascript={:?}", !disabled));
        }
        if let Some(locale) = locale {
            self.page_mut()?
                .call_all("Emulation.setLocaleOverride", json!({ "locale": locale }))
                .map(|_| ())
                .or_else(|error| match error {
                    // A tab a page opened shares its opener's process, which
                    // has the context's locale already.
                    Error::Protocol(why) if again && why.contains("already in effect") => Ok(()),
                    Error::Protocol(why) if why.contains("Invalid locale") => {
                        Err(PageError::Unusable(format!("locale {locale:?}")))
                    }
                    error => Err(backend(error)),
                })?;
            observed.push(format!("locale={locale}"));
        }
        if let Some(timezone) = timezone {
            self.page_mut()?
                .call_all(
                    "Emulation.setTimezoneOverride",
                    json!({ "timezoneId": timezone }),
                )
                .map_err(|error| match error {
                    Error::Protocol(why) if why.contains("Invalid timezone") => {
                        PageError::Unusable(format!("time zone {timezone:?}"))
                    }
                    error => backend(error),
                })?;
            self.zone = Some(timezone.to_owned());
            if self.driver.class() == webprobe_lease::Class::Light {
                self.light_zone = self.zone.clone();
            }
            observed.push(format!("timezone={timezone}"));
        }
        if let Some(pct) = text_zoom {
            self.gate(Capability::TextZoom)?;
            if let Some(context) = self.context_mut() {
                context.text_zoom = Some(pct);
            }
            self.apply_text_zoom()?;
            observed.push(format!("text-zoom={pct}%"));
        }
        Ok(if observed.is_empty() {
            "emulate (nothing to emulate)".to_owned()
        } else {
            format!("emulated {}", observed.join(" "))
        })
    }

    /// Arm response capture on the current page: every response from
    /// here on is a candidate for the next read-back.
    pub(crate) fn arm_response_impl(&mut self) -> Result<(), PageError> {
        self.gate(Capability::NetworkEvents)?;
        let Some(session) = self.session.clone() else {
            return Err(PageError::Backend(Error::Protocol(
                "a response container with no page".into(),
            )));
        };
        self.responses = Some(ResponseWatch {
            requests: session.subscribe("Network.requestWillBeSent"),
            responses: session.subscribe("Network.responseReceived"),
            finished: session.subscribe("Network.loadingFinished"),
            failed: session.subscribe("Network.loadingFailed"),
        });
        Ok(())
    }

    /// Arm a request watch on the current page: every request sent
    /// from here on is judged by the next `watch_requests`.
    pub(crate) fn arm_requests_impl(&mut self) -> Result<(), PageError> {
        self.gate(Capability::NetworkEvents)?;
        let Some(session) = self.session.clone() else {
            return Err(PageError::Backend(Error::Protocol(
                "an expect-no-request container with no page".into(),
            )));
        };
        self.watch_popups()?;
        // An old watch's end lets the tabs go, which the new one holds.
        self.request_watch = None;
        self.follow_workers()?;
        let context = self.context().and_then(|context| context.id.clone());
        let workers = self.workers.as_ref();
        let workers = workers.map(|workers| {
            let context = context.as_deref();
            (workers.join(context), workers.services(context))
        });
        self.request_watch = Some(crate::requests::RequestWatch::arm(
            &session,
            workers,
            // A person's tabs are never held at their start, and a `popup`
            // block holds its own.
            !self.light() && self.driver.owned().is_none() && self.popup.is_none(),
        )?);
        if self.tells_whole() {
            self.arm_routes()?;
        }
        Ok(())
    }

    /// The first request since the arm whose URL matches `pattern`
    /// (and whose method and type match, when named), waiting up to
    /// `window` for one; `None` when none was sent. A request already
    /// sent while the children ran is seen at once.
    pub(crate) fn watch_requests_impl(
        &mut self,
        pattern: &str,
        method: Option<&str>,
        kind: Option<&str>,
        window: Duration,
    ) -> Result<Option<RequestRecord>, PageError> {
        let answer = self.watch_requests_until(pattern, method, kind, window);
        self.end_request_watch();
        answer
    }

    fn watch_requests_until(
        &mut self,
        pattern: &str,
        method: Option<&str>,
        kind: Option<&str>,
        window: Duration,
    ) -> Result<Option<RequestRecord>, PageError> {
        let owned = self.driver.owned().is_some();
        let Some(watch) = self.request_watch.as_mut() else {
            return Err(PageError::Backend(Error::Protocol(
                "an expect-no-request watch that was never armed".into(),
            )));
        };
        self.unheard = Unheard::default();
        let started = Instant::now();
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let over = started.elapsed() >= window;
            while let Some(asked) = watch.next(over) {
                if !glob_match(pattern, &asked.url)
                    || method.is_some_and(|method| !method.eq_ignore_ascii_case(&asked.method))
                    || kind.is_some_and(|kind| !asked.is(kind))
                {
                    continue;
                }
                return Ok(Some(RequestRecord {
                    url: asked.url,
                    method: asked.method,
                }));
            }
            if over {
                self.unheard = Unheard {
                    tabs: if owned { watch.unheard() } else { 0 },
                    frames: watch.frames_left(),
                };
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// The first response that matched `pattern` (and `method`, when
    /// named) since the arm, with its body read back. The children that
    /// trigger the request return before the response lands, so the
    /// match polls to the step's deadline before it is a miss.
    pub(crate) fn take_response_impl(
        &mut self,
        pattern: &str,
        method: Option<&str>,
        timeout: Duration,
    ) -> Result<ResponseRecord, PageError> {
        let Some(watch) = self.responses.take() else {
            return Err(PageError::ResponseUnmatched(
                pattern.to_owned(),
                String::new(),
            ));
        };
        let session = self.page_mut()?.clone();
        let mut methods: Vec<(String, String)> = Vec::new();
        // The questions a browser asks another origin before the request.
        let mut preflights = std::collections::BTreeSet::new();
        let mut ended: Vec<(String, Result<(), String>)> = Vec::new();
        // What came close: the method of an answer from the address, and
        // how many came from others, the last by name.
        let mut near: Option<String> = None;
        let mut last: Option<(usize, String)> = None;
        // The request asked for, sent and not answered yet.
        let mut sent_off: Option<(String, String)> = None;
        // A redirect is told of by the request that follows it.
        let mut hop: Option<(f64, ResponseRecord)> = None;
        let at = |event: &Event| {
            let at = event.params.get("timestamp").and_then(Json::as_f64);
            at.unwrap_or(f64::MAX)
        };
        let started = Instant::now();
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            while let Ok(event) = watch.requests.try_recv() {
                if !session.hears(&event) {
                    continue;
                }
                let said = |at: &str| event.params.pointer(at).and_then(Json::as_str);
                let asks = "/request/headers/Access-Control-Request-Method";
                let id = said("/requestId").unwrap_or_default();
                if said("/type") == Some("Preflight") || said(asks).is_some() {
                    preflights.insert(id.to_owned());
                } else if let Some(url) = said("/request/url")
                    && let Some(how) = said("/request/method")
                    && method.is_none_or(|method| method == how)
                    && glob_match(pattern, url)
                {
                    sent_off = Some((id.to_owned(), format!("{how} {url}")));
                }
                if let Some(answer) = event.params.get("redirectResponse")
                    && hop.is_none()
                    && let Some(url) = answer.get("url").and_then(Json::as_str)
                    && glob_match(pattern, url)
                {
                    let sent = methods.iter().rfind(|(request, _)| request == id);
                    let sent = sent.map(|(_, sent)| sent.clone());
                    if method.is_none() || sent.as_deref() == method {
                        let record = ResponseRecord {
                            url: url.to_owned(),
                            status: answer
                                .get("status")
                                .and_then(Json::as_u64)
                                .unwrap_or_default(),
                            body: Ok(String::new()),
                            headers: headers_told(answer),
                        };
                        hop = Some((at(&event), record));
                    } else {
                        near = sent.or(near);
                    }
                }
                methods.push((
                    event
                        .params
                        .get("requestId")
                        .and_then(Json::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    event
                        .params
                        .pointer("/request/method")
                        .and_then(Json::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                ));
            }
            while let Ok(event) = watch.responses.try_recv() {
                if !session.hears(&event) {
                    continue;
                }
                let url = event
                    .params
                    .pointer("/response/url")
                    .and_then(Json::as_str)
                    .unwrap_or_default();
                if let Some((_, hop)) = hop.take_if(|(told, _)| *told <= at(&event)) {
                    return Ok(hop);
                }
                if !glob_match(pattern, url) {
                    let came = last.map_or(0, |(came, _)| came);
                    last = Some((came + 1, url.to_owned()));
                    continue;
                }
                let id = event
                    .params
                    .get("requestId")
                    .and_then(Json::as_str)
                    .unwrap_or_default();
                let written = methods
                    .iter()
                    .find(|(request, _)| request.as_str() == id)
                    .map(|(_, written)| written.as_str());
                let kind = event.params.get("type").and_then(Json::as_str);
                if method != Some("OPTIONS")
                    && (kind == Some("Preflight") || preflights.contains(id))
                {
                    continue;
                }
                if method.is_some() && written != method {
                    near = written.map(str::to_owned).or(near);
                    continue;
                }
                let status = event
                    .params
                    .pointer("/response/status")
                    .and_then(Json::as_u64)
                    .unwrap_or_default();
                // A reply whose status or headers say it carries no
                // body is complete at its headers: chromium stores
                // nothing for it, and may cancel the unread stream, so
                // waiting on the load or reading a body would only fail.
                let body = if bodiless(&event.params) {
                    Ok(String::new())
                } else {
                    // The body is stored at loadingFinished, which
                    // trails responseReceived: the read-back waits for
                    // the request to end within the step's own bound,
                    // then reads the body once.
                    let finished = loop {
                        if self.cancel.tripped() {
                            return Err(PageError::Cancelled);
                        }
                        if let Some(outcome) = settled(&watch, &session, id, &mut ended) {
                            break outcome;
                        }
                        if started.elapsed() >= timeout {
                            // Chromium loads a body no script of the page
                            // reads no further than its first part.
                            break Err("no end of it came within the step's time".to_owned());
                        }
                        std::thread::sleep(Duration::from_millis(30));
                    };
                    // A page may drop its own request, and a server its
                    // answer: the status and the headers came all the same.
                    // The body is kept where it was told of.
                    let from = event.session_id.as_deref().unwrap_or(&session.session_id);
                    match finished {
                        Err(why) => Err(why),
                        Ok(()) => read_body(&session, id, from)?,
                    }
                };
                let headers = event
                    .params
                    .get("response")
                    .map(headers_told)
                    .unwrap_or_default();
                return Ok(ResponseRecord {
                    url: url.to_owned(),
                    status,
                    body,
                    headers,
                });
            }
            if let Some((_, hop)) = hop {
                return Ok(hop);
            }
            if started.elapsed() >= timeout {
                if let Some((id, sent)) = sent_off {
                    let how = match settled(&watch, &session, &id, &mut ended) {
                        Some(Err(why)) => format!("got no answer: {why}"),
                        _ => format!("was not answered within {} ms", timeout.as_millis()),
                    };
                    return Err(PageError::ResponseUnmatched(
                        pattern.to_owned(),
                        format!("; {sent} was sent and {how}"),
                    ));
                }
                let note = match (near, last) {
                    (Some(other), _) => format!(
                        " with the method {}: a {other} answer did",
                        method.unwrap_or_default()
                    ),
                    (None, Some((1, url))) => format!("; the one that came was {url}"),
                    (None, Some((came, url))) => format!("; {came} came, the last {url}"),
                    (None, None) => String::new(),
                };
                return Err(PageError::ResponseUnmatched(pattern.to_owned(), note));
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// Begin watching for a download into `dir` on the current page.
    pub(crate) fn arm_download_impl(&mut self, into: std::path::PathBuf) -> Result<(), PageError> {
        self.gate(Capability::Downloads)?;
        // Chromium drops without a word what a page saves after ten files
        // within a second.
        if self.downloads.len() == 10
            && let Some(first) = self.downloads.pop_front()
        {
            std::thread::sleep(Duration::from_millis(1200).saturating_sub(first.elapsed()));
        }
        self.downloads.push_back(Instant::now());
        // A file may come by way of a tab the page opens.
        self.watch_popups()?;
        // The browser writes over a file of the same name, so each watch
        // has a folder of its own to receive in: what comes late, or was
        // not awaited, meets no file already kept.
        let light = self.driver.class() == webprobe_lease::Class::Light;
        let session = self.page_mut()?.clone();
        if let Some(owned) = self.driver.owned() {
            owned.files().keep(into);
            owned.await_file(true);
            self.download = Some(DownloadWatch::Attached {
                answered: session.subscribe("Network.responseReceived"),
                coming: Coming::watch(&session),
                mark: owned.files().mark(&owned),
            });
            return Ok(());
        }
        let arrivals = self.arrivals.get_or_insert_with(|| {
            let told = ["Page.downloadWillBegin", "Browser.downloadWillBegin"];
            let begun = (!light).then(|| session.transport().subscribe_all(&told));
            Arrivals::new(&into, begun)
        });
        let dir = arrivals
            .next()
            .and_then(std::fs::canonicalize)
            .map_err(|error| PageError::DownloadFailed(format!("{}: {error}", into.display())))?;
        // Asked by the page, chromium tells nothing of a tab's download.
        let asks = light.then_some(session.session_id.as_str());
        session
            .transport()
            .call(
                "Browser.setDownloadBehavior",
                json!({
                    "behavior": if light { "allow" } else { "allowAndName" },
                    "downloadPath": dir,
                    "eventsEnabled": !light,
                    "browserContextId": self.context().and_then(|context| context.id.clone()),
                }),
                asks,
                Duration::from_secs(5),
            )
            .map_err(backend)?;
        self.download = Some(if light {
            // No download event ever arrives, so the sink itself is the
            // only channel: the baseline of files already present tells
            // the polling take which file is the download.
            let mut present: Vec<String> = std::fs::read_dir(&dir)
                .map(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            present.sort();
            DownloadWatch::Poll {
                dir,
                present,
                transfers: Transfers::watch(&session),
            }
        } else {
            crate::files::Files::listen(&session).map_err(backend)?;
            // The frame of another origin the step is in has its own clicks.
            let mut pages = vec![session.clone()];
            if self.is_abroad() {
                let frame = self.here()?;
                if frame.session_id != session.session_id {
                    crate::files::Files::listen(&frame).map_err(backend)?;
                }
                pages.push(frame);
            }
            for page in pages {
                let heard = page.evaluate_in_world(
                    json!({ "expression": crate::files::LISTEN }),
                    Duration::from_secs(1),
                );
                // A page that is hung answers nothing, and the trigger says so.
                if let Some(why) = heard
                    .ok()
                    .and_then(|answer| crate::session::threw(&answer, page.transport()))
                {
                    return Err(backend(Error::Protocol(format!(
                        "the click listener: {why}"
                    ))));
                }
            }
            DownloadWatch::Events {
                dir,
                coming: Coming::watch(&session),
                begin: session
                    .transport()
                    .subscribe_all(&["Page.downloadWillBegin", "Browser.downloadWillBegin"]),
                progress: session.subscribe("Browser.downloadProgress"),
                answered: session.subscribe("Network.responseReceived"),
            }
        });
        Ok(())
    }

    /// The download that began after the arm: its file, once complete.
    pub(crate) fn take_download_impl(
        &mut self,
        timeout: Duration,
        firm: bool,
    ) -> Result<std::path::PathBuf, PageError> {
        self.last_download = None;
        self.download_frame = None;
        let bound = Bound::new(timeout, firm);
        let Some(watch) = self.download.take() else {
            return Err(PageError::DownloadFailed("no download was armed".into()));
        };
        let taken = match watch {
            DownloadWatch::Events {
                dir,
                begin,
                progress,
                answered,
                coming,
            } => self.take_download_events(dir, begin, progress, answered, coming, bound),
            DownloadWatch::Attached {
                answered,
                mut coming,
                mark,
            } => {
                let taken = self.take_download_attached(&answered, &mut coming, mark, bound);
                if let Some(owned) = self.driver.owned() {
                    let late = matches!(taken, Err(PageError::TimedOut(..)));
                    let vain = late && !coming.read() && !owned.files().coming(&owned, mark);
                    owned
                        .files()
                        .unmark(vain.then_some(&*coming.page.session_id));
                    owned.await_file(false);
                }
                if taken.is_ok() {
                    self.claim_download_window();
                }
                return taken;
            }
            DownloadWatch::Poll {
                dir,
                present,
                transfers,
            } => self.take_download_poll(dir, present, transfers, bound),
        };
        let file = taken?;
        self.claim_download_window();
        let arrivals = self.arrivals.as_mut();
        arrivals
            .map_or(Ok(file.clone()), |arrivals| arrivals.keep(&file))
            .map_err(|error| PageError::DownloadFailed(format!("{}: {error}", file.display())))
    }

    /// The first file asked for since `mark` in the attached browser. One
    /// that is not whole in time is still followed, to the run's end.
    fn take_download_attached(
        &mut self,
        answered: &Receiver<Event>,
        coming: &mut Coming,
        mark: u64,
        mut bound: Bound,
    ) -> Result<std::path::PathBuf, PageError> {
        let frame = self.session()?.target_id.clone();
        let Some(owned) = self.driver.owned() else {
            return Err(PageError::DownloadFailed("no download was armed".into()));
        };
        let mut answers: Vec<Event> = Vec::new();
        loop {
            if let Some(file) = owned.files().since(&owned, mark) {
                let path = file
                    .kept
                    .map_err(|why| PageError::DownloadFailed(format!("{:?}: {why}", file.name)))?;
                self.download_frame = file.frame;
                self.last_download = Some(crate::page::DownloadInfo {
                    url: file.url,
                    suggested_name: Some(file.name),
                });
                return Ok(path);
            }
            answers.extend(answered.try_iter().filter(|event| {
                let from = event.session_id.as_deref();
                from.is_none_or(|id| id == coming.page.session_id)
            }));
            let on_its_way = coming.read() | owned.files().coming(&owned, mark);
            let error = if self.cancel.tripped() {
                Some(PageError::Cancelled)
            } else if bound.over(on_its_way) {
                Some(late_download(&answers, on_its_way, bound.timeout))
            } else if on_its_way {
                None
            } else {
                let status = answers.iter().find_map(|event| refused(event, &frame));
                status.map(unanswered)
            };
            if let Some(error) = error {
                return Err(error);
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// Keep what the run's pages save, in an attached browser, in `dir`.
    pub(crate) fn keep_files_impl(&mut self, dir: std::path::PathBuf) {
        if let Some(owned) = self.driver.owned() {
            owned.files().keep(dir);
        }
    }

    /// The files its pages saved there that no `download` step took: the
    /// ones still coming are waited for, and ended where the wait is. With them,
    /// why the browser cannot bring the rest.
    /// Await the armed download no more.
    pub(crate) fn leave_download(&mut self) {
        if let Some(DownloadWatch::Attached { .. }) = self.download.take()
            && let Some(owned) = self.driver.owned()
        {
            owned.files().unmark(None);
            owned.await_file(false);
        }
    }

    pub(crate) fn settle_files_impl(
        &mut self,
    ) -> (Vec<crate::files::SavedFile>, Option<PageError>) {
        let Some(owned) = self.driver.owned() else {
            return (Vec::new(), None);
        };
        self.leave_download();
        let cancel = self.cancel.clone();
        let files = owned.files();
        files.wait(&owned, None, true, || !cancel.tripped());
        files.stop(&owned, self.driver.transport());
        let all = files.all();
        // Files lost with the browser are the browser's end, no page's.
        let lost = all.iter().any(|file| file.kept.is_err());
        let transport = self.driver.transport();
        let gone = transport.dead().filter(|_| lost).and_then(|_| {
            let asked = transport.call(
                "Browser.getVersion",
                json!({}),
                None,
                crate::session::CALL_TIMEOUT,
            );
            asked.err().map(PageError::Backend)
        });
        (all, gone)
    }

    /// The events channel: `downloadWillBegin` names the file and
    /// `downloadProgress` its completion.
    fn take_download_events(
        &mut self,
        watch_dir: std::path::PathBuf,
        watch_begin: Receiver<Event>,
        watch_progress: Receiver<Event>,
        watch_answered: Receiver<Event>,
        mut coming: Coming,
        mut bound: Bound,
    ) -> Result<std::path::PathBuf, PageError> {
        let mut name = None;
        let mut guid = String::new();
        let mut url: Option<String> = None;
        let mut answers: Vec<Event> = Vec::new();
        // The bytes that came, and how many the server announced.
        let (mut came, mut whole) = (0, 0);
        let frame = self.session()?.target_id.clone();
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            while let Ok(event) = watch_begin.try_recv() {
                if !coming.owns(&event) {
                    continue;
                }
                if let Some(suggested) =
                    event.params.get("suggestedFilename").and_then(Json::as_str)
                {
                    name = Some(suggested.to_owned());
                    url = event
                        .params
                        .get("url")
                        .and_then(Json::as_str)
                        .map(str::to_owned);
                    self.download_frame = event
                        .params
                        .get("frameId")
                        .and_then(Json::as_str)
                        .map(str::to_owned);
                    guid = event
                        .params
                        .get("guid")
                        .and_then(Json::as_str)
                        .unwrap_or_default()
                        .to_owned();
                }
            }
            if let Some(name) = &name {
                let mut state = None;
                while let Ok(event) = watch_progress.try_recv() {
                    if event.params.get("guid").and_then(Json::as_str) != Some(guid.as_str()) {
                        continue;
                    }
                    if let Some(seen) = event.params.get("state").and_then(Json::as_str) {
                        state = Some(seen.to_owned());
                    }
                    // The protocol's numbers here are floats.
                    let bytes = |key: &str| {
                        let read = event.params.get(key).and_then(Json::as_f64);
                        read.unwrap_or_default() as u64
                    };
                    came = came.max(bytes("receivedBytes"));
                    whole = whole.max(bytes("totalBytes"));
                }
                match state.as_deref() {
                    Some("completed") => {
                        let path = watch_dir.join(&guid);
                        if path.is_file() {
                            self.last_download = Some(crate::page::DownloadInfo {
                                url: url.clone(),
                                suggested_name: Some(name.clone()),
                            });
                            return Ok(path);
                        }
                    }
                    Some("canceled") => {
                        let refusal = answers
                            .iter()
                            .chain(&watch_answered.try_iter().collect::<Vec<_>>())
                            .filter(|event| {
                                let from = event.params.pointer("/response/url");
                                from.and_then(Json::as_str) == url.as_deref()
                            })
                            .find_map(error_status);
                        return Err(refusal.map_or_else(
                            || {
                                PageError::DownloadFailed(match (came, whole) {
                                    (0, _) => format!(
                                        "no byte of {name:?} came; the server may have refused it"
                                    ),
                                    (_, 0) => format!(
                                        "the download of {name:?} broke off after {came} bytes"
                                    ),
                                    _ => format!(
                                        "the download of {name:?} broke off after {came} of \
                                         {whole} bytes"
                                    ),
                                })
                            },
                            unanswered,
                        ));
                    }
                    _ => {}
                }
            }
            // The page the step went to answered an error status: no file.
            answers.extend(watch_answered.try_iter().filter(|event| {
                event
                    .session_id
                    .as_deref()
                    .is_none_or(|id| id == coming.page.session_id)
            }));
            if name.is_none()
                && let Some(status) = answers.iter().find_map(|event| refused(event, &frame))
            {
                return Err(unanswered(status));
            }
            let on_its_way = coming.read() || name.is_some();
            if bound.over(on_its_way) {
                return Err(late_download(&answers, on_its_way, bound.timeout));
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// The polling channel: the light engine emits no download events,
    /// so completion is the first file the arm's baseline did not hold
    /// whose size has stood still for longer than the settle window,
    /// once the transfer that writes it has ended: a server that pauses
    /// leaves the file as still as a whole one.
    fn take_download_poll(
        &mut self,
        dir: std::path::PathBuf,
        present: Vec<String>,
        mut transfers: Transfers,
        mut bound: Bound,
    ) -> Result<std::path::PathBuf, PageError> {
        const SETTLE: Duration = Duration::from_millis(300);
        let mut candidate: Option<(std::path::PathBuf, u64, Instant)> = None;
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let files = std::fs::read_dir(&dir);
            let mut names: Vec<(String, u64)> = Vec::new();
            if let Ok(entries) = files {
                for entry in entries.filter_map(Result::ok) {
                    if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                        continue;
                    }
                    let Some(len) = entry.metadata().ok().map(|meta| meta.len()) else {
                        continue;
                    };
                    names.push((entry.file_name().to_string_lossy().into_owned(), len));
                }
            }
            names.sort();
            if let Some((name, len)) = names
                .iter()
                .find(|(name, _)| !present.iter().any(|old| old == name))
            {
                let path = dir.join(name);
                match &candidate {
                    Some((seen, seen_len, changed)) if seen == &path => {
                        if seen_len != len {
                            candidate = Some((path, *len, Instant::now()));
                        }
                    }
                    // A different file makes the newer arrival the
                    // candidate: a download never races another one.
                    _ => candidate = Some((path, *len, Instant::now())),
                }
            }
            transfers.read();
            let others: Vec<&str> = names.iter().map(|(name, _)| name.as_str()).collect();
            let fate = match &candidate {
                Some((path, _, _)) => {
                    let name = path.file_name().map(|name| name.to_string_lossy());
                    transfers.fate(name.as_deref().unwrap_or_default(), &others)
                }
                None => transfers.fate("", &others),
            };
            if let Fate::Refused(status) = fate {
                return Err(unanswered(status));
            }
            if let Fate::Broken(why) = fate {
                return Err(PageError::DownloadFailed(format!(
                    "the transfer broke off: {why}"
                )));
            }
            if let Some((path, _, changed)) = &candidate
                && changed.elapsed() >= SETTLE
                && fate == Fate::Ended
            {
                return Ok(path.clone());
            }
            if let Some(status) = transfers.refused
                && candidate.is_none()
            {
                return Err(unanswered(status));
            }
            if bound.over(transfers.open() || candidate.is_some()) {
                let what = if transfers.open() || candidate.is_some() {
                    BEGUN
                } else {
                    NO_FILE
                };
                return Err(PageError::TimedOut(
                    what.to_owned(),
                    bound.timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }
}

/// The folders downloads arrive in, one for each watch, beside the one
/// they are kept in. A file moves there once whole: an awaited one when its
/// watch takes it, any other when the next watch begins or the page ends.
pub(crate) struct Arrivals {
    kept: std::path::PathBuf,
    root: std::path::PathBuf,
    watches: u64,
    /// On chromium, what tells the name of each file: it arrives under an
    /// id of its own, so that two of one name do not meet.
    begun: Option<Receiver<Event>>,
    names: std::collections::BTreeMap<String, String>,
}

/// A name a file can be kept under: what the server suggests, held to one
/// folder and to what a file system takes.
pub(crate) fn file_name(suggested: &str) -> String {
    let plain: String = suggested
        .chars()
        .map(|c| if c == '/' || c.is_control() { '_' } else { c })
        .collect();
    if matches!(plain.as_str(), "" | "." | "..") {
        return "download".to_owned();
    }
    let (stem, end) = match plain.rfind('.') {
        Some(at) if at > 0 && plain.len() - at <= 20 => plain.split_at(at),
        _ => (plain.as_str(), ""),
    };
    let mut most = stem.len().min(200);
    while !stem.is_char_boundary(most) {
        most -= 1;
    }
    format!("{}{end}", &stem[..most])
}

impl Arrivals {
    fn new(kept: &std::path::Path, begun: Option<Receiver<Event>>) -> Self {
        Self {
            begun,
            names: std::collections::BTreeMap::new(),
            kept: kept.to_owned(),
            root: kept.with_file_name(".arriving"),
            watches: 0,
        }
    }

    /// The folder of the next watch, empty.
    fn next(&mut self) -> std::io::Result<std::path::PathBuf> {
        self.sweep();
        loop {
            self.watches += 1;
            let dir = self.root.join(self.watches.to_string());
            std::fs::create_dir_all(&self.root)?;
            match std::fs::create_dir(&dir) {
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                other => return other.map(|()| dir),
            }
        }
    }

    /// Move a whole download beside those kept before it, under a name
    /// none of them has: `report.pdf`, then `report (1).pdf`.
    fn keep(&mut self, file: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        for event in self.begun.iter().flat_map(Receiver::try_iter) {
            let text = |key: &str| event.params.get(key).and_then(Json::as_str);
            if let (Some(guid), Some(name)) = (text("guid"), text("suggestedFilename")) {
                self.names.insert(guid.to_owned(), file_name(name));
            }
        }
        let name = file
            .file_name()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?
            .to_string_lossy();
        let name = self.names.get(&*name).cloned().unwrap_or(name.into_owned());
        crate::files::keep_in(&self.kept, file, &name)
    }

    /// Keep what arrived whole and nothing awaited.
    fn sweep(&mut self) {
        let list = |dir: &std::path::Path| {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
                .unwrap_or_default();
            entries.sort();
            entries
        };
        for file in list(&self.root).iter().flat_map(|dir| list(dir)) {
            let whole = file.extension().is_none_or(|end| end != "crdownload");
            if whole && std::fs::symlink_metadata(&file).is_ok_and(|meta| meta.is_file()) {
                let _ = self.keep(&file);
            }
        }
    }
}

impl Drop for Arrivals {
    fn drop(&mut self) {
        self.sweep();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn error_status(event: &Event) -> Option<u64> {
    let status = event.params.pointer("/response/status")?.as_u64()?;
    (status >= 400).then_some(status)
}

fn is_document(event: &Event) -> bool {
    event.params.get("type").and_then(Json::as_str) == Some("Document")
}

/// The error status that ends the wait for a file: that of the document
/// the page itself went to. A frame's may be a poll for a file still being
/// made, as a 503 may be anywhere, and an icon's says nothing.
fn refused(event: &Event, frame: &str) -> Option<u64> {
    let own = event.params.get("frameId").and_then(Json::as_str);
    let own = is_document(event) && own.is_none_or(|own| own == frame);
    error_status(event).filter(|status| own && *status != 503)
}

/// What a `download` waited for that no file ever came to.
const NO_FILE: &str = "a download (no file had begun to come)";
/// The same, of a file on its way.
const BEGUN: &str = "the end of the download, which had begun,";

/// No file came in time; a document answered with an error status is
/// likely why.
fn late_download(answers: &[Event], begun: bool, timeout: Duration) -> PageError {
    let status = answers
        .iter()
        .rev()
        .filter(|event| is_document(event))
        .find_map(error_status);
    let why = status.map_or_else(String::new, |status| {
        format!(" (a document it asked for was answered HTTP {status})")
    });
    PageError::TimedOut(
        format!("{}{why}", if begun { BEGUN } else { NO_FILE }),
        timeout.as_millis() as u64,
    )
}

fn unanswered(status: u64) -> PageError {
    PageError::DownloadFailed(format!("the server answered HTTP {status}, not a file"))
}

/// How long a `download` step waits: `timeout` where nothing is on its
/// way, and as long as it takes for what is, unless the document said.
struct Bound {
    timeout: Duration,
    firm: bool,
    started: Instant,
    /// When something was last on its way.
    last: Instant,
    /// When the wait was last told of.
    told: Instant,
}

impl Bound {
    /// Between the end of a transfer and the file it left, or the word
    /// that one begins, nothing shows for a moment.
    const GAP: Duration = Duration::from_secs(2);

    fn new(timeout: Duration, firm: bool) -> Self {
        let started = Instant::now();
        Self {
            timeout,
            firm,
            started,
            last: started,
            told: started,
        }
    }

    fn over(&mut self, on_its_way: bool) -> bool {
        if on_its_way {
            self.last = Instant::now();
            if !self.firm && self.told.elapsed() >= Duration::from_secs(30) {
                self.told = Instant::now();
                eprintln!(
                    "still waiting for the file a `download` step asked for; its `timeout-ms`, \
                     `timeout run-ms` or an interrupt ends it"
                );
            }
        }
        self.started.elapsed() >= self.timeout && (self.firm || self.last.elapsed() >= Self::GAP)
    }
}

/// What is on its way and may be the file a `download` step awaits: a
/// document one of the page's frames or a tab it opened goes to, a click on
/// a `download` link, of which the browser tells nothing until the server
/// answers, and what the page's script fetches to make a file of.
pub(crate) struct Coming {
    events: Receiver<Event>,
    page: Session,
    frame: String,
    /// The document each frame goes to.
    documents: std::collections::HashMap<String, String>,
    /// Something in the page asked for the main frame's next one.
    requested: bool,
    clicks: usize,
    /// The tabs the page opened, and those not at an address yet.
    opened: std::collections::BTreeSet<String>,
    tabs: std::collections::BTreeSet<String>,
    fetched: std::collections::BTreeSet<String>,
    /// When the wait began: what a page fetches later is its own business.
    since: Option<Instant>,
}

impl Coming {
    /// How long into the wait a request may start that the step's own
    /// trigger brought about.
    const TRIGGERED: Duration = Duration::from_secs(1);

    fn watch(session: &Session) -> Self {
        Self {
            events: session.transport().subscribe_all(&[
                "Runtime.bindingCalled",
                "Log.entryAdded",
                "Page.frameRequestedNavigation",
                "Page.frameStartedNavigating",
                "Page.frameNavigated",
                "Page.frameStoppedLoading",
                "Page.frameDetached",
                "Network.requestWillBeSent",
                "Network.responseReceived",
                "Network.loadingFinished",
                "Network.loadingFailed",
                "Inspector.targetCrashed",
                "Target.detachedFromTarget",
                "Target.targetCreated",
                "Target.targetInfoChanged",
                "Target.targetDestroyed",
            ]),
            page: session.clone(),
            frame: session.target_id.clone(),
            documents: Default::default(),
            requested: false,
            clicks: 0,
            opened: Default::default(),
            tabs: Default::default(),
            fetched: Default::default(),
            since: None,
        }
    }

    /// The page is gone, and what it asked for with it.
    fn gone(&mut self) {
        self.documents.clear();
        self.fetched.clear();
        self.clicks = 0;
    }

    /// Whether something is on its way now.
    fn read(&mut self) -> bool {
        let since = *self.since.get_or_insert_with(Instant::now);
        let events: Vec<Event> = self.events.try_iter().collect();
        for event in &events {
            let said = |at: &str| event.params.pointer(at).and_then(Json::as_str);
            if event.method.starts_with("Target.") {
                self.tab(event);
                continue;
            }
            if event.session_id.is_none() || !self.page.hears(event) {
                continue;
            }
            let Some(frame) = said("/frameId").or_else(|| said("/frame/id")) else {
                self.other(event);
                continue;
            };
            let own = frame == self.frame;
            match event.method.as_str() {
                "Page.frameRequestedNavigation" if own => self.requested = true,
                "Page.frameStartedNavigating"
                    if !said("/navigationType").is_some_and(|how| how.ends_with("ameDocument")) =>
                {
                    // Nothing asked for it: a click that was sent on to
                    // another site, whose end is this document's.
                    if own && !std::mem::take(&mut self.requested) {
                        self.clicks = self.clicks.saturating_sub(1);
                    }
                    let loader = said("/loaderId").unwrap_or_default().to_owned();
                    self.documents.insert(frame.to_owned(), loader);
                }
                // A page came, which a click may have been sent on to.
                "Page.frameNavigated" if own => self.gone(),
                // Events are no file, and need never end.
                "Network.responseReceived"
                    if said("/response/mimeType") == Some("text/event-stream") =>
                {
                    self.fetched.remove(said("/requestId").unwrap_or_default());
                }
                "Page.frameNavigated" | "Page.frameStoppedLoading" | "Page.frameDetached" => {
                    self.documents.remove(frame);
                }
                "Network.requestWillBeSent"
                    if matches!(said("/type"), Some("Fetch" | "XHR"))
                        && since.elapsed() < Self::TRIGGERED =>
                {
                    self.fetched.extend(said("/requestId").map(str::to_owned));
                }
                _ => {}
            }
        }
        !self.documents.is_empty()
            || !self.fetched.is_empty()
            || !self.tabs.is_empty()
            || self.clicks > 0
    }

    fn other(&mut self, event: &Event) {
        let said = |at: &str| event.params.pointer(at).and_then(Json::as_str);
        match event.method.as_str() {
            "Runtime.bindingCalled" if said("/name") == Some(crate::files::TELL) => {
                let no = said("/payload").is_some_and(|told| told.ends_with("\"no\":1}"));
                self.clicks = if no {
                    self.clicks.saturating_sub(1)
                } else {
                    self.clicks + 1
                };
            }
            "Log.entryAdded" if crate::files::forbidden(&event.params) => {
                self.clicks = self.clicks.saturating_sub(1);
            }
            "Network.loadingFinished" | "Network.loadingFailed" => {
                let ended = said("/requestId").unwrap_or_default();
                self.documents.retain(|_, loader| loader != ended);
                self.fetched.remove(ended);
            }
            "Inspector.targetCrashed" => self.gone(),
            _ => {}
        }
    }

    fn tab(&mut self, event: &Event) {
        let said = |at: &str| event.params.pointer(at).and_then(Json::as_str);
        let info = said("/targetInfo/targetId").unwrap_or_default();
        match event.method.as_str() {
            "Target.detachedFromTarget" if said("/sessionId") == Some(&self.page.session_id) => {
                self.gone()
            }
            "Target.targetCreated"
                if said("/targetInfo/openerId") == Some(&self.frame)
                    && said("/targetInfo/type") == Some("page") =>
            {
                self.opened.insert(info.to_owned());
                if !said("/targetInfo/url").is_some_and(|url| url.contains(':')) {
                    self.tabs.insert(info.to_owned());
                }
            }
            "Target.targetInfoChanged"
                if said("/targetInfo/url").is_some_and(|url| url.contains(':')) =>
            {
                self.tabs.remove(info);
            }
            "Target.targetDestroyed" => {
                self.tabs.remove(said("/targetId").unwrap_or_default());
            }
            _ => {}
        }
    }

    /// Whether a download that began is the page's: its own session tells
    /// of it, or that of a frame of another site, or the browser does of a tab the page opened.
    fn owns(&mut self, begun: &Event) -> bool {
        if begun.method == "Page.downloadWillBegin" {
            return self.page.hears(begun);
        }
        self.read();
        let frame = begun.params.get("frameId").and_then(Json::as_str);
        frame.is_some_and(|frame| self.opened.contains(frame))
    }
}

/// The transfers a light download may be, followed from the arm on: a
/// page load, or a request the engine makes for a `download` link. A
/// file the page itself makes has none.
pub(crate) struct Transfers {
    session: String,
    /// The page's own frame.
    frame: String,
    sent: Receiver<Event>,
    answered: Receiver<Event>,
    finished: Receiver<Event>,
    failed: Receiver<Event>,
    seen: std::collections::BTreeMap<String, Transfer>,
    /// The error status one of them was answered with.
    refused: Option<u64>,
}

/// One of them: the names its file may have, and how it stands.
struct Transfer {
    names: Vec<String>,
    /// The error status it was answered with.
    status: Option<u64>,
    fate: Fate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Fate {
    Open,
    Ended,
    /// The server answered it with this error status.
    Refused(u64),
    Broken(String),
}

impl Transfers {
    fn watch(session: &Session) -> Self {
        Self {
            session: session.session_id.clone(),
            frame: session.target_id.clone(),
            sent: session.subscribe("Network.requestWillBeSent"),
            answered: session.subscribe("Network.responseReceived"),
            finished: session.subscribe("Network.loadingFinished"),
            failed: session.subscribe("Network.loadingFailed"),
            seen: std::collections::BTreeMap::new(),
            refused: None,
        }
    }

    /// Whether one of them is on its way.
    fn open(&self) -> bool {
        let mut all = self.seen.values();
        all.any(|transfer| transfer.fate == Fate::Open)
    }

    /// Take in what happened since the last read.
    fn read(&mut self) {
        let text = |event: &Event, at: &str| {
            event
                .params
                .pointer(at)
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let ours = |event: &Event| {
            event
                .session_id
                .as_deref()
                .is_none_or(|theirs| theirs == self.session)
        };
        // The ends are read first: one that ends between the two reads
        // is then still open, and the next read closes it.
        let finished: Vec<Event> = self.finished.try_iter().filter(ours).collect();
        let failed: Vec<Event> = self.failed.try_iter().filter(ours).collect();
        let sent: Vec<Event> = self
            .sent
            .try_iter()
            .chain(self.answered.try_iter())
            .filter(ours)
            .collect();
        for event in sent {
            if !matches!(text(&event, "/type").as_str(), "Document" | "Other") {
                continue;
            }
            self.refused = self.refused.or_else(|| refused(&event, &self.frame));
            let transfer = self
                .seen
                .entry(text(&event, "/requestId"))
                .or_insert(Transfer {
                    names: Vec::new(),
                    status: None,
                    fate: Fate::Open,
                });
            transfer.status = transfer.status.or_else(|| error_status(&event));
            transfer.names.extend(file_names(&event.params));
        }
        for event in finished {
            if let Some(transfer) = self.seen.get_mut(&text(&event, "/requestId")) {
                transfer.fate = Fate::Ended;
            }
        }
        for event in failed {
            if let Some(transfer) = self.seen.get_mut(&text(&event, "/requestId")) {
                let why = text(&event, "/errorText");
                transfer.fate = match transfer.status {
                    Some(status) => Fate::Refused(status),
                    None if why.is_empty() => Fate::Broken("the engine gave no reason".to_owned()),
                    None => Fate::Broken(why),
                };
            }
        }
    }

    /// How the transfer of the file `name` stands. The one that names it
    /// decides. Where none does, as when a `download` attribute named
    /// it, those decide that name no other file present: all must have
    /// ended whole, since any of them may be its own.
    fn fate(&self, name: &str, present: &[&str]) -> Fate {
        let named = |transfer: &&Transfer, name: &str| transfer.names.iter().any(|n| n == name);
        if let Some(own) = self.seen.values().rfind(|transfer| named(transfer, name)) {
            return own.fate.clone();
        }
        let left: Vec<&Transfer> = self
            .seen
            .values()
            .filter(|transfer| {
                !present
                    .iter()
                    .any(|other| *other != name && named(transfer, other))
            })
            .collect();
        if left.iter().any(|transfer| transfer.fate == Fate::Open) {
            return Fate::Open;
        }
        left.iter()
            .find(|transfer| transfer.fate != Fate::Ended)
            .map_or(Fate::Ended, |transfer| transfer.fate.clone())
    }
}

/// The names the file of a request or an answer may have: the last part
/// of its address, and the one its Content-Disposition gives.
fn file_names(params: &Json) -> Vec<String> {
    let url = params
        .pointer("/request/url")
        .or_else(|| params.pointer("/response/url"))
        .and_then(Json::as_str)
        .unwrap_or_default();
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let mut names = vec![decoded(path.rsplit('/').next().unwrap_or_default())];
    let headers = params
        .pointer("/response/headers")
        .and_then(Json::as_object);
    let given = headers.into_iter().flatten().find_map(|(key, value)| {
        key.eq_ignore_ascii_case("content-disposition")
            .then(|| value.as_str())
            .flatten()
    });
    let mut quoted = false;
    let parts = given.unwrap_or_default().split(|letter| {
        quoted ^= letter == '"';
        letter == ';' && !quoted
    });
    for part in parts {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        match key.trim().to_ascii_lowercase().as_str() {
            "filename" => names.push(value.to_owned()),
            "filename*" => names.push(decoded(value.rsplit('\'').next().unwrap_or_default())),
            _ => {}
        }
    }
    names.retain(|name| !name.is_empty());
    names
}

/// `text` with its percent escapes resolved.
fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let pair = text
            .get(at + 1..at + 3)
            .filter(|_| bytes[at] == b'%')
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        out.push(pair.unwrap_or(bytes[at]));
        at += if pair.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// An answer's headers, their names in small letters, in order.
fn headers_told(answer: &Json) -> Vec<(String, String)> {
    let told = answer.get("headers").and_then(Json::as_object);
    let mut headers: Vec<(String, String)> = told
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| Some((name.to_ascii_lowercase(), value.as_str()?.to_owned())))
        .collect();
    headers.sort();
    headers
}

/// The rule that answers a request. The latest that matches wins, so a
/// later `route` for the same pattern replaces the answer an earlier one
/// gave.
fn rule_for<'a>(rules: &'a [RouteRule], url: &str, method: &str) -> Option<&'a RouteRule> {
    rules.iter().rev().find(|rule| {
        glob_match(&rule.pattern, url)
            && rule
                .method
                .as_deref()
                .is_none_or(|wanted| wanted.eq_ignore_ascii_case(method))
    })
}

/// Say that a request went past the rule that was to answer it: the
/// browser holds back no socket, and no page that is loaded ahead. A socket
/// is judged by its address and by that of its host over HTTP, as a pattern
/// without a scheme is read. What the hosts' `guard` keeps back went nowhere.
pub(crate) fn note_past(
    rules: &[RouteRule],
    past: &crate::workers::Past,
    guard: Option<&crate::hostguard::HostGuard>,
    what: &str,
    method: &str,
    url: &str,
) {
    if guard.is_some_and(|guard| !guard.allows(url)) {
        return;
    }
    let over_http = url.strip_prefix("ws").map(|rest| format!("http{rest}"));
    let matched = rules.iter().rev().find(|rule| {
        let rule = std::slice::from_ref(*rule);
        rule_for(rule, url, method).is_some()
            || over_http
                .as_deref()
                .is_some_and(|url| rule_for(rule, url, method).is_some())
    });
    let Some(rule) = matched.filter(|rule| !matches!(rule.action, RouteAction::Continue)) else {
        return;
    };
    let action = match rule.action {
        RouteAction::Abort => "abort",
        _ => "fulfill",
    };
    let mut past = past.lock().unwrap();
    if past.len() < PAST_KEPT {
        past.push(format!(
            "`route {:?} {action}` holds back no {what}, and one went to {url}",
            rule.pattern
        ));
    }
}

/// How long a page may take to be left before it is closed.
const LEAVES: Duration = Duration::from_secs(2);
/// How long the browser has to tell what the page asked for as it was left,
/// once the next stands. It was seen to take some ten milliseconds.
const TELLS: Duration = Duration::from_millis(100);

/// The most a drain is told of what went past a route.
const PAST_KEPT: usize = 256;

/// Whether one of the context's routes aborts a page load of `url`.
pub(crate) fn aborts(rules: &[RouteRule], url: &str) -> bool {
    rule_for(rules, url, "GET").is_some_and(|rule| matches!(rule.action, RouteAction::Abort))
}

/// The router thread: answers every paused request of one page's session
/// by the rules it shares with the driver, a later `route`'s included.
/// A session has one: a second would judge and answer every request
/// again. It ends with the transport, like every subscriber.
pub(crate) fn spawn_router(
    session: Session,
    rules: Arc<Mutex<Vec<RouteRule>>>,
    guard: Option<Arc<crate::hostguard::HostGuard>>,
    past: crate::workers::Past,
    spared: Option<Arc<Mutex<std::collections::BTreeSet<String>>>>,
) {
    if !session.take_router_seat() {
        return;
    }
    // Subscribed before the thread runs: a page released from a start
    // pause can pause its first request before a late subscriber exists.
    let paused = session.transport().subscribe_all(&[
        "Fetch.requestPaused",
        "Network.requestWillBeSent",
        "Network.webSocketCreated",
        "Network.webTransportCreated",
    ]);
    std::thread::spawn(move || {
        while let Ok(event) = paused.recv() {
            let of = event.session_id.as_ref();
            let spares = |all: &Arc<Mutex<std::collections::BTreeSet<String>>>| {
                of.is_some_and(|session| all.lock().unwrap().contains(session))
            };
            if !session.hears(&event) || spared.as_ref().is_some_and(spares) {
                continue;
            }
            if event.method != "Fetch.requestPaused" {
                let said = |at: &str| event.params.pointer(at).and_then(Json::as_str);
                let (what, url) = match event.method.as_str() {
                    "Network.webSocketCreated" => ("WebSocket", said("/url")),
                    "Network.webTransportCreated" => ("WebTransport", said("/url")),
                    // What speculation rules load ahead is never paused.
                    _ if said("/type") == Some("Prefetch") => {
                        ("page loaded ahead", said("/request/url"))
                    }
                    _ => continue,
                };
                let method = said("/request/method").unwrap_or("GET");
                let url = url.unwrap_or_default();
                note_past(
                    &rules.lock().unwrap(),
                    &past,
                    guard.as_deref(),
                    what,
                    method,
                    url,
                );
                continue;
            }
            answer_paused(&session, &event, &rules, guard.as_deref());
        }
    });
}

/// Answer a paused request by the rules, the last that matches, on the
/// session that told of it.
pub(crate) fn answer_paused(
    session: &Session,
    event: &Event,
    rules: &Mutex<Vec<RouteRule>>,
    guard: Option<&crate::hostguard::HostGuard>,
) {
    let Some(id) = event.params.get("requestId").and_then(Json::as_str) else {
        return;
    };
    let url = event
        .params
        .pointer("/request/url")
        .and_then(Json::as_str)
        .unwrap_or_default();
    let method = event
        .params
        .pointer("/request/method")
        .and_then(Json::as_str)
        .unwrap_or_default();
    // The host guard judges first, whatever a rule would answer:
    // a request to a host it does not allow, a redirect hop
    // included, is failed before it is sent, and never fulfilled.
    if let Some(guard) = guard {
        let kind = event
            .params
            .get("resourceType")
            .and_then(Json::as_str)
            .unwrap_or_default();
        let frame = event
            .params
            .get("frameId")
            .and_then(Json::as_str)
            .unwrap_or_default();
        if !guard.judge(url, kind, frame) {
            let _ = session.answer(
                event,
                "Fetch.failRequest",
                json!({ "requestId": id, "errorReason": "BlockedByClient" }),
            );
            return;
        }
    }
    // The question a browser asks another origin first is answered
    // for the request that a mock then answers.
    let asks = |name: &str| {
        let headers = event.params.pointer("/request/headers")?.as_object()?;
        let mut headers = headers.iter();
        let of = headers.find(|(key, _)| key.eq_ignore_ascii_case(name));
        of.and_then(|(_, value)| value.as_str())
    };
    if method == "OPTIONS"
        && let Some(wants) = asks("Access-Control-Request-Method")
        && rule_for(&rules.lock().unwrap(), url, wants)
            .is_some_and(|rule| matches!(rule.action, RouteAction::Fulfill))
    {
        let given = [
            ("Access-Control-Allow-Origin", asks("Origin").unwrap_or("*")),
            ("Access-Control-Allow-Credentials", "true"),
            ("Access-Control-Allow-Methods", wants),
            (
                "Access-Control-Allow-Headers",
                asks("Access-Control-Request-Headers").unwrap_or("content-type"),
            ),
        ];
        let headers: Vec<Json> = given
            .iter()
            .map(|(name, value)| json!({ "name": name, "value": value }))
            .collect();
        let _ = session.answer(
            event,
            "Fetch.fulfillRequest",
            json!({ "requestId": id, "responseCode": 204, "responseHeaders": headers }),
        );
        return;
    }
    let matched = rule_for(&rules.lock().unwrap(), url, method).cloned();
    // A session that ended with its page takes no answer.
    let _ = match &matched {
        None => session.answer(event, "Fetch.continueRequest", json!({ "requestId": id })),
        Some(rule) => match rule.action {
            RouteAction::Abort => session.answer(
                event,
                "Fetch.failRequest",
                json!({ "requestId": id, "errorReason": "BlockedByClient" }),
            ),
            RouteAction::Continue => {
                session.answer(event, "Fetch.continueRequest", json!({ "requestId": id }))
            }
            RouteAction::Fulfill => {
                use base64::Engine as _;
                let body = base64::engine::general_purpose::STANDARD.encode(&rule.body);
                let mut headers = Vec::new();
                if let Some(kind) = &rule.content_type {
                    headers.push(json!({ "name": "Content-Type", "value": kind }));
                }
                // A page may read what it asked of another origin.
                let origin = event.params.pointer("/request/headers/Origin");
                if let Some(origin) = origin {
                    headers.push(json!({ "name": "Access-Control-Allow-Origin", "value": origin }));
                    headers.push(
                        json!({ "name": "Access-Control-Allow-Credentials", "value": "true" }),
                    );
                }
                session.answer(
                    event,
                    "Fetch.fulfillRequest",
                    json!({
                        "requestId": id,
                        "responseCode": rule.status,
                        "body": body,
                        "responseHeaders": headers,
                    }),
                )
            }
        },
    };
}

/// The proxy's challenge, answered on one page's session: the credential
/// goes to a `Proxy` challenge and to nothing else, once per request; a
/// server's challenge keeps the browser's default, and a proxy that
/// refuses the credential is cancelled, never retried. It ends with the
/// transport, like every subscriber.
fn spawn_proxy_auth(session: Session, credentials: Arc<crate::page::ProxyCredentials>) {
    let challenged = session.subscribe("Fetch.authRequired");
    std::thread::spawn(move || {
        let mut answered: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        while let Ok(event) = challenged.recv() {
            if !session.hears(&event) {
                continue;
            }
            let Some(id) = event.params.get("requestId").and_then(Json::as_str) else {
                continue;
            };
            let from_proxy = event
                .params
                .pointer("/authChallenge/source")
                .and_then(Json::as_str)
                == Some("Proxy");
            let params = if from_proxy && answered.insert(id.to_owned()) {
                credentials.answer(id)
            } else if from_proxy {
                json!({ "requestId": id, "authChallengeResponse": { "response": "CancelAuth" } })
            } else {
                json!({ "requestId": id, "authChallengeResponse": { "response": "Default" } })
            };
            let _ = session.answer(&event, "Fetch.continueWithAuth", params);
        }
    });
}

/// The `Emulation.setUserAgentOverride` parameters of a declared
/// identity. The command's `userAgent` is required, so an identity that
/// names only a language sends the browser's own user agent, read from
/// the version proof, beside it.
fn identity_param(identity: &webprobe_plan::IdentityRecord, own: Option<&str>) -> Json {
    let agent = identity.user_agent.as_deref().or(own).unwrap_or_default();
    let mut params = json!({ "userAgent": agent });
    if let Some(language) = &identity.accept_language {
        params["acceptLanguage"] = json!(language);
    }
    params
}

/// The user agent and language the page's own navigator reports.
fn page_agent(session: &Session) -> Result<(String, String), PageError> {
    let read = session
        .evaluate("[navigator.userAgent, navigator.language]")
        .map_err(backend)?;
    match (
        read.get(0).and_then(Json::as_str),
        read.get(1).and_then(Json::as_str),
    ) {
        (Some(agent), Some(language)) => Ok((agent.to_owned(), language.to_owned())),
        _ => Err(backend(Error::Protocol(format!(
            "the page's navigator answered {read}, not a user agent and a language"
        )))),
    }
}

/// Read the identity back from the page after the override: the light
/// engine answers an override it ignores (an agent naming "Mozilla")
/// as if it had applied it, so an accepted reply is no evidence. The
/// navigator's agent must be the one sent, and its language the first
/// tag of the declared `Accept-Language`; anything else fails the page
/// before its first document, never a run under the browser's own
/// identity.
fn verify_identity(session: &Session, sent: &Json) -> Result<(), PageError> {
    let (agent, language) = page_agent(session)?;
    let want_agent = sent
        .get("userAgent")
        .and_then(Json::as_str)
        .unwrap_or_default();
    if agent != want_agent {
        return Err(backend(Error::Protocol(format!(
            "the browser did not apply the declared identity: the page's user agent is \
             {agent:?}, not the {want_agent:?} the override sent"
        ))));
    }
    if let Some(declared) = sent.get("acceptLanguage").and_then(Json::as_str) {
        let first = declared
            .split(',')
            .next()
            .and_then(|tag| tag.split(';').next())
            .unwrap_or_default()
            .trim();
        if !language.eq_ignore_ascii_case(first) {
            return Err(backend(Error::Protocol(format!(
                "the browser did not apply the declared identity: the page's language is \
                 {language:?}, not the {first:?} the declared accept-language leads with"
            ))));
        }
    }
    Ok(())
}

/// Auto-attach to what of a page the browser runs elsewhere, its frames of
/// other sites and its workers, each paused at its start so that nothing it
/// does goes unheard. A shared or a service worker is the context's, and is
/// attached only to be given the context's identity.
pub(crate) fn kin_auto_attach(identity: bool) -> Json {
    let mut filter = vec![json!({ "type": "iframe" }), json!({ "type": "worker" })];
    if identity {
        filter.push(json!({ "type": "service_worker" }));
        filter.push(json!({ "type": "shared_worker" }));
    }
    json!({
        "autoAttach": true,
        "waitForDebuggerOnStart": true,
        "flatten": true,
        "filter": filter,
    })
}

/// The follower of one page: every frame of another site and every worker
/// the page (or one of those) starts tells what it does as the page itself
/// does, gets the declared identity and, a frame, what else its page was
/// given ([`Session::give`]), and is released. One
/// paused at its start answers nothing until it is released (a service
/// worker on Chromium 156 never answers its override before), yet takes the
/// commands sent before the release in order: all go on the wire together,
/// and are read back after. Each is served on a thread of its own, so a slow
/// one never holds up another's release. A worker whose override is refused
/// is closed, never left to send a request under the browser's own identity.
/// A frame is not: it takes what its page took, so a refusal says that it is
/// gone already, and closing a frame closes the whole page.
fn follow_kin(session: &Session, identity: Option<Json>) {
    let kin = Arc::clone(&session.kin);
    let frames = Arc::clone(&session.frames);
    let attached = session
        .transport()
        .subscribe_all(&["Target.attachedToTarget", "Target.detachedFromTarget"]);
    let transport = session.transport().clone();
    let page = session.session_id.clone();
    let mut tree: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::from([session.session_id.clone()]);
    std::thread::spawn(move || {
        while let Ok(event) = attached.recv() {
            let said = |at: &str| event.params.pointer(at).and_then(Json::as_str);
            if event.method == "Target.detachedFromTarget" {
                match said("/sessionId") {
                    Some(gone) if gone == page => return,
                    Some(gone) => {
                        let mut frames = frames.lock().unwrap();
                        if frames.sessions.remove(gone).is_some() {
                            frames.left += 1;
                        }
                    }
                    None => {}
                }
                continue;
            }
            let Some(parent) = event.session_id.as_deref() else {
                continue;
            };
            if !tree.contains(parent) {
                continue;
            }
            let Some(child) = said("/sessionId") else {
                continue;
            };
            let kind = said("/targetInfo/type").unwrap_or_default();
            let own = matches!(kind, "iframe" | "worker");
            if !own && !matches!(kind, "service_worker" | "shared_worker") {
                continue;
            }
            tree.insert(child.to_owned());
            if own {
                kin.lock().unwrap().insert(child.to_owned());
            }
            // What the page has by now goes with the release, and what it
            // is given from here on is sent to the frame as well.
            let mut setup = Vec::new();
            if kind == "iframe" {
                let mut frames = frames.lock().unwrap();
                let frame = said("/targetInfo/targetId").unwrap_or_default();
                frames.sessions.insert(child.to_owned(), frame.to_owned());
                setup.clone_from(&frames.setup);
            }
            let child = child.to_owned();
            let target = said("/targetInfo/targetId").map(str::to_owned);
            let transport = transport.clone();
            let given = identity.clone();
            let frame = kind == "iframe";
            std::thread::spawn(move || {
                release_kin(&transport, &child, target, given, &setup, own, frame);
            });
        }
    });
}

/// Give one paused frame or worker its identity, where it needs one, have
/// it tell what it does, carry the auto-attach down to what it starts, and
/// release it, all in one flight.
fn release_kin(
    transport: &crate::transport::Transport,
    child: &str,
    target: Option<String>,
    identity: Option<Json>,
    setup: &[(&str, Json)],
    own: bool,
    frame: bool,
) {
    let carries = identity.is_some();
    let timeout = crate::session::CALL_TIMEOUT;
    let id = Some(child);
    let overridden = match identity {
        Some(identity) => {
            let Ok(sent) = transport.send("Emulation.setUserAgentOverride", identity, id) else {
                return;
            };
            Some(sent)
        }
        None => None,
    };
    let told: &[&str] = if own {
        &["Network.enable", "Runtime.enable", "Log.enable"]
    } else {
        &["Network.enable"]
    };
    for method in told {
        let _ = transport.send(method, json!({}), id);
    }
    if frame {
        let _ = transport.send("Page.enable", json!({}), id);
    }
    for (method, params) in setup {
        let _ = transport.send(method, params.clone(), id);
    }
    let attach = transport.send("Target.setAutoAttach", kin_auto_attach(carries), id);
    let released = transport.send("Runtime.runIfWaitingForDebugger", json!({}), id);
    // One that has not answered yet still takes the override first.
    if overridden.is_some_and(|sent| matches!(sent.wait(timeout), Err(Error::Protocol(_)))) {
        if let Some(target) = target.filter(|_| !frame) {
            let _ = transport.call(
                "Target.closeTarget",
                json!({ "targetId": target }),
                None,
                timeout,
            );
        }
        return;
    }
    if let Ok(attach) = attach {
        let _ = attach.wait(timeout);
    }
    if let Ok(released) = released {
        let _ = released.wait(timeout);
    }
}

/// One glob over URL text: `**` crosses `/`, `*` stays inside a
/// segment. An address is judged as it goes to its server, without the
/// `#` part, which light tells and full does not.
pub(crate) fn glob_match(pattern: &str, url: &str) -> bool {
    fn inner(pattern: &[u8], url: &[u8]) -> bool {
        match (pattern.first(), url.first()) {
            (None, None) => true,
            (None, Some(_)) => false,
            (Some(b'*'), _) => {
                let doubled = pattern.starts_with(b"**");
                let rest = if doubled {
                    &pattern[2..]
                } else {
                    &pattern[1..]
                };
                for at in 0..=url.len() {
                    if !doubled && at > 0 && url[at - 1] == b'/' {
                        break;
                    }
                    if inner(rest, &url[at..]) {
                        return true;
                    }
                }
                false
            }
            (Some(want), Some(have)) if want == have => inner(&pattern[1..], &url[1..]),
            _ => false,
        }
    }
    let url = url.split('#').next().unwrap_or_default();
    inner(pattern.as_bytes(), url.as_bytes())
}

/// `console.assert` as chromium hears it, where the engine reports none
/// of it: a console guard trips on a failed one.
const ASSERT_SAID: &str = "(()=>{const say=console.error.bind(console);\
    console.assert=function assert(held,...args){if(!held)say('Assertion failed:',...args);};})()";

/// What a context applies to every page it opens: its init scripts,
/// whether the class carries the layout instruments, and its headers,
/// routes, viewport and policy. A snapshot, so a popup's setup can run
/// while the opener's state stays where it is.
#[derive(Clone, Default)]
pub(crate) struct PageSetup {
    init_scripts: Vec<String>,
    /// Whether `console.assert` has to be given words: lightpanda says
    /// nothing where one fails.
    pub(crate) says_assert: bool,
    layout: bool,
    extra_headers: Vec<(String, String)>,
    routes: Option<Arc<Mutex<Vec<RouteRule>>>>,
    viewport: Option<(u64, u64, Option<String>)>,
    policy: crate::page::ContextPolicy,
    /// The `Emulation.setUserAgentOverride` parameters of the context's
    /// declared identity, sent for the page and every worker it starts.
    identity: Option<Json>,
    /// The credential the proxy's challenge is answered with.
    proxy_auth: Option<Arc<crate::page::ProxyCredentials>>,
    /// The `allow-hosts` guard every request is judged by.
    host_guard: Option<Arc<crate::hostguard::HostGuard>>,
    /// Whether every request is paused, so that those are told too that the
    /// network domain does not tell of.
    told_whole: bool,
    /// Where what goes past a route is told.
    past: crate::workers::Past,
    /// Whether every document of the page answers `undefined` to
    /// `navigator.webdriver`: so unless the browser reports itself as automation.
    webdriver_patch: bool,
    /// Whether the page is one nobody sees, in a browser somebody uses.
    awake: bool,
}

impl PageSetup {
    /// Whether a service worker is kept from answering the page. Under a
    /// host guard always: its own requests are the context's, which the
    /// sink holds. Under a `route` too, unless the context allows them by
    /// name: what a worker sends on for the page passes every route.
    fn bypasses_service_workers(&self) -> bool {
        let guarded = self
            .host_guard
            .as_ref()
            .is_some_and(|guard| guard.keeps_hosts());
        let routed = || {
            self.routes
                .as_ref()
                .is_some_and(|rules| !rules.lock().unwrap().is_empty())
        };
        self.policy.blocks_service_workers()
            || guarded
            || (self.policy.service_workers.is_none() && routed())
    }
}

/// The scripts a context runs in every document, for the page's frames of
/// other sites.
fn give_scripts(session: &Session, setup: &PageSetup) {
    let patch = setup
        .webdriver_patch
        .then_some(crate::challenge::WEBDRIVER_PATCH);
    let said = setup.says_assert.then_some(ASSERT_SAID);
    let own = setup.init_scripts.iter().map(String::as_str);
    for source in patch.into_iter().chain(said).chain(own) {
        session.give(
            "Page.addScriptToEvaluateOnNewDocument",
            &json!({ "source": source }),
        );
    }
}

/// Set a freshly attached page's session up as its context asks, before
/// any of its documents runs a script; answers the watches it armed.
pub(crate) fn prepare(
    session: &Session,
    setup: &PageSetup,
) -> Result<crate::waits::Watches, PageError> {
    let watches = crate::waits::watches(session);
    give_scripts(session, setup);
    if setup.webdriver_patch {
        crate::geometry::install_init_scripts(
            session,
            &[crate::challenge::WEBDRIVER_PATCH.to_owned()],
        )?;
    }
    if setup.says_assert {
        crate::geometry::install_init_scripts(session, &[ASSERT_SAID.to_owned()])?;
    }
    crate::geometry::install_init_scripts(session, &setup.init_scripts)?;
    // The layout-shift observer and the jump instrument arm on classes
    // that can read geometry; a class without layout never carries the
    // machinery.
    if setup.layout {
        crate::geometry::install_layout_observers(session)?;
    }
    if !setup.extra_headers.is_empty() {
        extra_headers_on(session, &setup.extra_headers)?;
    }
    if let Some(auth) = &setup.proxy_auth {
        spawn_proxy_auth(session.clone(), Arc::clone(auth));
    }
    if let Some(rules) = &setup.routes {
        arm_routes_on(
            session,
            Arc::clone(rules),
            setup.proxy_auth.is_some(),
            setup.host_guard.clone(),
            setup.told_whole,
            &setup.past,
        )?;
    }
    if let Some((width, height, dpr)) = &setup.viewport {
        viewport_on(session, *width, *height, dpr.as_deref())?;
    }
    // The context's declared identity, before any document loads: on
    // the page's own session, and on every worker the page starts.
    if let Some(identity) = &setup.identity {
        session
            .call("Emulation.setUserAgentOverride", identity.clone())
            .map_err(backend)?;
    }
    if setup.layout {
        follow_kin(session, setup.identity.clone());
        let attach = kin_auto_attach(setup.identity.is_some());
        session
            .call("Target.setAutoAttach", attach)
            .map_err(backend)?;
    }
    // The context's policy, on the page's own session: certificate
    // failures ignored, requests bypassing the controlling service
    // worker, from this page on.
    if setup.policy.ignore_https_errors {
        let params = crate::protocol::security::SetIgnoreCertificateErrorsParams { ignore: true };
        session.command(&params).map_err(backend)?;
    }
    if setup.bypasses_service_workers() {
        session
            .call_all("Network.setBypassServiceWorker", json!({ "bypass": true }))
            .map_err(backend)?;
    }
    Ok(watches)
}

/// Set up a page that is paused at its start (a popup the browser
/// auto-attached) and release it. A paused target answers nothing until
/// it runs, yet takes every command sent before the release in order, so
/// the whole setup goes on the wire first and the answers are read after:
/// awaiting each command in turn would wait on the pause forever.
pub(crate) fn prepare_paused(
    session: &Session,
    setup: &PageSetup,
    hold: &crate::workers::Hold,
) -> Result<crate::waits::Watches, PageError> {
    crate::session::answer_dialogs(session, true);
    give_scripts(session, setup);
    let mut commands: Vec<(&str, Json)> = vec![
        ("Runtime.enable", json!({})),
        ("Page.enable", json!({})),
        ("Log.enable", json!({})),
    ];
    if setup.awake {
        let (awake, on) = crate::session::AWAKE;
        commands.push((awake, json!({ on: true })));
    }
    if setup.says_assert {
        commands.push((
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": ASSERT_SAID }),
        ));
    }
    if setup.webdriver_patch {
        commands.push((
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": crate::challenge::WEBDRIVER_PATCH }),
        ));
    }
    for script in &setup.init_scripts {
        commands.push((
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": script }),
        ));
    }
    if setup.layout {
        for source in crate::geometry::layout_observer_sources() {
            commands.push((
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": source, "worldName": crate::session::WORLD }),
            ));
        }
    }
    if !setup.extra_headers.is_empty() {
        commands.push((
            "Network.setExtraHTTPHeaders",
            headers_param(&setup.extra_headers),
        ));
    }
    if let Some(auth) = &setup.proxy_auth {
        spawn_proxy_auth(session.clone(), Arc::clone(auth));
    }
    if let Some(rules) = &setup.routes {
        let params = routes_param(
            rules,
            setup.proxy_auth.is_some(),
            setup.host_guard.as_deref(),
            setup.told_whole,
        );
        session.give("Fetch.enable", &params);
        commands.push(("Fetch.enable", params));
        spawn_router(
            session.clone(),
            Arc::clone(rules),
            setup.host_guard.clone(),
            Arc::clone(&setup.past),
            None,
        );
    }
    if let Some(identity) = &setup.identity {
        commands.push(("Emulation.setUserAgentOverride", identity.clone()));
    }
    if setup.layout {
        follow_kin(session, setup.identity.clone());
        let attach = kin_auto_attach(setup.identity.is_some());
        commands.push(("Target.setAutoAttach", attach));
    }
    if let Some((width, height, dpr)) = &setup.viewport {
        commands.push((
            "Emulation.setDeviceMetricsOverride",
            viewport_param(*width, *height, dpr.as_deref()),
        ));
    }
    if setup.policy.ignore_https_errors {
        commands.push((
            "Security.setIgnoreCertificateErrors",
            json!({ "ignore": true }),
        ));
    }
    if setup.bypasses_service_workers() {
        let params = json!({ "bypass": true });
        session.give("Network.setBypassServiceWorker", &params);
        commands.push(("Network.setBypassServiceWorker", params));
    }
    let watches = crate::waits::watches_deferred(session);
    let transport = session.transport();
    let id = Some(session.session_id.as_str());
    let network = transport
        .send("Network.enable", json!({}), id)
        .map_err(backend)?;
    let mut sent = Vec::new();
    for (method, params) in commands {
        sent.push(transport.send(method, params, id).map_err(backend)?);
    }
    sent.push(
        transport
            .send("Runtime.runIfWaitingForDebugger", json!({}), id)
            .map_err(backend)?,
    );
    // Behind the setup on the wire, and before its answers, which a page
    // still held for another does not give.
    hold.done(&session.target_id);
    let watches = watches.network_answered(network.wait(crate::session::CALL_TIMEOUT));
    for answer in sent {
        answer.wait(crate::session::CALL_TIMEOUT).map_err(backend)?;
    }
    Ok(watches)
}

/// Intercept by every rule's pattern on `session`, and start the router
/// that answers its paused requests by the rules.
fn arm_routes_on(
    session: &Session,
    rules: Arc<Mutex<Vec<RouteRule>>>,
    auth: bool,
    guard: Option<Arc<crate::hostguard::HostGuard>>,
    whole: bool,
    past: &crate::workers::Past,
) -> Result<(), PageError> {
    let params = routes_param(&rules, auth, guard.as_deref(), whole);
    // The router first: a live page can pause a request before the
    // answer to the enable is read, and one nobody hears of never ends.
    spawn_router(session.clone(), rules, guard, Arc::clone(past), None);
    session.call_all("Fetch.enable", params).map_err(backend)?;
    Ok(())
}

fn routes_param(
    rules: &Mutex<Vec<RouteRule>>,
    auth: bool,
    guard: Option<&crate::hostguard::HostGuard>,
    whole: bool,
) -> Json {
    let mut patterns = asked_by(rules);
    if auth || whole || guard.is_some() {
        // Auth handling pauses what a pattern matches: every request,
        // which the router continues unless a rule answers it. A host
        // guard judges every request, so it pauses them all too.
        let asked = match guard {
            Some(guard) if !auth && !whole => guard.asks_about(),
            _ => "*".to_owned(),
        };
        patterns.push(json!({ "urlPattern": asked, "requestStage": "Request" }));
    }
    json!({ "patterns": patterns, "handleAuthRequests": auth })
}

/// The patterns of the rules, as the browser takes them.
fn asked_by(rules: &Mutex<Vec<RouteRule>>) -> Vec<Json> {
    rules
        .lock()
        .unwrap()
        .iter()
        .flat_map(|rule| {
            // Light compares an address with its `#` part on.
            let asked = rule.pattern.replace("**", "*");
            let within = format!("{asked}#*");
            [asked, within]
        })
        .map(|asked| json!({ "urlPattern": asked, "requestStage": "Request" }))
        .collect()
}

fn extra_headers_on(session: &Session, extra: &[(String, String)]) -> Result<(), PageError> {
    session
        .call("Network.setExtraHTTPHeaders", headers_param(extra))
        .map_err(backend)?;
    Ok(())
}

fn headers_param(extra: &[(String, String)]) -> Json {
    let mut headers = serde_json::Map::new();
    for (name, value) in extra {
        headers.insert(name.clone(), json!(value));
    }
    json!({ "headers": headers })
}

fn viewport_on(
    session: &Session,
    width: u64,
    height: u64,
    dpr: Option<&str>,
) -> Result<(), PageError> {
    session
        .call(
            "Emulation.setDeviceMetricsOverride",
            viewport_param(width, height, dpr),
        )
        .map_err(backend)?;
    Ok(())
}

pub(crate) fn viewport_param(width: u64, height: u64, dpr: Option<&str>) -> Json {
    let scale = dpr
        .and_then(|spelled| spelled.parse::<f64>().ok())
        .unwrap_or(1.0);
    json!({
        "width": width,
        "height": height,
        "deviceScaleFactor": scale,
        "mobile": false,
    })
}

pub(crate) fn backend(error: Error) -> PageError {
    PageError::Backend(error)
}

/// Drain the watch's finish and failure events into `ended`, answering
/// how request `id` on `session` ended once it has.
fn settled(
    watch: &ResponseWatch,
    session: &Session,
    id: &str,
    ended: &mut Vec<(String, Result<(), String>)>,
) -> Option<Result<(), String>> {
    let ours = |event: &Event| session.hears(event);
    let request = |event: &Event| {
        event
            .params
            .get("requestId")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    while let Ok(event) = watch.finished.try_recv() {
        if ours(&event) {
            ended.push((request(&event), Ok(())));
        }
    }
    while let Ok(event) = watch.failed.try_recv() {
        if ours(&event) {
            let why = event
                .params
                .get("errorText")
                .and_then(Json::as_str)
                .unwrap_or("the load failed")
                .to_owned();
            ended.push((request(&event), Err(why)));
        }
    }
    ended
        .iter()
        .find(|(request, _)| request == id)
        .map(|(_, outcome)| outcome.clone())
}

/// The body of one answer, or why the browser kept none.
fn read_body(session: &Session, id: &str, from: &str) -> Result<Result<String, String>, PageError> {
    let read = session.transport().call(
        "Network.getResponseBody",
        json!({ "requestId": id }),
        Some(from),
        crate::session::CALL_TIMEOUT,
    );
    let body = match read {
        Ok(body) => body,
        Err(Error::Protocol(why)) => return Ok(Err(why)),
        Err(error) => return Err(backend(error)),
    };
    let text = body.get("body").and_then(Json::as_str).unwrap_or_default();
    Ok(Ok(
        if body.get("base64Encoded").and_then(Json::as_bool) == Some(true) {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(text.as_bytes())
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_default()
        } else {
            text.to_owned()
        },
    ))
}

/// A reply that by its own status or headers carries no body, so the
/// browser storing none is the body, not a failed read.
fn bodiless(received: &Json) -> bool {
    let status = received
        .pointer("/response/status")
        .and_then(Json::as_u64)
        .unwrap_or_default();
    if matches!(status, 204 | 205 | 304) {
        return true;
    }
    received
        .pointer("/response/headers")
        .and_then(Json::as_object)
        .is_some_and(|headers| {
            headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("content-length")
                    && value.as_str().map(str::trim) == Some("0")
            })
        })
}

/// What the text zoom of one page rests on.
#[derive(Default)]
pub(crate) struct Zoomed {
    /// The document it was last given to, as the transport counts them.
    at: u64,
    /// Every sheet made for it, the newest last.
    sheets: Vec<String>,
}

/// How many of a page's earlier documents may still be kept with their
/// sheets: ample for what a browser keeps.
const KEPT_SHEETS: usize = 12;

/// An empty driver sheet in the page's present document.
fn make_sheet(page: &Session) -> Result<String, PageError> {
    let tree = page.call("Page.getFrameTree", json!({})).map_err(backend)?;
    let frame = tree
        .pointer("/frameTree/frame/id")
        .and_then(Json::as_str)
        .ok_or_else(|| {
            PageError::Backend(Error::Protocol("the frame tree named no main frame".into()))
        })?;
    let made = page
        .call("CSS.createStyleSheet", json!({ "frameId": frame }))
        .map_err(backend)?;
    let sheet = made.get("styleSheetId").and_then(Json::as_str);
    sheet.map(str::to_owned).ok_or_else(|| {
        PageError::Backend(Error::Protocol("the browser answered no sheet id".into()))
    })
}
