//! Popups: a page the opener creates (`window.open`, `target=_blank`)
//! is bound by a `popup` block in the opener's own context, and any
//! popup no block wrapped is closed and reported.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};
use webprobe_plan::{Capability, Support};

use crate::Error;
use crate::context::{PageSetup, prepare_paused};
use crate::page::{CdpPage, PageError};
use crate::session::{CALL_TIMEOUT, Session};
use crate::transport::{Event, Transport};
use crate::waits::{GuardEvent, Watches};

/// Browser-level auto-attach over page targets, each paused at its
/// start until released.
pub(crate) fn auto_attach(on: bool) -> Json {
    if on {
        json!({
            "autoAttach": true,
            "waitForDebuggerOnStart": true,
            "flatten": true,
            "filter": [{ "type": "page" }],
        })
    } else {
        // chromium refuses a filter on the call that turns it off.
        json!({ "autoAttach": false, "waitForDebuggerOnStart": false, "flatten": true })
    }
}

/// The release thread: the first page the opener opens is set up while
/// paused and handed to the bind; every other paused page is released
/// at once, since a paused page holds the input that opened it. A page
/// the opener opens with a modifier held (a Ctrl or Meta click on a
/// link) is a new tab the browser itself opens: it names no opener, so
/// it is the opener's when it is a page of the opener's own context.
fn release(
    transport: &Transport,
    attached: &Receiver<Event>,
    opener: &str,
    context: Option<&str>,
    setup: &PageSetup,
    answer: &mpsc::Sender<Result<Prepared, PageError>>,
    stop: &AtomicBool,
) {
    let mut bound = false;
    while !stop.load(Ordering::SeqCst) {
        let event = match attached.recv_timeout(POLL) {
            Ok(event) => event,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // A popup is announced to the browser itself; an announcement
        // carried on a page's session is that page's own worker, which
        // its identity thread releases.
        if event.session_id.is_some() {
            continue;
        }
        let params = &event.params;
        let Some(session_id) = params.get("sessionId").and_then(Json::as_str) else {
            continue;
        };
        let info = params.get("targetInfo");
        let field = |key: &str| info.and_then(|info| info.get(key)).and_then(Json::as_str);
        let paused = params.get("waitingForDebugger").and_then(Json::as_bool) == Some(true);
        // Auto-attach also reports the pages that already exist, one that is
        // still closing among them, and those are not paused: only a page
        // created since the block armed waits for the debugger.
        let theirs = paused
            && match field("openerId") {
                Some(id) if !id.is_empty() => id == opener,
                _ => {
                    context.is_some()
                        && field("browserContextId") == context
                        && field("targetId") != Some(opener)
                }
            };
        if !bound && field("type") == Some("page") && theirs {
            bound = true;
            let target = field("targetId").unwrap_or_default().to_owned();
            let session = Session::new(transport.clone(), session_id.to_owned(), target);
            let prepared =
                prepare_paused(&session, setup).map(|watches| Prepared { session, watches });
            let _ = answer.send(prepared);
        } else if paused {
            // An `expect-no-request` within the popup hears its tabs.
            let _ = transport.send("Network.enable", json!({}), Some(session_id));
            let _ = transport.send(
                "Runtime.runIfWaitingForDebugger",
                json!({}),
                Some(session_id),
            );
        }
    }
}

/// How long what an opener wrote stands before the popup counts as
/// written.
const WRITTEN_STILL: Duration = Duration::from_secs(1);

/// How long a window that brought a file is given to close itself.
const DOWNLOAD_CLOSES: Duration = Duration::from_secs(1);

/// How long the bind sleeps between looks.
const POLL: Duration = Duration::from_millis(30);

/// The run-wide popup observation: every page target the browser
/// announces with an opener.
pub(crate) struct PopupLog {
    created: Receiver<Event>,
    /// Announced popups not yet judged, `(target, opener)`.
    pending: Vec<(String, String)>,
    /// Every popup a block bound; never a stray, whenever its
    /// announcement is drained.
    bound: BTreeSet<String>,
}

/// One armed `popup` block.
pub(crate) struct PopupWatch {
    /// The opener's target: the page current when the block armed.
    opener: String,
    /// The popup the release thread set up, or why it could not.
    prepared: Receiver<Result<Prepared, PageError>>,
    /// Tells the release thread the block ended.
    stop: Arc<AtomicBool>,
    /// The popup the block bound, once seen.
    target: Option<String>,
}

/// A popup set up while paused at its start, then released.
pub(crate) struct Prepared {
    session: Session,
    watches: Watches,
}

impl CdpPage {
    /// Start observing popups run-wide, once, where the backend
    /// announces them.
    pub(crate) fn watch_popups(&mut self) -> Result<(), PageError> {
        if self.popup_log.is_some()
            || self.declaration().support(Capability::Popups) != Support::Yes
        {
            return Ok(());
        }
        let transport = self.driver.transport().clone();
        let created = transport.subscribe("Target.targetCreated");
        transport
            .call(
                "Target.setDiscoverTargets",
                json!({ "discover": true }),
                None,
                CALL_TIMEOUT,
            )
            .map_err(PageError::Backend)?;
        self.popup_log = Some(PopupLog {
            created,
            pending: Vec::new(),
            bound: BTreeSet::new(),
        });
        Ok(())
    }

    /// A session `reset`: every popup announced so far, judged or not,
    /// belonged to the closed contexts, so none is reported as a stray
    /// of a later page. The run-wide watch stays armed.
    pub(crate) fn forget_popups(&mut self) {
        if let Some(log) = self.popup_log.as_mut() {
            while log.created.try_recv().is_ok() {}
            log.pending.clear();
            log.bound.clear();
        }
    }

    /// Arm a `popup` block on the current page: the next page this
    /// page opens is the block's. Every page the browser opens while
    /// the block is armed is attached paused at its start; the block's
    /// popup gets its context's setup before its first document loads,
    /// every other page is released untouched.
    pub(crate) fn arm_popup_impl(&mut self) -> Result<(), PageError> {
        self.gate(Capability::Popups)?;
        self.watch_popups()?;
        let opener = self.page_mut()?.target_id.clone();
        let setup = self.page_setup();
        let transport = self.driver.transport().clone();
        let attached = transport.subscribe("Target.attachedToTarget");
        transport
            .call(
                "Target.setAutoAttach",
                auto_attach(true),
                None,
                CALL_TIMEOUT,
            )
            .map_err(PageError::Backend)?;
        let (answer, prepared) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let theirs = opener.clone();
        // The context the opener lives in, which an opener-less new tab
        // shares with it.
        let context = transport
            .call(
                "Target.getTargetInfo",
                json!({ "targetId": opener }),
                None,
                CALL_TIMEOUT,
            )
            .ok()
            .and_then(|info| {
                info.pointer("/targetInfo/browserContextId")
                    .and_then(Json::as_str)
                    .map(str::to_owned)
            });
        std::thread::Builder::new()
            .name("webprobe-popup".to_owned())
            .spawn(move || {
                release(
                    &transport,
                    &attached,
                    &theirs,
                    context.as_deref(),
                    &setup,
                    &answer,
                    &stopped,
                )
            })
            .map_err(|error| {
                PageError::Backend(Error::Protocol(format!("the popup thread: {error}")))
            })?;
        self.popup = Some(PopupWatch {
            opener,
            prepared,
            stop,
            target: None,
        });
        Ok(())
    }

    /// Bind the armed block's popup as page `name` of the opener's
    /// context, once its document has loaded, and answer its url; the
    /// opener stays the current page. No popup within `timeout` is a
    /// timed-out step.
    pub(crate) fn bind_popup_impl(
        &mut self,
        name: &str,
        timeout: Duration,
    ) -> Result<String, PageError> {
        let deadline = Instant::now() + timeout;
        let Prepared { session, watches } = self.await_popup(timeout, deadline)?;
        let target = session.target_id.clone();
        if let Some(watch) = self.popup.as_mut() {
            watch.target = Some(target.clone());
        }
        if let Some(log) = self.popup_log.as_mut() {
            log.bound.insert(target.clone());
        }
        self.driver.adopt_target(&target);
        self.park_current_into_context();
        self.session = Some(session.clone());
        self.current_name = Some(name.to_owned());
        self.install_prepared(watches);
        // The popup navigates from its initial blank document; it is
        // bound once it has left it and finished loading.
        // One its opener writes into has no load to wait for: it is bound
        // once what was written stands still. Such a document has its
        // opener's address and came from no server.
        let late =
            || PageError::TimedOut("the popup's load".to_owned(), timeout.as_millis() as u64);
        let mut written: Option<(u64, Instant)> = None;
        let url = loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let look = "JSON.stringify([location.href,document.readyState,\
                 (document.documentElement?document.documentElement.outerHTML.length:0),\
                 !!(document.body&&document.body.childNodes.length),\
                 (()=>{if(document.readyState!=='loading')return false;\
                 const n=performance.getEntriesByType('navigation')[0];if(n&&n.responseStart>0)return false;\
                 try{return !!opener&&opener.location.href.split('#')[0]===location.href.split('#')[0]}\
                 catch{return false}})()])";
            let params = json!({ "expression": look, "returnByValue": true });
            // A page whose server has not answered answers nothing either.
            let left = deadline.saturating_duration_since(Instant::now());
            let state = match session.evaluate_in_world(params, left.min(CALL_TIMEOUT)) {
                Ok(answer) => crate::session::value_of(&answer)
                    .map_err(PageError::Backend)?
                    .unwrap_or(Json::Null),
                Err(_) if Instant::now() >= deadline => return Err(late()),
                Err(Error::CallDeadline(_)) => continue,
                Err(error) => return Err(PageError::Backend(error)),
            };
            let told: Option<(String, String, u64, bool, bool)> = state
                .as_str()
                .and_then(|text| serde_json::from_str(text).ok());
            if let Some((href, ready, size, filled, open)) = told {
                let blank = href == "about:blank";
                if !blank && ready == "complete" {
                    break href;
                }
                let stands = written
                    .is_some_and(|(was, since)| was == size && since.elapsed() >= WRITTEN_STILL);
                if stands {
                    break href;
                }
                if !(filled && (blank || open)) {
                    written = None;
                } else if written.is_none_or(|(was, _)| was != size) {
                    written = Some((size, Instant::now()));
                }
            }
            if Instant::now() >= deadline {
                return Err(late());
            }
            std::thread::sleep(POLL);
        };
        // The browser's own error page is no page the site answered.
        if url.starts_with("chrome-error:") {
            let tree = session
                .call("Page.getFrameTree", json!({}))
                .map_err(PageError::Backend)?;
            let at = tree
                .pointer("/frameTree/frame/unreachableUrl")
                .and_then(Json::as_str)
                .map_or_else(String::new, |url| format!(" ({url})"));
            let cause = crate::page::error_code(&session)
                .map_or_else(String::new, |code| format!(": {code}"));
            return Err(PageError::NavigationFailed(format!(
                "the popup's page did not load{cause}{at}"
            )));
        }
        // The text zoom rides a stylesheet of the loaded document.
        self.apply_text_zoom()?;
        self.apply_emulated()?;
        self.resume_opener_impl()?;
        self.window_urls.push(url.clone());
        Ok(url)
    }

    /// The armed block's popup, once the release thread set it up.
    fn await_popup(&mut self, timeout: Duration, deadline: Instant) -> Result<Prepared, PageError> {
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let watch = self
                .popup
                .as_ref()
                .ok_or_else(|| PageError::Backend(Error::Protocol("no popup was armed".into())))?;
            match watch.prepared.recv_timeout(POLL) {
                Ok(prepared) => return prepared,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(PageError::Backend(Error::Protocol(
                        "the popup thread ended before a popup arrived".into(),
                    )));
                }
            }
            if Instant::now() >= deadline {
                let what = match self.unprepared() {
                    Some(target) => {
                        let at = self.target_url(&target);
                        let at = at.map_or_else(String::new, |url| format!(" at {url}"));
                        format!("the load of the popup's page{at}, which had opened,")
                    }
                    None => "the popup".to_owned(),
                };
                return Err(PageError::TimedOut(what, timeout.as_millis() as u64));
            }
        }
    }

    /// Make the armed block's opener the current page again.
    pub(crate) fn resume_opener_impl(&mut self) -> Result<(), PageError> {
        let Some(opener) = self.popup.as_ref().map(|watch| watch.opener.clone()) else {
            return Ok(());
        };
        if self.session.as_ref().map(|s| s.target_id.as_str()) == Some(opener.as_str()) {
            return Ok(());
        }
        let at = self
            .context()
            .and_then(|context| {
                context
                    .parked
                    .iter()
                    .position(|page| page.target_id() == opener)
            })
            .ok_or_else(|| {
                PageError::Backend(Error::Protocol(
                    "the popup's opener is no longer a page of its context".into(),
                ))
            })?;
        self.restore_parked(at)?;
        Ok(())
    }

    /// End the armed block whatever its outcome: close the popup it saw
    /// and leave the opener current.
    pub(crate) fn close_popup_impl(&mut self) -> Result<(), PageError> {
        let Some(target) = self.popup.as_ref().map(|watch| watch.target.clone()) else {
            return Ok(());
        };
        let mut first = self.resume_opener_impl().err();
        if let Some(watch) = self.popup.take() {
            watch.stop.store(true, Ordering::SeqCst);
        }
        if let Some(target) = target {
            if let Some(context) = self.context_mut()
                && let Some(at) = context
                    .parked
                    .iter()
                    .position(|page| page.target_id() == target)
            {
                context.parked.remove(at);
            }
            let closed = self.driver.close_target_id(&target);
            if let Err(error) = closed.or_else(crate::launch::gone_is_closed) {
                first.get_or_insert(PageError::Backend(error));
            }
        }
        // Off once the popup is gone: turning auto-attach off detaches
        // the sessions it made, the popup's own among them.
        if let Err(error) = self.driver.transport().call(
            "Target.setAutoAttach",
            auto_attach(false),
            None,
            CALL_TIMEOUT,
        ) {
            first.get_or_insert(PageError::Backend(error));
        }
        first.map_or(Ok(()), Err)
    }

    /// The pages opened since the last look, with what opened each.
    /// A window a `download` opened that closed itself once the file was
    /// asked for is the block's own, not a stray. It is not seen to ask,
    /// so the file's address is judged in its stead.
    pub(crate) fn claim_download_windows(&mut self) {
        let until = Instant::now() + DOWNLOAD_CLOSES;
        loop {
            self.note_created();
            let pending: Vec<String> = match self.popup_log.as_ref() {
                Some(log) => log
                    .pending
                    .iter()
                    .map(|(target, _)| target.clone())
                    .collect(),
                None => return,
            };
            if pending.is_empty() {
                return;
            }
            let Ok(targets) =
                self.driver
                    .transport()
                    .call("Target.getTargets", json!({}), None, CALL_TIMEOUT)
            else {
                return;
            };
            let Some(targets) = targets.get("targetInfos").and_then(Json::as_array) else {
                return;
            };
            let stands = |id: &str| {
                targets
                    .iter()
                    .find(|info| info.get("targetId").and_then(Json::as_str) == Some(id))
            };
            let gone: Vec<String> = pending
                .iter()
                .filter(|target| stands(target).is_none())
                .cloned()
                .collect();
            if !gone.is_empty() {
                let file = self
                    .last_download
                    .as_ref()
                    .and_then(|file| file.url.clone());
                self.window_urls.extend(file);
                if let Some(log) = self.popup_log.as_mut() {
                    log.pending.retain(|(target, _)| !gone.contains(target));
                }
            }
            // One still blank may be about to close.
            let blank = pending.iter().any(|target| {
                stands(target)
                    .and_then(|info| info.get("url").and_then(Json::as_str))
                    .is_some_and(|url| url.is_empty() || url == "about:blank")
            });
            if !blank || Instant::now() >= until {
                return;
            }
            std::thread::sleep(POLL);
        }
    }

    fn note_created(&mut self) {
        let owned = self.driver.owned();
        let Some(log) = self.popup_log.as_mut() else {
            return;
        };
        while let Ok(event) = log.created.try_recv() {
            if event.session_id.is_some() {
                continue;
            }
            let Some(info) = event.params.get("targetInfo") else {
                continue;
            };
            if info.get("type").and_then(Json::as_str) != Some("page") {
                continue;
            }
            let (Some(target), Some(opener)) = (
                info.get("targetId").and_then(Json::as_str),
                info.get("openerId").and_then(Json::as_str),
            ) else {
                continue;
            };
            // In a browser webprobe attached to, a page some other page
            // opened is not the run's to judge, let alone to close.
            if owned.as_ref().is_some_and(|owned| !owned.opened(opener)) {
                continue;
            }
            log.pending.push((target.to_owned(), opener.to_owned()));
        }
    }

    /// The armed block's popup where it opened and could not be prepared
    /// in time: the block's own, to close and to name, not a stray.
    fn unprepared(&mut self) -> Option<String> {
        self.note_created();
        let watch = self.popup.as_mut()?;
        let log = self.popup_log.as_mut()?;
        let at = log
            .pending
            .iter()
            .position(|(_, opener)| *opener == watch.opener)?;
        let (target, _) = log.pending.remove(at);
        log.bound.insert(target.clone());
        watch.target = Some(target.clone());
        Some(target)
    }

    /// Every popup no block wrapped, closed and reported once. A popup
    /// the armed block's opener created before the bind is the block's
    /// candidate, never a stray.
    pub(crate) fn drain_stray_popups(&mut self) -> Vec<GuardEvent> {
        let owned = self.driver.owned();
        let awaits = self.download.is_some();
        if let Some(owned) = &owned {
            owned.adopt_created();
        }
        self.note_created();
        let Some(log) = self.popup_log.as_mut() else {
            return Vec::new();
        };
        let candidate = self
            .popup
            .as_ref()
            .filter(|watch| watch.target.is_none())
            .map(|watch| watch.opener.clone());
        let pending = std::mem::take(&mut log.pending);
        let mut strays = Vec::new();
        for (target, opener) in pending {
            if log.bound.contains(&target) {
                continue;
            }
            // Nor is one that may bring the file a `download` awaits.
            if awaits || candidate.as_deref() == Some(opener.as_str()) {
                log.pending.push((target, opener));
                continue;
            }
            strays.push(target);
        }
        let mut events = Vec::new();
        for target in strays {
            let (url, closed) = match &owned {
                Some(owned) => owned.close_stray(&target),
                None => {
                    let url = self.target_url(&target);
                    (url, self.driver.close_target_id(&target).is_ok())
                }
            };
            self.window_urls.extend(url.clone());
            let at = url.map_or_else(String::new, |url| format!(" at {url}"));
            let end = if closed { "closed" } else { "already gone" };
            events.push(GuardEvent::Popup {
                message: format!("a page no `popup` block wrapped opened{at}; {end}"),
            });
        }
        events
    }

    /// The url a target shows now, when the browser still holds it and
    /// it has left the blank document.
    fn target_url(&self, target: &str) -> Option<String> {
        let answered = self
            .driver
            .transport()
            .call("Target.getTargets", json!({}), None, CALL_TIMEOUT)
            .ok()?;
        answered
            .get("targetInfos")?
            .as_array()?
            .iter()
            .find(|info| info.get("targetId").and_then(Json::as_str) == Some(target))?
            .get("url")?
            .as_str()
            .filter(|url| !url.is_empty())
            .map(str::to_owned)
    }
}
