//! Popups: a page the opener creates (`window.open`, `target=_blank`)
//! is bound by a `popup` block in the opener's own context, and any
//! popup no block wrapped is closed and reported.

use std::collections::BTreeSet;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};
use webprobe_plan::{Capability, Support};

use crate::Error;
use crate::context::prepare;
use crate::page::{CdpPage, PageError};
use crate::session::CALL_TIMEOUT;
use crate::transport::Event;
use crate::waits::GuardEvent;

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
    created: Receiver<Event>,
    /// The popup the block bound or refused, once seen.
    target: Option<String>,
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

    /// Arm a `popup` block on the current page: the next page this
    /// page opens is the block's.
    pub(crate) fn arm_popup_impl(&mut self) -> Result<(), PageError> {
        self.gate(Capability::Popups)?;
        self.watch_popups()?;
        let opener = self.page_mut()?.target_id.clone();
        let created = self.driver.transport().subscribe("Target.targetCreated");
        self.popup = Some(PopupWatch {
            opener,
            created,
            target: None,
        });
        Ok(())
    }

    /// Bind the armed block's popup as page `name` of the opener's
    /// context, once its document has loaded, and answer its url; the
    /// opener stays the current page. No popup within `timeout` is a
    /// timed-out step.
    ///
    /// The popup is attached after the browser announces it, never
    /// paused: a paused popup blocks the opener's trusted click
    /// (recorded probe, 2026-11-13, managed 156.0.8078.73).
    pub(crate) fn bind_popup_impl(
        &mut self,
        name: &str,
        timeout: Duration,
    ) -> Result<String, PageError> {
        let deadline = Instant::now() + timeout;
        let target = self.await_popup(timeout, deadline)?;
        if let Some(watch) = self.popup.as_mut() {
            watch.target = Some(target.clone());
        }
        if let Some(log) = self.popup_log.as_mut() {
            log.bound.insert(target.clone());
        }
        // Its first document has loaded already, so setup that must
        // precede a document cannot have held there.
        let setup = self.page_setup();
        if let Some(what) = setup.before_document() {
            return Err(PageError::PopupSetupLate(what.to_owned()));
        }
        let session = self
            .driver
            .attach_existing(&target)
            .map_err(PageError::Backend)?;
        let watches = prepare(&session, &setup)?;
        self.park_current_into_context();
        self.session = Some(session.clone());
        self.current_name = Some(name.to_owned());
        self.install_prepared(watches);
        // The popup navigates from its initial blank document; it is
        // bound once it has left it and finished loading.
        let url = loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let state = session
                .evaluate("JSON.stringify([location.href, document.readyState])")
                .map_err(PageError::Backend)?;
            let pair: Option<(String, String)> = state
                .as_str()
                .and_then(|text| serde_json::from_str(text).ok());
            if let Some((href, ready)) = pair
                && href != "about:blank"
                && ready == "complete"
            {
                break href;
            }
            if Instant::now() >= deadline {
                return Err(PageError::TimedOut(
                    "the popup's load".to_owned(),
                    timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(POLL);
        };
        // The popup's document owns no sheet yet: the context's zoom
        // reaches it now that it has loaded.
        self.apply_text_zoom()?;
        self.resume_opener_impl()?;
        Ok(url)
    }

    /// The first page target the armed block's opener creates.
    fn await_popup(&mut self, timeout: Duration, deadline: Instant) -> Result<String, PageError> {
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let watch = self
                .popup
                .as_ref()
                .ok_or_else(|| PageError::Backend(Error::Protocol("no popup was armed".into())))?;
            while let Ok(event) = watch.created.try_recv() {
                if event.session_id.is_some() {
                    continue;
                }
                let Some(info) = event.params.get("targetInfo") else {
                    continue;
                };
                let page = info.get("type").and_then(Json::as_str) == Some("page");
                let ours =
                    info.get("openerId").and_then(Json::as_str) == Some(watch.opener.as_str());
                if page
                    && ours
                    && let Some(target) = info.get("targetId").and_then(Json::as_str)
                {
                    return Ok(target.to_owned());
                }
            }
            if Instant::now() >= deadline {
                return Err(PageError::TimedOut(
                    "the popup".to_owned(),
                    timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(POLL);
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
        self.restore_parked(at);
        Ok(())
    }

    /// End the armed block whatever its outcome: close the popup it saw
    /// and leave the opener current.
    pub(crate) fn close_popup_impl(&mut self) -> Result<(), PageError> {
        let Some(target) = self.popup.as_ref().map(|watch| watch.target.clone()) else {
            return Ok(());
        };
        let mut first = self.resume_opener_impl().err();
        self.popup = None;
        if let Some(target) = target {
            if let Some(context) = self.context_mut()
                && let Some(at) = context
                    .parked
                    .iter()
                    .position(|page| page.target_id() == target)
            {
                context.parked.remove(at);
            }
            if let Err(error) = self.driver.close_target_id(&target) {
                first.get_or_insert(PageError::Backend(error));
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Every popup no block wrapped, closed and reported once. A popup
    /// the armed block's opener created before the bind is the block's
    /// candidate, never a stray.
    pub(crate) fn drain_stray_popups(&mut self) -> Vec<GuardEvent> {
        let Some(log) = self.popup_log.as_mut() else {
            return Vec::new();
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
            log.pending.push((target.to_owned(), opener.to_owned()));
        }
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
            if candidate.as_deref() == Some(opener.as_str()) {
                log.pending.push((target, opener));
                continue;
            }
            strays.push(target);
        }
        let mut events = Vec::new();
        for target in strays {
            let url = self.target_url(&target);
            let closed = self.driver.close_target_id(&target).is_ok();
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
