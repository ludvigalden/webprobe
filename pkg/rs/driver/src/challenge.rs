//! The page side of the challenge pass: what the driver's page shows
//! and takes. The decisions are the solver crate's (`Solver::pass`);
//! this module is its [`Site`] over CDP, and the automation marker the
//! port from fetchx brought.

use std::time::Duration;

use serde_json::{Value as Json, json};
use webprobe_kdl::types::LoadState;
use webprobe_lease::Class;
use webprobe_solver::{Found, Kind, Site, Solution, Task};

use crate::context::CookieWrite;
use crate::page::{CdpPage, PageError, left_behind};

/// Ported from fetchx (its `cdp/stealth.go`): `navigator.webdriver`
/// answers `undefined` on every document, before any page script runs;
/// the launch reads `true` without it (drive case
/// solver-webdriver-marker). The launch switch that goes with it is in
/// `backend::chromium`.
pub(crate) const WEBDRIVER_PATCH: &str =
    "Object.defineProperty(navigator, 'webdriver', {get: () => undefined})";

/// The page probe: a JSON text, `null` when no challenge is shown (the
/// page read takes a string, never a bare null), else what it found: the
/// A challenge page, or a shown, unanswered widget.
const PROBE: &str = r#"(function () {
  var d = document;
  if (!d || !d.body) return "null";
  // A form's controls may stand for its own properties.
  var kind = function (e) { return Reflect.get(Node.prototype, 'nodeType', e); };
  var above = function (e) { return Reflect.get(Node.prototype, 'parentElement', e); };
  var get = function (e, name) { return Element.prototype.getAttribute.call(e, name); };
  function shown(el) {
    if (!el) return false;
    var r = Element.prototype.getBoundingClientRect.call(el);
    if (r.width < 1 || r.height < 1) return false;
    for (var e = el; e && kind(e) === 1; e = above(e)) {
      var s = window.getComputedStyle(e);
      if (s.display === 'none' || s.visibility === 'hidden' || s.opacity === '0') return false;
    }
    return true;
  }
  function widget(selector, kind) {
    var all = d.querySelectorAll(selector);
    for (var i = 0; i < all.length; i++) {
      var c = all[i];
      var f = Element.prototype.querySelectorAll.call(c, 'iframe');
      var visible = shown(c);
      for (var j = 0; j < f.length && !visible; j++) visible = shown(f[j]);
      if (!visible) continue;
      var answered = Element.prototype.querySelectorAll.call(c, '[name$="-response"]');
      var done = false;
      for (var k = 0; k < answered.length; k++) { if (answered[k].value) done = true; }
      if (!done) return { kind: kind, sitekey: get(c, 'data-sitekey') || '' };
    }
    return null;
  }
  var title = (d.title || '').toLowerCase();
  var asking = /just a moment|attention required|verifying you are human|unusual traffic|needs to review the security/.test(title);
  var page = d.querySelector(
    '#challenge-running, .cf-challenge-running, #cf-chl-widget, [data-cf-challenge], ' +
    'form[action*="/cdn-cgi/challenge-platform"]');
  if (page || (asking && d.querySelector('iframe[src*="challenges.cloudflare.com"]'))) {
    return JSON.stringify({ kind: 'page' });
  }
  var w = widget('.cf-turnstile', 'turnstile');
  if (!w) w = widget('.g-recaptcha', 'g-widget');
  if (!w) w = widget('.h-captcha', 'h-widget');
  // Always a string: the page read takes a string answer.
  return w ? JSON.stringify(w) : "null";
})()"#;

/// Hand a widget's token to the page: every response field of the
/// widget takes it, and the container's `data-callback`, when it names
/// a function, is called with it. Answers how many fields took it.
fn delivery(response: &str, container: &str, token: &str) -> String {
    format!(
        "(function(){{var t={token};var n=0;\
         var f=document.querySelectorAll('[name=\"{response}\"]');\
         for(var i=0;i<f.length;i++){{f[i].value=t;n++;}}\
         var c=document.querySelector('{container}');\
         if(c){{var name=c.getAttribute('data-callback');\
         if(name&&typeof window[name]==='function'){{try{{window[name](t);}}catch(e){{}}}}}}\
         return JSON.stringify({{fields:n}});}})()",
        token = serde_json::to_string(token).unwrap_or_else(|_| "\"\"".to_owned()),
    )
}

impl CdpPage {
    /// The user agent a challenge task names: the one the context
    /// declared, when it declared one, else `None` and the service uses
    /// its own.
    fn challenge_agent(&self) -> Option<String> {
        self.context()
            .and_then(|context| context.policy.identity.as_ref())
            .and_then(|identity| identity.user_agent.clone())
    }

    /// Find a challenge on the page just loaded and pass it, within
    /// `left`. Nothing runs here unless the tool set a solver: without
    /// one the page is left as it is, and the engines and the light
    /// class have no pass at all.
    pub(crate) fn pass_challenge(&mut self, left: Duration) -> Result<(), PageError> {
        if self.solver.is_none() || self.driver.class() != Class::Full {
            return Ok(());
        }
        // The page is the pass's site, so the solver stands apart from
        // it for the pass and returns to the page afterwards.
        let mut solver = self.solver.take().expect("a solver stands");
        let passed = solver.pass(self, left);
        self.solver = Some(solver);
        passed
    }
}

impl Site for CdpPage {
    type Error = PageError;

    fn probe(&mut self) -> Result<Option<Found>, PageError> {
        let read = match self.read_json(PROBE) {
            // A page that goes on replacing itself holds nobody up.
            Err(error) if left_behind(&error) => return Ok(None),
            read => read?,
        };
        if read.is_null() {
            return Ok(None);
        }
        let kind = read
            .get("kind")
            .and_then(Json::as_str)
            .and_then(Kind::from_spelling)
            .ok_or_else(|| {
                PageError::Backend(crate::Error::Protocol(
                    "the challenge probe named no known kind".to_owned(),
                ))
            })?;
        Ok(Some(Found::new(
            self.text("location.href")?,
            kind,
            read.get("sitekey")
                .and_then(Json::as_str)
                .unwrap_or_default(),
        )))
    }

    fn challenge_task(&mut self, found: &Found, proxy: &str) -> Result<Task, PageError> {
        Ok(Task::Page {
            website_url: found.url.clone(),
            proxy: proxy.to_owned(),
            user_agent: self.challenge_agent(),
        })
    }

    fn apply(&mut self, task: &Task, solution: &Solution) -> Result<String, PageError> {
        if let Task::Page { website_url, .. } = task {
            for (name, value) in &solution.cookies {
                self.write_cookie_impl(&CookieWrite {
                    name: name.clone(),
                    value: value.clone(),
                    url: Some(website_url.clone()),
                    ..CookieWrite::default()
                })?;
            }
            // The clearance is bound to the agent the solve was made
            // with: a context that declared none takes it.
            if let Some(agent) = solution.user_agent.as_deref()
                && self.challenge_agent().is_none()
            {
                self.page_mut()?
                    .call(
                        "Emulation.setUserAgentOverride",
                        json!({ "userAgent": agent }),
                    )
                    .map_err(crate::context::backend)?;
            }
            return Ok(String::new());
        }
        let (response, container) = match task.kind() {
            Kind::Turnstile => ("cf-turnstile-response", ".cf-turnstile"),
            _ => ("g-recaptcha-response", ".g-recaptcha"),
        };
        let fields = self
            .page_json(&delivery(response, container, &solution.token))?
            .get("fields")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        Ok(if fields == 0 {
            "; the page holds no response field for the token".to_owned()
        } else {
            String::new()
        })
    }

    fn reload(&mut self) -> Result<(), PageError> {
        let page = self.page_mut()?.clone();
        let loads = page.subscribe("Page.loadEventFired");
        page.call("Page.reload", json!({})).map_err(|error| {
            crate::page::deadline(
                error,
                "the reload after a solve",
                crate::session::CALL_TIMEOUT,
            )
        })?;
        self.frames.clear();
        self.inspector_sheet = None;
        crate::page::await_load(
            self.driver.transport(),
            &loads,
            LoadState::Load,
            crate::session::CALL_TIMEOUT,
            "the reload after a solve",
        )
    }
}
