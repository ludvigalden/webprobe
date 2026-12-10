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
use crate::page::{CdpPage, PageError};

/// Ported from fetchx, the Rig repository's fetch tool (its browser
/// transport's `cdp/stealth.go`): `navigator.webdriver` answers
/// `undefined` on every document, before any script of the page runs.
/// A bot check reads it first, and webprobe's launch answers `true`
/// without this (the drive suite's solver-webdriver-marker case reads
/// both). The launch switch that goes with it
/// (`--disable-blink-features=AutomationControlled`) is in
/// `backend::chromium`. fetchx's canvas noise is not ported: it keeps
/// that off by default, as a partial measure that can itself be detected.
pub(crate) const WEBDRIVER_PATCH: &str =
    "Object.defineProperty(navigator, 'webdriver', {get: () => undefined})";

/// The page probe. It answers `null`, or the challenge it found: the
/// Cloudflare challenge page by its own elements or by its title beside
/// a Cloudflare frame; a Turnstile, reCAPTCHA v2 or hCaptcha widget by
/// its container, when the widget is shown and has not answered. A
/// widget that is not shown asks nobody for anything, so it is left
/// alone. Its answer is a JSON text, `null` for a page with no
/// challenge: the page read takes a string, never a bare null.
const PROBE: &str = r#"(function () {
  var d = document;
  if (!d || !d.body) return "null";
  function shown(el) {
    if (!el) return false;
    var r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    for (var e = el; e && e.nodeType === 1; e = e.parentElement) {
      var s = window.getComputedStyle(e);
      if (s.display === 'none' || s.visibility === 'hidden' || s.opacity === '0') return false;
    }
    return true;
  }
  function widget(selector, kind) {
    var all = d.querySelectorAll(selector);
    for (var i = 0; i < all.length; i++) {
      var c = all[i];
      var f = c.querySelectorAll('iframe');
      var visible = shown(c);
      for (var j = 0; j < f.length && !visible; j++) visible = shown(f[j]);
      if (!visible) continue;
      var answered = c.querySelectorAll('[name$="-response"]');
      var done = false;
      for (var k = 0; k < answered.length; k++) { if (answered[k].value) done = true; }
      if (!done) return { kind: kind, sitekey: c.getAttribute('data-sitekey') || '' };
    }
    return null;
  }
  var title = (d.title || '').toLowerCase();
  var asking = /just a moment|attention required|verifying you are human|unusual traffic|needs to review the security/.test(title);
  var page = d.querySelector(
    '#challenge-running, .cf-challenge-running, #cf-chl-widget, [data-cf-challenge], ' +
    'form[action*="/cdn-cgi/challenge-platform"]');
  if (page || (asking && d.querySelector('iframe[src*="challenges.cloudflare.com"]'))) {
    return JSON.stringify({ kind: 'cloudflare-challenge' });
  }
  var w = widget('.cf-turnstile', 'turnstile');
  if (!w) w = widget('.g-recaptcha', 'recaptcha-v2');
  if (!w) w = widget('.h-captcha', 'hcaptcha');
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
    /// declared, when it declared one, else `None` and the vendor uses
    /// its own.
    fn challenge_agent(&self) -> Option<String> {
        self.context()
            .and_then(|context| context.policy.identity.as_ref())
            .and_then(|identity| identity.user_agent.clone())
    }

    /// Find a challenge on the page just loaded and pass it, within
    /// `left`. Nothing runs here unless the tool set a solver: without
    /// one challenges are respected and the page is left as it is, and
    /// the engines and the light class have no pass at all.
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
        let read = self.evaluate_json(PROBE)?;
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
        Ok(Task::CloudflareChallenge {
            website_url: found.url.clone(),
            proxy: proxy.to_owned(),
            user_agent: self.challenge_agent(),
        })
    }

    fn apply(&mut self, task: &Task, solution: &Solution) -> Result<String, PageError> {
        if let Task::CloudflareChallenge { website_url, .. } = task {
            for (name, value) in &solution.cookies {
                self.write_cookie_impl(&CookieWrite {
                    name: name.clone(),
                    value: value.clone(),
                    url: Some(website_url.clone()),
                    ..CookieWrite::default()
                })?;
            }
            // The clearance is bound to the agent the vendor solved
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
            .evaluate_json(&delivery(response, container, &solution.token))?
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
            &loads,
            LoadState::Load,
            crate::session::CALL_TIMEOUT,
            "the reload after a solve",
        )
    }
}
