//! The engines' page surface: one [`BrowserDriver`] implementation
//! over the shared adapter primitives, gated per capability exactly as
//! the declarations record it — a `No` refuses by name, never degrades.

use std::time::{Duration, Instant};

use serde_json::Value as Json;
use webprobe_kdl::types::{FieldKind, LoadState, ScrollTo, SelectBy};
use webprobe_plan::Capability;
use webprobe_plan::ElementKind;

use crate::Error;
use crate::engine::bidi::Bidi;
use crate::engine::wk::Wk;
use crate::engine::{Arrival, EngineDriver};
use crate::launch::Teardown;
use crate::page::{
    AxeViolation, BrowserDriver, ContextPolicy, ListField, OWN, Overflow, PageError, Scroll,
    StabilityJump, TEXT_NORM, frame_expr, locator_parts, picked_list,
};

/// The wait poll's slice and the waits' own bound.
const POLL: Duration = Duration::from_millis(100);

/// Which engine's adapter the page drives.
enum Adapter {
    Firefox(Bidi),
    Webkit(Wk),
}

/// The engines' page: one current context, one current page of it,
/// named pages parked for re-entry, and the frame nesting the
/// document's `in-frame` blocks opened.
pub struct EnginePage {
    driver: EngineDriver,
    adapter: Adapter,
    context: Option<String>,
    current: Option<String>,
    current_name: Option<String>,
    parked: Vec<(String, String)>,
    frames: Vec<String>,
    viewport: Option<(u64, u64, Option<String>)>,
    /// Whether the last action did what the document says and yet not all a
    /// reader would take it for.
    doubtful: bool,
    /// What an editor holds after a `fill`, until the run has asked.
    held: Vec<String>,
    shared_profile: bool,
    /// The armed cancellation cell; untripped until a session abort
    /// source trips it. One-shot runs keep the fresh cell.
    cancel: crate::cancel::Cancel,
}

/// Set a custom element that hides a date, time, colour or range in its
/// shadow root through its own `value`: typing into that writes something
/// else. `v` of any other, which is typed into; `t` where it takes nothing.
/// What its setter throws is the page's and may spell the value.
const SET_OWN: &str = "\
     const i=e.shadowRoot&&e.shadowRoot.querySelector('input');\
     if(!(i&&/^(range|color|date|time|datetime-local|month|week)$/.test(i.type)))\
     return JSON.stringify({v:1});\
     let o=e,d;while(o&&!(d=Object.getOwnPropertyDescriptor(o,'value')))o=Object.getPrototypeOf(o);\
     if(!(d&&d.set))return JSON.stringify({t:1});\
     try{const b=e.value;e.value=VALUE;\
     if(VALUE!==''&&((!e.value&&!(e.value===0&&Number(VALUE)===0))\
     ||(e.value===b&&Number(VALUE)!==b\
     &&String(b).toLowerCase()!==VALUE.toLowerCase())))return JSON.stringify({t:1});\
     e.dispatchEvent(new Event('input',{bubbles:true}));\
     e.dispatchEvent(new Event('change',{bubbles:true}));}\
     catch(_e){return JSON.stringify({t:1});}\
     return JSON.stringify({s:1});";

/// What the typed field holds; `n` where nothing came to it.
const TYPED: &str = "\
     const h=e.value===undefined?e.textContent:e.value,\
     N=s=>String(s).toLowerCase().replace(/[\\s()]/g,'')\
     .replace(/(?<=[\\p{L}\\p{N}])[-\\/](?=[\\p{L}\\p{N}])/gu,'');\
     if(VALUE!==''&&!window.__webprobeTyped&&h===window.__webprobeHeld&&h!==VALUE\
     &&N(h)!==N(VALUE))\
     return JSON.stringify({n:1});return JSON.stringify({v:e.value});";

/// Focus the field and select what it holds; `gone` when the page put
/// another in its place as it did.
const SELECTED: &str = "e.focus();\
     if(!P(e,'isConnected'))return JSON.stringify({gone:1});\
     e.select&&e.select();\
     window.__webprobeTyped=0;e.addEventListener('input',()=>{window.__webprobeTyped=1},true);\
     window.__webprobeHeld=e.value===undefined?e.textContent:e.value;return JSON.stringify({v:1});";

/// How long an action is followed into the page it opens. A read that
/// comes while the page is still on its way waits on.
const OPENING: Duration = Duration::from_secs(5);

fn unloaded(why: &str) -> String {
    format!("the page it opened did not load: {why}")
}

/// Set a field that takes no typed text with the input's own setter,
/// and answer what it then holds (`s`) beside what a copy makes of the
/// value (`w`); `v` of any other field, which is typed into.
const SET_UNTYPED: &str = "\
     if(!(e.tagName==='INPUT'&&/^(range|color|date|time|datetime-local|month|week)$/.test(e.type)))\
     return JSON.stringify({v:1});\
     const c=e.cloneNode(true);c.value=VALUE;\
     Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,VALUE);\
     const held=e.value;\
     e.dispatchEvent(new Event('input',{bubbles:true}));\
     e.dispatchEvent(new Event('change',{bubbles:true}));\
     return JSON.stringify({s:held,w:c.value});";

impl EnginePage {
    /// The page over a proved engine driver.
    pub fn new(driver: EngineDriver) -> Self {
        let adapter = match driver.engine() {
            crate::engine::Engine::Firefox => Adapter::Firefox(Bidi::new(&driver.transport)),
            crate::engine::Engine::Webkit => Adapter::Webkit(Wk::new(&driver.transport)),
        };
        Self {
            driver,
            adapter,
            context: None,
            current: None,
            current_name: None,
            parked: Vec::new(),
            frames: Vec::new(),
            viewport: None,
            doubtful: false,
            held: Vec::new(),
            shared_profile: false,
            cancel: crate::cancel::Cancel::new(),
        }
    }

    /// Hand the engine back for the whole teardown.
    pub fn into_driver(self) -> EngineDriver {
        self.driver
    }

    /// The teardown, for the run's close path.
    pub fn close(self) -> Teardown {
        self.into_driver().close()
    }

    fn declaration(&self) -> webprobe_plan::Declaration {
        self.driver
            .identity()
            .declaration(webprobe_lease::Class::Full)
    }

    fn gate(&self, capability: Capability) -> Result<(), PageError> {
        use webprobe_plan::Support::*;
        match self.declaration().support(capability) {
            Yes => Ok(()),
            _ => Err(PageError::CapabilityRefused(capability.spelling())),
        }
    }

    fn page(&self) -> Result<&str, PageError> {
        self.current
            .as_deref()
            .ok_or_else(|| PageError::Backend(Error::Protocol("the page was never opened".into())))
    }

    /// The document the current `in-frame` nesting resolves against.
    fn doc_expr(&self) -> String {
        match self.frames.last() {
            Some(inner) => inner.clone(),
            None => "document".to_owned(),
        }
    }

    /// One adapter evaluate whose body answers a JSON string; decoded.
    fn evaluate_json(&mut self, script: &str) -> Result<Json, PageError> {
        let text = self.evaluate_text(script)?;
        crate::transport::parse_json(&text)
            .map_err(|error| PageError::Backend(Error::Protocol(format!("the page read: {error}"))))
    }

    fn evaluate_text(&mut self, script: &str) -> Result<String, PageError> {
        let page = self.page()?.to_owned();
        let outcome = match &mut self.adapter {
            Adapter::Firefox(bidi) => bidi.evaluate(&self.driver.transport, &page, script),
            Adapter::Webkit(wk) => wk.evaluate(&self.driver.transport, &page, script),
        };
        outcome.map_err(|error| match error {
            Error::Threw(why) => self.threw(&why),
            other => PageError::Backend(other),
        })
    }

    /// What a read threw, said as chromium's is: a selector the engine
    /// refused, or what a script of the page threw.
    fn threw(&self, why: &str) -> PageError {
        // Told apart as the engine said it: a secret may hold its words.
        let raw = why.lines().next().unwrap_or_default();
        let refused = raw.starts_with("SyntaxError: ")
            && (raw.contains("is not a valid selector")
                || raw.contains("did not match the expected pattern"));
        let why = self.driver.transport.redacted(why);
        let why = why.lines().next().unwrap_or_default();
        if refused {
            let why = why.strip_prefix("SyntaxError: ").unwrap_or(why);
            PageError::Backend(Error::Selector(why.to_owned()))
        } else {
            PageError::PageThrew(why.to_owned())
        }
    }

    /// A script that binds `e` to the one element a css=/testid=
    /// locator matches and runs `body`, which returns a JSON string;
    /// zero and ambiguous matches answer the markers the read path
    /// uses — the same convention the CDP page's script uses.
    fn act_on(&self, target: &str, body: &str) -> Result<String, PageError> {
        let (_, selector, ordinal) = locator_parts(target)?;
        let at = ordinal.unwrap_or(1);
        Ok(format!(
            "(function(){{const D={doc};const l=D.querySelectorAll({selector});const n=l.length;\
             if(n===0)return JSON.stringify({{z:1,n:n}});\
             if({ambiguous}&&n>1)return JSON.stringify({{a:1,n:n}});\
             if(n<{at})return JSON.stringify({{z:1,n:n}});\
             const e=l[{index}];{OWN}{body}}})()",
            doc = self.doc_expr(),
            ambiguous = ordinal.is_none(),
            index = at - 1,
        ))
    }

    /// Resolve the markers a floor script answered, or pass the read
    /// through.
    fn resolved(&self, locator: &str, read: &Json) -> Result<(), PageError> {
        if read.get("z").is_some() {
            return Err(PageError::LocatorZero(locator.to_owned()));
        }
        if read.get("a").is_some() {
            return Err(PageError::LocatorAmbiguous(
                locator.to_owned(),
                read.get("n").and_then(Json::as_u64).unwrap_or_default() as usize,
            ));
        }
        Ok(())
    }

    /// One evaluate over the single match a locator names.
    fn act_eval(&mut self, target: &str, body: &str) -> Result<Json, PageError> {
        let script = self.act_on(target, body)?;
        self.evaluate_json(&script)
    }

    /// `act_eval` with the zero, ambiguous and out-of-range markers
    /// turned into their errors: an action must never report done over
    /// an element it never reached.
    fn act_checked(&mut self, target: &str, body: &str) -> Result<Json, PageError> {
        let read = self.act_eval(target, body)?;
        self.resolved(target, &read)?;
        Ok(read)
    }

    /// The one element's centre, viewport pixels, scrolled into view
    /// first so the click's coordinates cannot clamp away.
    fn center(&mut self, target: &str) -> Result<(i64, i64), PageError> {
        let place = crate::page::FRAME_PLACE;
        let middle = "if(e.scrollIntoViewIfNeeded)e.scrollIntoViewIfNeeded(true);\
             else e.scrollIntoView({block:'center'});\
             if(!e.getClientRects().length)return JSON.stringify({b:0});\
             const r=e.getBoundingClientRect();let x=r.x+r.width/2,y=r.y+r.height/2;\
             for(let w=e.ownerDocument.defaultView;w!==window&&w.frameElement;w=w.parent){\
             const t=through(w.frameElement);if(t.odd)return JSON.stringify({q:1});\
             [x,y]=t.at(x,y);}return JSON.stringify({x:x,y:y});";
        self.act_eval(target, &format!("{{{place}{middle}}}"))
            .and_then(|read| {
                self.resolved(target, &read)?;
                crate::page::laid_out(target, &read)?;
                crate::page::placed(&read)?;
                let x = read.get("x").and_then(Json::as_f64).unwrap_or_default();
                let y = read.get("y").and_then(Json::as_f64).unwrap_or_default();
                Ok((x.round() as i64, y.round() as i64))
            })
    }

    fn arrival(&mut self) -> Arrival {
        let Ok(page) = self.page().map(str::to_owned) else {
            return Arrival::Stands;
        };
        match &mut self.adapter {
            Adapter::Firefox(bidi) => bidi.arrival(&self.driver.transport, &page),
            Adapter::Webkit(wk) => wk.arrival(&self.driver.transport, &page),
        }
    }

    /// The arrival once it is no longer on its way, or after `bound`.
    fn arrived(&mut self, bound: Duration) -> Result<Arrival, PageError> {
        let waited = Instant::now();
        loop {
            let now = self.arrival();
            if !matches!(now, Arrival::Coming) || waited.elapsed() >= bound {
                return Ok(now);
            }
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            std::thread::sleep(POLL);
        }
    }

    /// An action whose page could not be loaded fails.
    fn opened(&mut self) -> Result<(), PageError> {
        // Firefox starts a link's navigation on a later turn than the
        // input's: one turn of the page's own loop lets it begin. A page
        // already gone answers nothing, which says as much.
        if matches!(self.adapter, Adapter::Firefox(_))
            && let Ok(page) = self.page().map(str::to_owned)
        {
            Bidi::turn(&self.driver.transport, &page);
        }
        match self.arrived(OPENING)? {
            Arrival::Failed(why) => Err(PageError::NavigationFailed(unloaded(&why))),
            _ => Ok(()),
        }
    }

    /// Bring the pointer to a point, and press nothing.
    fn come(&mut self, x: i64, y: i64) -> Result<(), PageError> {
        let page = self.page()?.to_owned();
        let outcome = match &mut self.adapter {
            Adapter::Firefox(bidi) => bidi.come(&self.driver.transport, &page, x, y),
            Adapter::Webkit(wk) => wk.mouse(&self.driver.transport, &page, "move", x, y),
        };
        outcome.map_err(PageError::Backend)
    }

    fn click_at(&mut self, x: i64, y: i64) -> Result<(), PageError> {
        let page = self.page()?.to_owned();
        let outcome = match &mut self.adapter {
            Adapter::Firefox(bidi) => bidi.click_at(&self.driver.transport, &page, x, y),
            Adapter::Webkit(wk) => wk.click_at(&self.driver.transport, &page, x, y),
        };
        outcome.map_err(PageError::Backend)
    }

    fn key_raw(&mut self, key: &str) -> Result<(), PageError> {
        let page = self.page()?.to_owned();
        let outcome = match &mut self.adapter {
            Adapter::Firefox(bidi) => bidi.key(&self.driver.transport, &page, key),
            Adapter::Webkit(wk) => wk.key(&self.driver.transport, &page, key),
        };
        outcome.map_err(PageError::Backend)
    }

    fn fill_editable(&mut self, target: &str, value: &str) -> Result<String, PageError> {
        let said = crate::editable::fill(self, target, value)?;
        self.doubtful = said.is_some();
        Ok(crate::page::filled(target, said))
    }

    fn insert_text(&mut self, text: &str) -> Result<(), PageError> {
        let page = self.page()?.to_owned();
        let outcome = match &mut self.adapter {
            Adapter::Firefox(bidi) => bidi.insert_text(&self.driver.transport, &page, text),
            Adapter::Webkit(wk) => wk.insert_text(&self.driver.transport, &page, text),
        };
        outcome.map_err(PageError::Backend)
    }

    /// The one goto contract, as the classes keep it: a document answered
    /// with an error status, or broken off, is no landing. What asked no
    /// server for a document (a fragment, a page the browser kept) has
    /// nothing to judge.
    fn fail_on_landed_status(&mut self) -> Result<(), PageError> {
        let page = self.page()?.to_owned();
        let landed = match &mut self.adapter {
            Adapter::Firefox(bidi) => bidi.landed(&page).map(Ok),
            Adapter::Webkit(wk) => wk
                .landed_whole(&self.driver.transport, &page)
                .map_err(PageError::Backend)?,
        };
        match landed {
            // A page kept from before and still good, as a reload finds it.
            Some(Ok(304)) => Ok(()),
            Some(Ok(status)) => crate::page::holds_page(status),
            Some(Err(why)) => Err(PageError::NavigationFailed(why)),
            None => Ok(()),
        }
    }

    fn wait_ready(&mut self, until: LoadState, timeout: Duration) -> Result<(), PageError> {
        let wanted = match until {
            LoadState::Commit => return Ok(()),
            LoadState::Domcontentloaded => ["interactive", "complete"],
            LoadState::Load => ["complete", "complete"],
        };
        let waited = Instant::now();
        loop {
            let state = self.evaluate_text("document.readyState")?;
            if wanted.contains(&state.as_str()) {
                return Ok(());
            }
            if waited.elapsed() >= timeout {
                return Err(PageError::TimedOut(
                    format!("a load state past {state:?}"),
                    timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(POLL);
        }
    }

    /// The current page's viewport, through the adapter's channel; the
    /// goto path re-applies it after every navigation, the way the
    /// context's own viewport rides every page it opens.
    fn apply_viewport(&mut self, width: u64, height: u64) -> Result<(), PageError> {
        let page = self.page()?.to_owned();
        let outcome = match &mut self.adapter {
            Adapter::Firefox(bidi) => {
                bidi.set_viewport(&self.driver.transport, &page, width, height)
            }
            Adapter::Webkit(wk) => wk.set_viewport(&self.driver.transport, &page, width, height),
        };
        outcome.map_err(PageError::Backend)
    }
}

impl crate::editable::Editor for EnginePage {
    fn over(&mut self, target: &str, body: &str) -> Result<Json, PageError> {
        self.act_checked(target, body)
    }

    fn ask(&mut self, script: &str) -> Result<Json, PageError> {
        self.evaluate_json(script)
    }

    fn put(&mut self, text: &str) -> Result<(), PageError> {
        self.insert_text(text)
    }

    fn new_line(&mut self) -> Result<(), PageError> {
        let page = self.page()?.to_owned();
        match &mut self.adapter {
            Adapter::Firefox(bidi) => bidi
                .new_line(&self.driver.transport, &page)
                .map_err(PageError::Backend),
            Adapter::Webkit(_) => self.insert_text("\n"),
        }
    }

    fn puts_lines(&self) -> bool {
        // Firefox's protocol types keys, one a character.
        matches!(self.adapter, Adapter::Webkit(_))
    }

    fn holds(&mut self, text: String) {
        self.held.push(text);
    }

    fn erase(&mut self) -> Result<(), PageError> {
        self.key_raw("\u{E017}")
    }
}

/// The keys the engines press: the document's spellings mapped to the
/// WebDriver raw-key characters both adapters dispatch. Modifiers and
/// unknown names refuse — no chord is synthesized on an engine.
fn raw_key(spelling: &str) -> Result<String, PageError> {
    let raw = match spelling {
        "Enter" | "enter" => "\u{E006}",
        "Tab" | "tab" => "\u{E004}",
        "Escape" | "esc" => "\u{E00C}",
        "Backspace" | "backspace" => "\u{E003}",
        "Delete" | "delete" => "\u{E017}",
        "ArrowUp" | "up" => "\u{E013}",
        "ArrowDown" | "down" => "\u{E015}",
        "ArrowLeft" | "left" => "\u{E012}",
        "ArrowRight" | "right" => "\u{E014}",
        "PageUp" => "\u{E00E}",
        "PageDown" => "\u{E00F}",
        "End" => "\u{E010}",
        "Home" => "\u{E011}",
        "Space" => " ",
        other => return Ok(other.to_owned()),
    };
    Ok(raw.to_owned())
}

impl BrowserDriver for EnginePage {
    fn arm_redaction(&mut self, redact: crate::transport::Redact) {
        self.driver.transport.redact_with(redact);
    }

    fn arm_cancel(&mut self, cancel: crate::cancel::Cancel) {
        self.driver.transport.cancel_with(cancel.clone());
        self.cancel = cancel;
    }

    fn open_context(&mut self, _name: Option<&str>) -> Result<(), PageError> {
        if self.context.is_some() {
            return Ok(());
        }
        let outcome = match &mut self.adapter {
            Adapter::Firefox(bidi) => bidi.new_context(&self.driver.transport),
            Adapter::Webkit(wk) => wk.new_context(&self.driver.transport),
        };
        self.context = Some(outcome.map_err(PageError::Backend)?);
        Ok(())
    }

    fn open_named_context(&mut self, name: Option<&str>) -> Result<bool, PageError> {
        // The engines declare no multi-browser-context capability, so a
        // named context never reaches here vetted; refusing by name is
        // the fail-closed answer if one ever does.
        if name.is_some() {
            return Err(PageError::CapabilityRefused("multi-browser-context"));
        }
        if self.context.is_some() {
            return Ok(true);
        }
        self.open_context(None)?;
        Ok(false)
    }

    fn enter_default_context(&mut self) {
        // One context is all an engine holds; the default is it.
    }

    fn enable_sticky_default_page(&mut self) {
        // Sessions run on the two classes only (chromium, lightpanda);
        // an engine page is a one-shot run's, which closes.
    }

    fn close_context(&mut self) -> Result<(), PageError> {
        self.parked.clear();
        self.current = None;
        self.current_name = None;
        self.frames.clear();
        if let Some(context) = self.context.take() {
            let outcome = match &mut self.adapter {
                Adapter::Firefox(bidi) => bidi.remove_context(&self.driver.transport, &context),
                Adapter::Webkit(wk) => wk.remove_context(&self.driver.transport, &context),
            };
            outcome.map_err(PageError::Backend)?;
        }
        Ok(())
    }

    fn enable_shared_profile(&mut self) {
        self.shared_profile = true;
    }

    fn set_context_policy(&mut self, _policy: ContextPolicy) {
        // The engines declare neither cert-ignore nor service-worker
        // control, so a policy that asked for either never vetted.
    }

    fn set_proxy_credentials(&mut self, _credentials: crate::page::ProxyCredentials) {
        // The engines declare no proxy, so a document that carried a
        // credential never vetted.
    }

    fn set_host_guard(&mut self, _guard: Option<std::sync::Arc<crate::hostguard::HostGuard>>) {
        // The engines declare no request routing, so a document that
        // declared `allow-hosts` never vetted.
    }

    fn host_guard(&self) -> Option<std::sync::Arc<crate::hostguard::HostGuard>> {
        None
    }

    fn take_host_refusals(&mut self) -> (Vec<crate::hostguard::HostRefusal>, usize) {
        (Vec::new(), 0)
    }

    fn set_challenge_solver(&mut self, _solver: crate::SolverLaunch) {
        // The engines declare no challenge handling: a challenge on a
        // page of theirs is left as it is, and the solver is not kept.
    }

    fn take_solver_log(&mut self) -> Vec<String> {
        Vec::new()
    }

    fn context_live(&self) -> bool {
        self.context.is_some() || self.current.is_some() || !self.parked.is_empty()
    }

    fn open_page(&mut self) -> Result<(), PageError> {
        if self.current.is_none() {
            self.open_named_page(None)?;
        }
        Ok(())
    }

    fn open_named_page(&mut self, name: Option<&str>) -> Result<bool, PageError> {
        // A named page stays current past its block, until another opens.
        if name.is_some() && self.current.is_some() && self.current_name.as_deref() == name {
            return Ok(true);
        }
        if let (Some(page), Some(held)) = (self.current.take(), self.current_name.take()) {
            self.parked.push((held, page));
        }
        if let Some(name) = name
            && let Some(found) = self.parked.iter().position(|(held, _)| held == name)
        {
            let (_, page) = self.parked.remove(found);
            self.current = Some(page);
            self.current_name = Some(name.to_owned());
            self.frames.clear();
            return Ok(true);
        }
        self.open_context(None)?;
        let context = self.context.clone().unwrap_or_default();
        let outcome = match &mut self.adapter {
            Adapter::Firefox(bidi) => bidi.new_page(&self.driver.transport, &context),
            Adapter::Webkit(wk) => wk.new_page(&self.driver.transport, &context),
        };
        let page = outcome.map_err(PageError::Backend)?;
        let reentered = false;
        self.current = Some(page);
        self.current_name = name.map(str::to_owned);
        self.frames.clear();
        Ok(reentered)
    }

    fn close_page(&mut self) -> Result<(), PageError> {
        // A named page stays live for re-entry; its context closes it.
        if self.current_name.is_some() {
            return Ok(());
        }
        self.frames.clear();
        if let Some(page) = self.current.take() {
            let outcome = match &mut self.adapter {
                Adapter::Firefox(bidi) => bidi.close_page(&self.driver.transport, &page),
                Adapter::Webkit(wk) => wk.close_page(&self.driver.transport, &page),
            };
            outcome.map_err(PageError::Backend)?;
        }
        Ok(())
    }

    fn close_named_page(&mut self, name: &str) -> Result<(), PageError> {
        if let Some(found) = self.parked.iter().position(|(held, _)| held == name) {
            let (_, page) = self.parked.remove(found);
            let outcome = match &mut self.adapter {
                Adapter::Firefox(bidi) => bidi.close_page(&self.driver.transport, &page),
                Adapter::Webkit(wk) => wk.close_page(&self.driver.transport, &page),
            };
            outcome.map_err(PageError::Backend)?;
        }
        Ok(())
    }

    fn park_current(&mut self) {
        if let (Some(page), Some(name)) = (self.current.take(), self.current_name.take()) {
            self.parked.retain(|(held, _)| held != &name);
            self.parked.push((name, page));
        }
        self.frames.clear();
    }

    fn goto(&mut self, url: &str, until: LoadState, timeout: Duration) -> Result<(), PageError> {
        self.gate(Capability::Dom)?;
        let page = self.page()?.to_owned();
        let started = Instant::now();
        let outcome = match &mut self.adapter {
            Adapter::Firefox(bidi) => {
                bidi.navigate(&self.driver.transport, &page, url, until, timeout)
            }
            Adapter::Webkit(wk) => wk.navigate(&self.driver.transport, &page, url, until, timeout),
        };
        outcome.map_err(|error| match error {
            Error::Protocol(why) => PageError::NavigationFailed(why),
            Error::Threw(why) => self.threw(&why),
            other => crate::page::deadline(other, "the navigation", timeout),
        })?;
        self.frames.clear();
        // Firefox's navigation answers its wait parameter; webkit's
        // poll lives in the adapter — a commit-only navigation still
        // owes the caller the document's own readiness here.
        if matches!(self.adapter, Adapter::Firefox(_)) && until != LoadState::Commit {
            self.wait_ready(until, timeout.saturating_sub(started.elapsed()))?;
        }
        if until != LoadState::Commit {
            self.fail_on_landed_status()?;
        }
        if let Some((width, height, None)) = self.viewport {
            self.apply_viewport(width, height)?;
        }
        Ok(())
    }

    fn history(
        &mut self,
        which: webprobe_plan::History,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), PageError> {
        self.gate(Capability::Dom)?;
        let page = self.page()?.to_owned();
        let started = Instant::now();
        let outcome = match (&mut self.adapter, which) {
            (Adapter::Firefox(bidi), webprobe_plan::History::Back) => {
                bidi.history(&self.driver.transport, &page, -1, timeout)
            }
            (Adapter::Firefox(bidi), webprobe_plan::History::Forward) => {
                bidi.history(&self.driver.transport, &page, 1, timeout)
            }
            (Adapter::Firefox(bidi), webprobe_plan::History::Reload) => {
                bidi.reload(&self.driver.transport, &page, timeout)
            }
            (Adapter::Webkit(wk), webprobe_plan::History::Back) => {
                wk.history(&self.driver.transport, &page, true, timeout)
            }
            (Adapter::Webkit(wk), webprobe_plan::History::Forward) => {
                wk.history(&self.driver.transport, &page, false, timeout)
            }
            (Adapter::Webkit(wk), webprobe_plan::History::Reload) => {
                wk.reload(&self.driver.transport, &page, timeout)
            }
        };
        outcome.map_err(|error| match error {
            Error::Protocol(why) => PageError::NavigationFailed(why),
            Error::Threw(why) => self.threw(&why),
            other => crate::page::deadline(other, "the navigation", timeout),
        })?;
        self.frames.clear();
        self.wait_ready(until, timeout.saturating_sub(started.elapsed()))?;
        if until == LoadState::Commit {
            return Ok(());
        }
        self.fail_on_landed_status()
    }

    fn wait_load(&mut self, state: LoadState, timeout: Duration) -> Result<(), PageError> {
        self.gate(Capability::Dom)?;
        self.wait_ready(state, timeout)
    }

    fn await_arrival(&mut self, timeout: Duration) -> Result<(), PageError> {
        // One still coming after a step's whole bound is not waited for
        // again: the document that stands is what there is to read.
        if matches!(self.arrived(timeout)?, Arrival::Coming)
            && let Ok(page) = self.page().map(str::to_owned)
        {
            match &mut self.adapter {
                Adapter::Firefox(bidi) => bidi.forget(&page),
                Adapter::Webkit(wk) => wk.forget(&page),
            }
        }
        Ok(())
    }

    fn error_page(&mut self) -> Result<Option<String>, PageError> {
        Ok(match self.arrival() {
            Arrival::Failed(why) => Some(unloaded(&why)),
            _ => None,
        })
    }

    fn page_url(&mut self) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        self.evaluate_text("location.href")
    }

    fn page_title(&mut self) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        self.evaluate_text("document.title")
    }

    fn count(&mut self, locator: &str) -> Result<u64, PageError> {
        self.gate(Capability::Dom)?;
        let (_, selector, ordinal) = locator_parts(locator)?;
        let list = format!("{}.querySelectorAll({selector})", self.doc_expr());
        let script = format!(
            "(function(){{return JSON.stringify({{n:{list}.length}});}})()",
            list = picked_list(&list, ordinal),
        );
        let read = self.evaluate_json(&script)?;
        Ok(read.get("n").and_then(Json::as_u64).unwrap_or_default())
    }

    fn read_element(&mut self, locator: &str, kind: ElementKind) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        let body = match kind {
            ElementKind::Text => format!("return JSON.stringify({{v:{TEXT_NORM}(e)}});"),
            ElementKind::Value => {
                "return JSON.stringify({v:(e.value===undefined?null:e.value)});".to_owned()
            }
            // A decoded image size is paint; the engines declare none.
            ElementKind::Natural => {
                return Err(PageError::CapabilityRefused(Capability::Paint.spelling()));
            }
        };
        let read = self.act_eval(locator, &body)?;
        self.resolved(locator, &read)?;
        match read.get("v") {
            Some(Json::String(text)) => Ok(text.clone()),
            Some(Json::Null) | None => Ok(String::new()),
            Some(other) => Ok(other.to_string()),
        }
    }

    fn read_html(
        &mut self,
        locator: Option<&str>,
        options: crate::page::HtmlOptions,
    ) -> Result<Vec<String>, PageError> {
        self.gate(Capability::Dom)?;
        if options.shadow {
            return Err(PageError::CapabilityRefused(
                Capability::ShadowSerialize.spelling(),
            ));
        }
        let inner = options.inner;
        let part = if inner { "e.innerHTML" } else { "e.outerHTML" };
        let Some(locator) = locator else {
            let script = format!(
                "(function(){{const D={doc};\
                 const dt=D.doctype?new XMLSerializer().serializeToString(D.doctype):'';\
                 return JSON.stringify({{v:dt+D.documentElement.outerHTML}});}})()",
                doc = self.doc_expr(),
            );
            let read = self.evaluate_json(&script)?;
            return Ok(vec![
                read.get("v")
                    .and_then(Json::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            ]);
        };
        if !options.all {
            let body = format!("return JSON.stringify({{v:{part}}});");
            let read = self.act_eval(locator, &body)?;
            self.resolved(locator, &read)?;
            return Ok(vec![
                read.get("v")
                    .and_then(Json::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            ]);
        }
        let (_, selector, ordinal) = locator_parts(locator)?;
        let pick = match ordinal {
            Some(at) => format!("const m=l[{}];const list=m?[m]:[];", at - 1),
            None => "const list=Array.from(l);".to_owned(),
        };
        let script = format!(
            "(function(){{const D={doc};const l=D.querySelectorAll({selector});{pick}\
             return JSON.stringify({{v:list.map((e)=>{part})}});}})()",
            doc = self.doc_expr(),
        );
        let read = self.evaluate_json(&script)?;
        Ok(read
            .get("v")
            .and_then(Json::as_array)
            .map(|list| {
                list.iter()
                    .map(|item| item.as_str().unwrap_or_default().to_owned())
                    .collect()
            })
            .unwrap_or_default())
    }

    fn arm_source(&mut self) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(
            Capability::SourceBody.spelling(),
        ))
    }

    fn read_source(&mut self) -> Result<crate::page::SourceBody, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::SourceBody.spelling(),
        ))
    }

    fn take_download_info(&mut self) -> crate::page::DownloadInfo {
        crate::page::DownloadInfo::default()
    }

    fn read_attr(&mut self, locator: &str, name: &str) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        let quoted = serde_json::to_string(name).map_err(|error| {
            PageError::Backend(Error::Protocol(format!("the attribute name: {error}")))
        })?;
        let body = format!("return JSON.stringify({{v:e.getAttribute({quoted})}});");
        let read = self.act_eval(locator, &body)?;
        self.resolved(locator, &read)?;
        Ok(read
            .get("v")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    fn read_list(
        &mut self,
        locator: &str,
        fields: &[ListField],
        limit: Option<u64>,
    ) -> Result<Vec<Vec<Option<String>>>, PageError> {
        self.gate(Capability::Dom)?;
        if fields.iter().any(|field| field.kind == FieldKind::Style) {
            return Err(PageError::CapabilityRefused(Capability::Layout.spelling()));
        }
        let (_, selector, ordinal) = locator_parts(locator)?;
        let list = format!("{}.querySelectorAll({selector})", self.doc_expr());
        // One expression answers every row: each field's extractor as
        // a function of the element, `null` an absent field.
        let mut extractors = Vec::new();
        for field in fields {
            let extractor = match field.kind {
                FieldKind::Text => format!("{TEXT_NORM}(e)"),
                FieldKind::Html => "e.innerHTML".to_owned(),
                FieldKind::Value => "(e.value===undefined?null:e.value)".to_owned(),
                FieldKind::Attr => {
                    let Some(name) = &field.attr_name else {
                        return Err(PageError::FieldAbsent(
                            "attr".to_owned(),
                            locator.to_owned(),
                        ));
                    };
                    let quoted = serde_json::to_string(name).map_err(|error| {
                        PageError::Backend(Error::Protocol(format!("the attribute: {error}")))
                    })?;
                    format!("e.getAttribute({quoted})")
                }
                FieldKind::Style => unreachable!("the style gate answered above"),
            };
            let item = match &field.of {
                Some(of) => {
                    let (_, inner, ordinal) = locator_parts(of)?;
                    format!("i.querySelectorAll({inner})[{}]", ordinal.unwrap_or(1) - 1)
                }
                None => "i".to_owned(),
            };
            extractors.push((item, extractor));
        }
        let bound = limit.unwrap_or(u64::MAX).min(10_000);
        let script = format!(
            "(function(){{const l={list};const out=[];\
             for(let i=0;i<l.length&&i<{bound};i++){{const e=l[i];const row=[];\
             {rows}\
             out.push(row);}}return JSON.stringify(out);}})()",
            list = picked_list(&list, ordinal),
            rows = extractors
                .iter()
                .map(|(item, extractor)| format!(
                    "row.push((function(i){{const e={item};return e?{extractor}:null;}})(e));"
                ))
                .collect::<Vec<_>>()
                .join(""),
        );
        let rows = self.evaluate_json(&script)?;
        let Some(rows) = rows.as_array() else {
            return Err(PageError::Backend(Error::Protocol(
                "the list read answered no array".to_owned(),
            )));
        };
        Ok(rows
            .iter()
            .map(|row| {
                row.as_array()
                    .map(|cells| {
                        cells
                            .iter()
                            .map(|cell| match cell {
                                Json::String(text) => Some(text.clone()),
                                Json::Null => None,
                                other => Some(other.to_string()),
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .collect())
    }

    fn read_style(
        &mut self,
        _target: &str,
        _props: &[String],
        _pseudo: Option<&str>,
        _all: bool,
    ) -> Result<Vec<Vec<(String, String)>>, PageError> {
        Err(PageError::CapabilityRefused(Capability::Layout.spelling()))
    }

    fn read_box(
        &mut self,
        _target: &str,
        _all: bool,
    ) -> Result<Vec<(f64, f64, f64, f64)>, PageError> {
        Err(PageError::CapabilityRefused(Capability::Layout.spelling()))
    }

    fn read_page_box(
        &mut self,
        _target: &str,
        _all: bool,
        _from_window: bool,
    ) -> Result<Vec<(f64, f64, f64, f64)>, PageError> {
        Err(PageError::CapabilityRefused(Capability::Layout.spelling()))
    }

    fn pixel_ratio(&mut self) -> f64 {
        let read = self.evaluate_json("JSON.stringify(window.devicePixelRatio)");
        read.ok().and_then(|ratio| ratio.as_f64()).unwrap_or(1.0)
    }

    fn read_overflow_x(&mut self, _within: Option<&str>) -> Result<Overflow, PageError> {
        Err(PageError::CapabilityRefused(Capability::Layout.spelling()))
    }

    fn hit_test(&mut self, _x: f64, _y: f64) -> Result<Vec<(String, String)>, PageError> {
        Err(PageError::CapabilityRefused(Capability::Layout.spelling()))
    }

    fn read_cls(&mut self, _elide: &[String]) -> Result<f64, PageError> {
        Err(PageError::CapabilityRefused(Capability::Layout.spelling()))
    }

    fn stability_arm(&mut self) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(Capability::Layout.spelling()))
    }

    fn read_stability(&mut self, _elide: &[String]) -> Result<Vec<StabilityJump>, PageError> {
        Err(PageError::CapabilityRefused(Capability::Layout.spelling()))
    }

    fn run_axe(
        &mut self,
        _bundle: &str,
        _scope: Option<&str>,
        _tags: &[String],
        _timeout: Duration,
    ) -> Result<Vec<AxeViolation>, PageError> {
        Err(PageError::CapabilityRefused(Capability::Layout.spelling()))
    }

    fn screenshot(&mut self, _shot: &crate::geometry::Shot) -> Result<Vec<u8>, PageError> {
        Err(PageError::CapabilityRefused(Capability::Paint.spelling()))
    }

    fn freeze(&mut self, _hold: bool) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(Capability::Paint.spelling()))
    }

    fn eval_script(&mut self, _script: &str, _timeout: Duration) -> Result<String, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::EvalScript.spelling(),
        ))
    }

    fn add_init_script(&mut self, _script: &str) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(Capability::Js.spelling()))
    }

    fn click(
        &mut self,
        target: &str,
        button: webprobe_kdl::types::Button,
        count: u64,
        modifiers: &[String],
        wait: Duration,
    ) -> Result<String, PageError> {
        self.gate(Capability::InputElement)?;
        if button != webprobe_kdl::types::Button::Left || count > 1 || !modifiers.is_empty() {
            self.gate(Capability::PointerCoordinate)?;
        }
        let until = Instant::now() + wait;
        let mut covered = 0;
        let mut last = None;
        let mut came = false;
        let (x, y) = loop {
            let tried = covered;
            let read = self
                .act_checked(target, crate::page::CLICKED)
                .unwrap_or_default();
            let why = match crate::page::barred(target, &read) {
                Some(why) => match self.center(target) {
                    Err(error @ PageError::NotLaidOut(_)) => error,
                    _ => crate::page::not_made(&why),
                },
                None => {
                    if covered > 0 {
                        self.act_checked(target, &crate::page::scrolled_on(covered))?;
                    }
                    match self.center(target) {
                        Ok((x, y)) => {
                            let cover = self.act_checked(target, crate::page::COVER)?;
                            if let Some(name) = cover.get("o").and_then(Json::as_str) {
                                // The page may open the frame to a pointer
                                // that comes, as a person's does.
                                if name.starts_with('!') && !came {
                                    came = true;
                                    self.come(x, y)?;
                                    std::thread::sleep(Duration::from_millis(50));
                                    continue;
                                }
                                covered += 1;
                                crate::page::not_made(&crate::page::lies_over(name, target))
                            } else if (last.replace((x, y)) == Some((x, y))
                                && read.get("m").and_then(Json::as_bool) != Some(true))
                                || Instant::now() >= until
                            {
                                // Two looks in a row found it at one point.
                                break (x, y);
                            } else {
                                std::thread::sleep(Duration::from_millis(50));
                                continue;
                            }
                        }
                        // What is not laid out yet may be on its way.
                        Err(error @ PageError::NotLaidOut(_)) => error,
                        Err(error) => return Err(error),
                    }
                }
            };
            if Instant::now() >= until
                && (covered == tried
                    || covered > crate::page::SCROLL_ROUNDS
                    || Instant::now() >= until + crate::page::OVERRUN)
            {
                return Err(why);
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        self.click_at(x, y)?;
        self.opened()?;
        Ok(format!("clicked {target} at {x},{y}"))
    }

    fn fill(&mut self, target: &str, value: &str, wait: Duration) -> Result<String, PageError> {
        self.gate(Capability::InputElement)?;
        let kept = crate::page::kept_for(wait, || {
            let at = self
                .act_checked(target, crate::page::CLICKED)
                .unwrap_or_default();
            let script = format!("{}{}", crate::page::UNLOCK, crate::page::FIELD_STATE);
            let field = self.act_checked(target, &script).unwrap_or_default();
            crate::page::unsettable(target, &at, Some(&field))
        });
        let read = self.act_checked(target, crate::page::FIELD_STATE)?;
        crate::page::fillable(target, &read)?;
        if let Some(why) = kept {
            return Err(crate::page::not_set(&why));
        }
        if !crate::page::holds_value(&read) {
            return self.fill_editable(target, value);
        }
        let refuses = crate::page::FIELD_REFUSES.replace("VALUE", &crate::interact::quote(value)?);
        let asked = self.act_checked(target, &refuses)?;
        crate::page::not_refused(target, &asked)?;
        // A slider, a colour and a date or time take no typed text here:
        // they are set, and the step fails where that does not hold.
        // The focus comes first, and the field is found again after it: a
        // page may give it its type then, or put another in its place.
        self.act_checked(target, "e.focus();return JSON.stringify({v:1});")?;
        let quoted = crate::interact::quote(value)?;
        // What stands in the field's place may be locked: waited out, as
        // before the focus.
        let _ = crate::page::kept_for(wait, || {
            let field = self.act_checked(target, crate::page::FIELD_STATE);
            let field = field.unwrap_or_default();
            crate::page::unsettable(target, &Json::Null, Some(&field))
        });
        let read = self.act_checked(target, crate::page::FIELD_STATE)?;
        crate::page::fillable(target, &read)?;
        if !crate::page::holds_value(&read) {
            return self.fill_editable(target, value);
        }
        if read.get("c").and_then(Json::as_bool) == Some(true) {
            let set = self.act_checked(target, &SET_OWN.replace("VALUE", &quoted))?;
            if set.get("t").is_some() {
                return Err(PageError::NoEffect(format!(
                    "{target} did not take the value"
                )));
            }
            if set.get("s").is_some() {
                return Ok(format!("filled {target}"));
            }
        }
        let set = self.act_checked(target, &SET_UNTYPED.replace("VALUE", &quoted))?;
        if let Some(held) = set.get("s").and_then(Json::as_str) {
            let taken = set.get("w").and_then(Json::as_str);
            if taken != Some(held) || (held.is_empty() && !value.is_empty()) {
                return Err(PageError::NoEffect(format!(
                    "{target} did not take the value"
                )));
            }
            // No value: the field's own spelling of a secret is one
            // nothing masks, and the page may have changed it since.
            return Ok(format!("filled {target}"));
        }
        let selected = self.act_checked(target, SELECTED)?;
        crate::page::still_there(target, &selected)?;
        self.insert_text(value)?;
        // Text that went elsewhere, or that the page cancelled, leaves the
        // field as it was and tells it of no input.
        let read = self.act_checked(target, &TYPED.replace("VALUE", &quoted))?;
        if read.get("n").is_some() {
            return Err(PageError::NoEffect(format!(
                "{target} did not take the value"
            )));
        }
        Ok(read
            .get("v")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    fn press(&mut self, keys: &[String], on: Option<&str>) -> Result<String, PageError> {
        self.gate(Capability::Keyboard)?;
        if let Some(target) = on {
            self.act_checked(target, "e.focus();return JSON.stringify({v:1});")?;
        }
        for key in keys {
            let raw = raw_key(key)?;
            if raw.chars().count() != 1 {
                return Err(PageError::KeyUnknown(key.clone()));
            }
            self.key_raw(&raw)?;
        }
        self.opened()?;
        Ok(format!("pressed {}", keys.join("+")))
    }

    fn take_doubt(&mut self) -> bool {
        std::mem::take(&mut self.doubtful)
    }

    fn take_held(&mut self) -> Vec<String> {
        std::mem::take(&mut self.held)
    }

    fn take_refused(&mut self) -> Option<String> {
        let page = self.current.as_deref()?;
        self.driver.transport.take_refused(page)
    }

    fn hover(&mut self, _target: &str) -> Result<String, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::HoverElement.spelling(),
        ))
    }

    fn focus(&mut self, target: &str) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        self.act_checked(target, "e.focus();return JSON.stringify({v:1});")?;
        Ok(format!("focused {target}"))
    }

    fn check(&mut self, target: &str, uncheck: bool) -> Result<String, PageError> {
        self.gate(Capability::InputElement)?;
        let read = self.act_checked(target, crate::page::BOX_STATE)?;
        if crate::page::box_checked(target, &read)? == uncheck {
            let (x, y) = self.center(target)?;
            self.click_at(x, y)?;
            crate::page::box_took(target, &read, uncheck, "", || {
                self.act_checked(crate::page::BOX_AFTER_ON, crate::page::BOX_AFTER)
            })?;
        }
        Ok(format!(
            "{target} {}",
            if uncheck { "unchecked" } else { "checked" }
        ))
    }

    fn tap(&mut self, _target: &str, _wait: Duration) -> Result<String, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::PointerCoordinate.spelling(),
        ))
    }

    fn blur(&mut self) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        self.evaluate_text(
            "(function(){const a=document.activeElement;if(a&&a.blur)a.blur();\
             return JSON.stringify(1);})()",
        )?;
        Ok("blurred".to_owned())
    }

    fn scroll(&mut self, scroll: Scroll) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        if scroll.x.is_some() || scroll.y.is_some() {
            self.gate(Capability::ScrollCoordinate)?;
        }
        match (scroll.to, &scroll.target) {
            (Some(end), Some(target)) => {
                // The target is the scroller, as on the full class: its
                // own content moves to the end named.
                let action = match end {
                    ScrollTo::Top => "e.scrollTo(0,0);",
                    ScrollTo::Bottom => "e.scrollTo(0,e.scrollHeight);",
                };
                self.act_checked(target, &format!("{action}return JSON.stringify({{v:1}});"))?;
            }
            (Some(end), None) => {
                let script = match end {
                    ScrollTo::Top => "window.scrollTo(0,0);".to_owned(),
                    ScrollTo::Bottom => {
                        "window.scrollTo(0,document.documentElement.scrollHeight);".to_owned()
                    }
                };
                self.evaluate_text(&format!(
                    "(function(){{{script}return JSON.stringify(1);}})()"
                ))?;
            }
            (None, Some(target)) => {
                self.act_checked(
                    target,
                    "if(e.scrollIntoViewIfNeeded)e.scrollIntoViewIfNeeded(true);\
                     else e.scrollIntoView({block:'center'});return JSON.stringify({v:1});",
                )?;
            }
            (None, None) => {}
        }
        Ok("scrolled".to_owned())
    }

    fn select(
        &mut self,
        target: &str,
        option: &str,
        by: SelectBy,
        wait: Duration,
    ) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        let kept = crate::page::kept_for(wait, || {
            let at = self
                .act_checked(target, crate::page::CLICKED)
                .unwrap_or_default();
            crate::page::unsettable(target, &at, None)
        });
        let quoted = serde_json::to_string(option)
            .map_err(|error| PageError::Backend(Error::Protocol(format!("the option: {error}"))))?;
        let matcher = match by {
            SelectBy::Value => format!("o.value==={quoted}"),
            SelectBy::Label => format!("o.label==={quoted}"),
        };
        let body = format!(
            "{}let kept;for(const o of e.options){{if({matcher}){{\
             if(off(o)){{kept=off(o);continue;}}e.selectedIndex=o.index;\
             e.dispatchEvent(new Event('input',{{bubbles:true}}));\
             e.dispatchEvent(new Event('change',{{bubbles:true}}));\
             return JSON.stringify({{v:o.value}});}}}}\
             if(kept)return JSON.stringify({{p:kept}});return JSON.stringify({{o:0}});",
            crate::page::NO_SELECT
        );
        // Nothing is set in what a person could not use.
        let body = match &kept {
            Some(_) => format!("{}return JSON.stringify({{v:1}});", crate::page::NO_SELECT),
            None => body,
        };
        let read = self.act_checked(target, &body)?;
        crate::page::selectable(target, &read)?;
        if let Some(why) = kept {
            return Err(crate::page::not_set(&why));
        }
        if read.get("o").is_some() {
            return Err(PageError::LocatorZero(format!(
                "an option {option:?} of {target}"
            )));
        }
        crate::page::selected(target, &read, option)
    }

    fn upload(
        &mut self,
        _target: &str,
        _files: &[std::path::PathBuf],
    ) -> Result<String, PageError> {
        // `upload` needs only `dom` in the class-needs table, but a
        // file input is set through the engine's own file channel,
        // which neither engine adapter carries at v1: the honest
        // answer is the named failure, never a silent no-op.
        Err(PageError::Backend(Error::Protocol(
            "the engines set no file inputs at this revision; the step refuses rather than \
             pretend"
                .to_owned(),
        )))
    }

    fn mouse_path(&mut self, _target: &str, _steps: u64) -> Result<String, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::PointerCoordinate.spelling(),
        ))
    }

    fn wheel(&mut self, _target: &str, _dx: i64, _dy: i64) -> Result<String, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::PointerCoordinate.spelling(),
        ))
    }

    fn mutate(&mut self, targets: &[String], hide: bool) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        for target in targets {
            let body = match hide {
                true => {
                    "const s=e.style;for(const [k,v] of [['transition','none'],\
                         ['visibility','hidden'],['opacity','0']])s.setProperty(k,v,'important');return JSON.stringify({v:1});"
                }
                false => "e.remove();return JSON.stringify({v:1});",
            };
            let read = self.act_eval(target, body)?;
            self.resolved(target, &read)?;
        }
        Ok(format!(
            "{} {}",
            if hide { "hid" } else { "removed" },
            targets.join(", ")
        ))
    }

    fn set_attr(&mut self, target: &str, name: &str, value: &str) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        let name = serde_json::to_string(name).map_err(|error| {
            PageError::Backend(Error::Protocol(format!("the attribute: {error}")))
        })?;
        let value = serde_json::to_string(value)
            .map_err(|error| PageError::Backend(Error::Protocol(format!("the value: {error}"))))?;
        let body = format!("e.setAttribute({name},{value});return JSON.stringify({{v:{value}}});");
        let read = self.act_eval(target, &body)?;
        self.resolved(target, &read)?;
        Ok(format!("{name} set"))
    }

    fn remove_attr(&mut self, target: &str, name: &str) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        let name = serde_json::to_string(name).map_err(|error| {
            PageError::Backend(Error::Protocol(format!("the attribute: {error}")))
        })?;
        let body = format!("e.removeAttribute({name});return JSON.stringify({{v:1}});");
        let read = self.act_eval(target, &body)?;
        self.resolved(target, &read)?;
        Ok(format!("{name} removed"))
    }

    fn focused(
        &mut self,
        target: Option<&str>,
        within: Option<&str>,
        none: bool,
    ) -> Result<bool, PageError> {
        self.gate(Capability::Dom)?;
        let held = match (target, within) {
            (Some(target), _) => self
                .act_eval(
                    target,
                    "return JSON.stringify({v:document.activeElement===e});",
                )?
                .get("v")
                .and_then(Json::as_bool)
                .unwrap_or(false),
            (None, Some(within)) => self
                .act_eval(
                    within,
                    "return JSON.stringify({v:e.contains(document.activeElement)});",
                )?
                .get("v")
                .and_then(Json::as_bool)
                .unwrap_or(false),
            (None, None) => self
                .evaluate_json(
                    "(function(){return JSON.stringify({v:document.activeElement\
                     !==document.body});})()",
                )?
                .get("v")
                .and_then(Json::as_bool)
                .unwrap_or(false),
        };
        Ok(if none { !held } else { held })
    }

    fn enter_frame(&mut self, target: &str, _timeout: Duration) -> Result<(), PageError> {
        self.gate(Capability::Dom)?;
        let read = self.act_checked(
            target,
            "return JSON.stringify({v:!!(e.contentDocument&&e.contentWindow),w:!!e.contentWindow});",
        )?;
        if read.get("v").and_then(Json::as_bool) != Some(true)
            && read.get("w").and_then(Json::as_bool) == Some(true)
        {
            let engine = self.driver.engine().spelling();
            return Err(PageError::FrameAbroad(target.to_owned(), engine));
        }
        if read.get("v").and_then(Json::as_bool) != Some(true) {
            return Err(PageError::NotAFrame(target.to_owned()));
        }
        let (_, selector, ordinal) = locator_parts(target)?;
        let entered = frame_expr(&self.doc_expr(), target, &selector, ordinal)?;
        self.evaluate_json(&format!("JSON.stringify({{v:!!{entered}}})"))?;
        self.frames.push(entered);
        Ok(())
    }

    fn leave_frame(&mut self) -> Result<(), PageError> {
        self.frames.pop();
        Ok(())
    }

    fn wait_for(
        &mut self,
        target: &str,
        state: webprobe_kdl::types::ElementState,
        timeout: Duration,
    ) -> Result<u64, PageError> {
        self.gate(Capability::Dom)?;
        use webprobe_kdl::types::ElementState::*;
        if state == Stable {
            return Err(PageError::CapabilityRefused(Capability::Layout.spelling()));
        }
        let over_element = !matches!(state, Attached | Detached);
        let body = match state {
            Visible => {
                "return JSON.stringify({v:!!(e.offsetWidth||e.offsetHeight||e.getClientRects().length)});"
            }
            Hidden => {
                "return JSON.stringify({v:!(e.offsetWidth||e.offsetHeight||e.getClientRects().length)});"
            }
            Enabled => "return JSON.stringify({v:e.disabled!==true});",
            Disabled => "return JSON.stringify({v:e.disabled===true});",
            Focused => "return JSON.stringify({v:document.activeElement===e});",
            NotFocused => "return JSON.stringify({v:document.activeElement!==e});",
            Attached | Detached | Stable => "",
        };
        let started = Instant::now();
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let held = if over_element {
                let read = self.act_eval(target, body)?;
                // Ambiguity errors at once, as on the CDP page: a
                // locator that matches several never waits its bound
                // out. Zero is the poll's not-yet.
                if read.get("a").is_some() {
                    self.resolved(target, &read)?;
                }
                if read.get("z").is_some() {
                    false
                } else {
                    read.get("v").and_then(Json::as_bool).unwrap_or(false)
                }
            } else {
                // Attached asks the count; detached inverts it.
                let (_, selector, ordinal) = locator_parts(target)?;
                let list = format!("{}.querySelectorAll({selector})", self.doc_expr());
                let script = format!(
                    "(function(){{return JSON.stringify({{n:{list}.length}});}})()",
                    list = picked_list(&list, ordinal),
                );
                let read = self.evaluate_json(&script)?;
                let n = read.get("n").and_then(Json::as_u64).unwrap_or_default();
                if state == Detached { n == 0 } else { n > 0 }
            };
            if held {
                return Ok(started.elapsed().as_millis() as u64);
            }
            if started.elapsed() >= timeout {
                return Err(PageError::TimedOut(
                    format!("{target} {state:?}"),
                    timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(POLL);
        }
    }

    fn wait_network_idle(
        &mut self,
        _quiet_ms: u64,
        _max_inflight: u64,
        _timeout: Duration,
    ) -> Result<u64, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::NetworkEvents.spelling(),
        ))
    }

    fn wait_animations(
        &mut self,
        _within: Option<&str>,
        _timeout: Duration,
    ) -> Result<u64, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::Animations.spelling(),
        ))
    }

    fn wait_fonts(&mut self, timeout: Duration) -> Result<u64, PageError> {
        self.gate(Capability::Dom)?;
        let started = Instant::now();
        loop {
            let read = self.evaluate_json(
                "(function(){const F=document.fonts;if(!F)return JSON.stringify({s:1});\
                 const bad=new Set();F.forEach(f=>{if(f.status==='error')bad.add(f.family);});\
                 return JSON.stringify({s:F.status==='loaded'?1:0,b:[...bad].join(', ')});})()",
            )?;
            if read.get("s").and_then(Json::as_i64) == Some(1) {
                let bad = read.get("b").and_then(Json::as_str).unwrap_or_default();
                if !bad.is_empty() {
                    return Err(PageError::FontFailed(bad.to_owned()));
                }
                return Ok(started.elapsed().as_millis() as u64);
            }
            if started.elapsed() >= timeout {
                return Err(PageError::TimedOut(
                    "the document fonts".to_owned(),
                    timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(POLL);
        }
    }

    fn drain_guard_events(&mut self) -> Vec<crate::waits::GuardEvent> {
        // The engines declare no console, page-error or CSP channel:
        // a guard that claimed one never vetted, so nothing fires.
        Vec::new()
    }

    fn take_request_urls(&mut self) -> Result<Vec<String>, PageError> {
        // The external guard's `block` mode claims a network watch the
        // engines do not declare, so it never vetted; the drain still
        // owes the caller an answer, and empty is the honest one.
        Ok(Vec::new())
    }

    fn arm_har(&mut self) -> Result<(), PageError> {
        // Vet refuses the `har` header under an engine first; this is
        // the fail-closed residual of a check that never reached the
        // driver.
        Err(PageError::CapabilityRefused(
            Capability::NetworkEvents.spelling(),
        ))
    }

    fn take_har(&mut self) -> Result<String, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::NetworkEvents.spelling(),
        ))
    }

    fn read_cookies(
        &mut self,
        _name: Option<&str>,
        _url: Option<&str>,
    ) -> Result<Vec<crate::context::CookieRecord>, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::CookieJar.spelling(),
        ))
    }

    fn page_urls(&mut self) -> Result<Vec<String>, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::CookieJar.spelling(),
        ))
    }

    fn write_cookie(&mut self, _cookie: &crate::context::CookieWrite) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(
            Capability::CookieJar.spelling(),
        ))
    }

    fn clear_cookies(&mut self, _name: Option<&str>) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(
            Capability::CookieJar.spelling(),
        ))
    }

    fn profile_jar(&mut self) -> Result<Vec<crate::context::CookieRecord>, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::CookieJar.spelling(),
        ))
    }

    fn read_storage(
        &mut self,
        _area: webprobe_kdl::types::StorageArea,
    ) -> Result<Vec<(String, String)>, PageError> {
        Err(PageError::CapabilityRefused(Capability::Js.spelling()))
    }

    fn read_console(&mut self) -> Result<Vec<(String, String)>, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::ConsoleEvents.spelling(),
        ))
    }

    fn set_extra_headers(&mut self, _headers: &[(String, String)]) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(
            Capability::NetworkEvents.spelling(),
        ))
    }

    fn add_route(&mut self, _rule: crate::context::RouteRule) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(
            Capability::FetchRouting.spelling(),
        ))
    }

    fn set_viewport(
        &mut self,
        width: u64,
        height: u64,
        dpr: Option<String>,
    ) -> Result<(), PageError> {
        self.gate(Capability::EmulationViewport)?;
        if dpr.is_some() {
            // Neither engine's viewport channel carries a device
            // pixel ratio; the honest answer is the named refusal.
            return Err(PageError::CapabilityRefused(
                Capability::EmulationViewport.spelling(),
            ));
        }
        self.viewport = Some((width, height, None));
        self.apply_viewport(width, height)
    }

    fn emulate(
        &mut self,
        _color_scheme: Option<&str>,
        _reduced_motion: Option<&str>,
        _media: Option<&str>,
        _touch: Option<bool>,
        _javascript: Option<bool>,
        _locale: Option<&str>,
        _timezone: Option<&str>,
        _text_zoom: Option<u64>,
    ) -> Result<String, PageError> {
        // Every written form of `emulate` needs a capability the
        // engines declare `No`; the vet pass refused the document
        // before this could run, and the runtime gate agrees.
        Err(PageError::CapabilityRefused(
            Capability::MediaEmulation.spelling(),
        ))
    }

    fn arm_response(&mut self) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(
            Capability::NetworkEvents.spelling(),
        ))
    }

    fn take_response(
        &mut self,
        _pattern: &str,
        _method: Option<&str>,
        _timeout: Duration,
    ) -> Result<crate::context::ResponseRecord, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::NetworkEvents.spelling(),
        ))
    }

    fn arm_requests(&mut self) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(
            Capability::NetworkEvents.spelling(),
        ))
    }

    fn watch_requests(
        &mut self,
        _pattern: &str,
        _method: Option<&str>,
        _kind: Option<&str>,
        _window: Duration,
    ) -> Result<Option<crate::context::RequestRecord>, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::NetworkEvents.spelling(),
        ))
    }

    fn arm_download(&mut self, _dir: std::path::PathBuf) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(
            Capability::Downloads.spelling(),
        ))
    }

    fn take_download(
        &mut self,
        _timeout: Duration,
        _firm: bool,
    ) -> Result<std::path::PathBuf, PageError> {
        Err(PageError::CapabilityRefused(
            Capability::Downloads.spelling(),
        ))
    }

    fn arm_popup(&mut self) -> Result<(), PageError> {
        Err(PageError::CapabilityRefused(Capability::Popups.spelling()))
    }

    fn bind_popup(&mut self, _name: &str, _timeout: Duration) -> Result<String, PageError> {
        Err(PageError::CapabilityRefused(Capability::Popups.spelling()))
    }

    // Nothing was armed: the arm refused.
    fn resume_opener(&mut self) -> Result<(), PageError> {
        Ok(())
    }

    fn close_popup(&mut self) -> Result<(), PageError> {
        Ok(())
    }
}
