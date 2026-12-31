//! The condition waits: the element-state poll over the ratified
//! cascade, the network quiet window, animation settlement and font
//! readiness — every one a deterministic condition polled to its
//! deadline, never a sleep.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};
use webprobe_kdl::types::ElementState;
use webprobe_plan::Capability;

use crate::Error;
use crate::page::{CdpPage, OWN, PageError};
use crate::transport::Event;

/// How long the state poll sleeps between probes.
const POLL: Duration = Duration::from_millis(30);

/// One background page observation the guards judge.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GuardEvent {
    /// A console call at the error level.
    ConsoleError { message: String },
    /// An uncaught page exception.
    PageError { message: String },
    /// A Content-Security-Policy violation report.
    CspViolation { message: String },
    /// A page no `popup` block wrapped, closed when it was seen.
    Popup { message: String },
    /// A request a `route` was to answer, and could not.
    Route { message: String },
}

/// What a page's session subscribes the moment its target attaches:
/// the guard channels, the console lines, the network accounting and
/// the external guard's request channel.
pub(crate) struct Watches {
    guards: Vec<Receiver<Event>>,
    console: Vec<Receiver<Event>>,
    net: Option<NetWatch>,
    net_error: Option<String>,
    requests: Receiver<Event>,
}

/// Subscribe the guard channels and arm the network accounting the
/// moment the page's target attaches — before any navigation, which is
/// when the network domain must be enabled for a request started later
/// in the page's life to be reported. `Log` events only arrive where
/// that domain was enabled at attach.
pub(crate) fn watches(page: &crate::session::Session) -> Watches {
    let watches = watches_deferred(page);
    let enabled = page.call("Network.enable", json!({}));
    watches.network_answered(enabled)
}

/// The watches' subscriptions, without enabling the network domain: the
/// caller sends `Network.enable` and hands its answer to
/// [`Watches::network_answered`].
pub(crate) fn watches_deferred(page: &crate::session::Session) -> Watches {
    let guards = vec![
        page.subscribe("Runtime.consoleAPICalled"),
        page.subscribe("Runtime.exceptionThrown"),
        page.subscribe("Log.entryAdded"),
    ];
    // The console read keeps its own channels: every line of the page's
    // console, from this attach on, not only what a guard judges.
    let console = vec![
        page.subscribe("Runtime.consoleAPICalled"),
        page.subscribe("Log.entryAdded"),
    ];
    let net = Some(NetWatch {
        events: page.transport().subscribe_all(&[
            "Network.requestWillBeSent",
            "Network.loadingFinished",
            "Network.loadingFailed",
            "Page.frameDetached",
        ]),
        inflight: BTreeMap::new(),
        ended: BTreeSet::new(),
        last: String::new(),
    });
    // The external guard's own channel: draining it never steals from
    // the idle accounting's subscription.
    let requests = page
        .transport()
        // A window's own address is asked for by its new page, whose
        // requests are not heard: the opener says where it goes.
        .subscribe_all(&[
            "Network.requestWillBeSent",
            "Network.webSocketCreated",
            "Network.webTransportCreated",
            "Fetch.requestPaused",
            "Page.windowOpen",
        ]);
    Watches {
        guards,
        console,
        net,
        net_error: None,
        requests,
    }
}

impl Watches {
    /// The network accounting stands only where `Network.enable` held.
    pub(crate) fn network_answered(mut self, enabled: Result<Json, Error>) -> Self {
        if let Err(error) = enabled {
            self.net = None;
            self.net_error = Some(error.to_string());
        }
        self
    }
}

/// The page's network accounting, armed at attach: the request
/// lifecycle in the order it happened, and the requests in flight.
pub(crate) struct NetWatch {
    events: Receiver<Event>,
    /// Each request's address by its id.
    inflight: BTreeMap<String, InFlight>,
    /// Requests whose end came before their start.
    ended: BTreeSet<String>,
    /// The address asked for last.
    last: String,
}

impl GuardEvent {
    /// The tripwire the run judges it under.
    pub fn kind(&self) -> &'static str {
        match self {
            GuardEvent::ConsoleError { .. } => "console",
            GuardEvent::PageError { .. } => "page-error",
            GuardEvent::CspViolation { .. } => "csp-violation",
            GuardEvent::Popup { .. } => "popup",
            GuardEvent::Route { .. } => "route",
        }
    }

    /// What the observation said.
    pub fn message(&self) -> &str {
        match self {
            GuardEvent::ConsoleError { message }
            | GuardEvent::PageError { message }
            | GuardEvent::CspViolation { message }
            | GuardEvent::Popup { message }
            | GuardEvent::Route { message } => message,
        }
    }
}

impl CdpPage {
    /// Take over the watches a page's session armed at attach.
    pub(crate) fn install_watches(&mut self, watches: Watches) {
        self.watch = watches.guards;
        self.console = watches.console;
        self.console_lines = Vec::new();
        self.net = watches.net;
        self.net_error = watches.net_error;
        // It hears the whole browser: a second would begin after what the
        // pages asked for since the last drain.
        self.requests.get_or_insert(watches.requests);
    }

    /// Fold every network event since the last drain into the in-flight
    /// set: a request already in flight when a wait begins is never
    /// invisible. Other pages' events share the broadcast and are not
    /// this page's accounting. The answer is the most that were in flight
    /// at once since then: a request that came and went between two looks
    /// counts too.
    fn track_network(&mut self) -> usize {
        let Some(net) = self.net.as_mut() else {
            return 0;
        };
        let mine = self
            .session
            .as_ref()
            .map(|session| session.session_id.clone());
        let mut most = net.inflight.len();
        while let Ok(event) = net.events.try_recv() {
            if let (Some(mine), Some(theirs)) = (&mine, event.session_id.as_deref())
                && theirs != mine
            {
                continue;
            }
            most = most.max(net.track(&event));
        }
        most
    }

    /// Every guard observation since the last drain. The channels end
    /// with the transport; the next protocol call names a browser that
    /// is gone, so a drained channel here is never an error of its own.
    pub(crate) fn drain_guards(&mut self) -> Vec<GuardEvent> {
        let mine = self.session.clone();
        let mut events = Vec::new();
        for inbox in &self.watch {
            while let Ok(event) = inbox.try_recv() {
                if mine.as_ref().is_some_and(|page| !page.hears(&event)) {
                    continue;
                }
                if let Some(observed) = guard_event(&event) {
                    events.push(observed);
                }
            }
        }
        // A page the run has left, and may come back to, still raises.
        for page in self.parked() {
            for event in page.watch.iter().flat_map(Receiver::try_iter) {
                if event.session_id.is_some() && page.session.hears(&event) {
                    events.extend(guard_event(&event));
                }
            }
        }
        events.extend(self.drain_stray_popups());
        let past = std::mem::take(&mut *self.past.lock().unwrap());
        events.extend(
            past.into_iter()
                .map(|message| GuardEvent::Route { message }),
        );
        events
    }

    /// Every page the run holds open but does not stand on.
    fn parked(&self) -> impl Iterator<Item = &crate::context::Parked> {
        self.contexts.iter().flat_map(|context| &context.parked)
    }

    /// Every request URL the page started since the last drain, for the
    /// external guard. What a redirect leads to is a request too, save
    /// where the document of the run's own `goto` is redirected: its chain
    /// stays one target. A network watch that could not arm answers its
    /// error, never a silent empty list.
    pub(crate) fn take_request_urls(&mut self) -> Result<Vec<String>, PageError> {
        if let Some(why) = &self.net_error {
            return Err(PageError::Backend(Error::Protocol(format!(
                "Network.enable at attach: {why}"
            ))));
        }
        let mine = self.session.clone();
        let light = self.light();
        // A window on `about:`, `data:` or the like asks no one.
        let asks = |url: &str| url.starts_with("http:") || url.starts_with("https:");
        let mut urls = std::mem::take(&mut self.closed_urls);
        let Some(inbox) = self.requests.as_ref() else {
            // No target attached, no request: a run that never opened a
            // page cannot have leaked from one.
            return Ok(urls);
        };
        let mut paused = std::mem::take(&mut self.paused);
        loop {
            let Ok(event) = inbox.try_recv() else {
                // One paused is told of next, or was told on no channel.
                while let Some(asked) = paused.untold(false) {
                    urls.push(asked.url);
                }
                if !paused.unsettled() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let ours = mine.as_ref().is_none_or(|page| page.hears(&event))
                || self.parked().any(|page| page.session.hears(&event))
                || self.closing.as_ref().is_some_and(|page| page.hears(&event))
                || self.workers.as_ref().is_some_and(|all| all.heard(&event));
            let window = event.method == "Page.windowOpen";
            if !ours || (window && light) {
                continue;
            }
            if event.method == "Fetch.requestPaused" {
                let asked = self.hears_external.then(|| paused.paused(&event));
                if let Some(asked) = asked.flatten()
                    && !urls.contains(&asked.url)
                {
                    urls.push(asked.url);
                }
                continue;
            }
            let asked = event.params.pointer("/request/url");
            let url = asked.or_else(|| event.params.get("url"));
            if let Some(url) = url.and_then(Json::as_str)
                && (!window || asks(url))
            {
                let said = |key: &str| event.params.get(key).and_then(Json::as_str);
                if self.hears_external
                    && let Some(id) = said("requestId")
                {
                    paused.told(id, url);
                }
                let own = said("type") == Some("Document")
                    && said("loaderId").is_some_and(|id| self.gone_to.as_deref() == Some(id));
                if own && event.params.get("redirectResponse").is_some() {
                    continue;
                }
                urls.push(url.to_owned());
            }
        }
        self.paused = paused;
        // Where a window went after its redirects, told once.
        for url in std::mem::take(&mut self.window_urls) {
            if asks(&url) && !urls.contains(&url) {
                urls.push(url);
            }
        }
        Ok(urls)
    }

    /// Fold every console event since the last fold into the page's
    /// console line buffer. Like the guards, the channels end with the
    /// transport; a drained channel is never an error of its own.
    pub(crate) fn drain_console(&mut self) {
        let mine = self.session.clone();
        let mut lines = Vec::new();
        for inbox in &self.console {
            while let Ok(event) = inbox.try_recv() {
                if mine.as_ref().is_some_and(|page| !page.hears(&event)) {
                    continue;
                }
                if let Some(line) = console_line(&event) {
                    lines.push(line);
                }
            }
        }
        self.console_lines.extend(lines);
    }

    /// `wait <target> <state>`: poll the element's state until it holds
    /// or the deadline passes. `visible` and `hidden` follow the ratified
    /// cascade — connected plus the display/visibility cascade, never a
    /// box — so both classes answer identically.
    pub(crate) fn wait_state(
        &mut self,
        target: &str,
        state: ElementState,
        timeout: Duration,
    ) -> Result<u64, PageError> {
        if matches!(state, ElementState::Stable) {
            self.gate(Capability::Layout)?;
            return self.wait_stable(target, timeout);
        }
        self.gate(Capability::Dom)?;
        let started = Instant::now();
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let mut read = match self.state_probe(target) {
                // The page left under the probe: the next one is asked.
                Err(error) if crate::page::left_behind(&error) && started.elapsed() < timeout => {
                    std::thread::sleep(POLL);
                    continue;
                }
                read => read?,
            };
            // A custom element's `disabled` is its page's.
            if read.get("cu").and_then(Json::as_u64) == Some(1)
                && matches!(state, ElementState::Enabled | ElementState::Disabled)
            {
                let own = "return JSON.stringify({en:e.disabled===true?0:1});";
                match self.reread(|page| page.act_in_page(target, own)) {
                    Ok(told) => read["en"] = told["en"].clone(),
                    Err(PageError::LocatorZero(_)) => read = json!({ "z": 1 }),
                    Err(other) => return Err(other),
                }
            }
            // Ambiguity errors at once: a locator that matches several
            // never waits its bound out, and never silently picks one.
            // `amb`, not `a` — the state body's own `a` is attached.
            if read.get("amb").is_some() {
                return Err(PageError::LocatorAmbiguous(
                    target.to_owned(),
                    read.get("n").and_then(Json::as_u64).unwrap_or_default() as usize,
                ));
            }
            if state_held(state, &read) {
                return Ok(elapsed_ms(started));
            }
            if started.elapsed() >= timeout {
                let spelling = state_spelling(state);
                let seen = if read.get("z").is_some() {
                    " (nothing matches it)"
                } else if matches!(state, ElementState::Visible) {
                    " (it is in the page, but not shown)"
                } else {
                    ""
                };
                return Err(PageError::TimedOut(
                    format!("{spelling} of {target}{seen}"),
                    timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(POLL);
        }
    }

    /// `wait <target> stable`: the bounding box unchanged across two
    /// samples a frame window apart. Real geometry, so full only.
    fn wait_stable(&mut self, target: &str, timeout: Duration) -> Result<u64, PageError> {
        let body = "const r=M(e,'getBoundingClientRect');\
             return JSON.stringify({x:r.x,y:r.y,w:r.width,h:r.height,n:n});";
        let started = Instant::now();
        let mut last = None;
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let sample = self.reread(|page| page.act_eval(target, body))?;
            self.resolved(target, &sample)?;
            if let Some(before) = last.clone()
                && sample == before
            {
                return Ok(elapsed_ms(started));
            }
            last = Some(sample);
            if started.elapsed() >= timeout {
                return Err(PageError::TimedOut(
                    format!("a stable box of {target}"),
                    timeout.as_millis() as u64,
                ));
            }
            // Two animation frames at 60 fps, the window the box must
            // hold still across.
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    /// The cascade and input and focus facts of one element: the body
    /// every state probe runs, over the bound `e` — document-free, so
    /// the css floor's script and the AX read share it verbatim.
    const STATE_BODY: &'static str = "const w=P(e,'ownerDocument').defaultView,on=P(e,'isConnected'),cs=w.getComputedStyle(e);\
             const up=n=>{if(!(n instanceof P(n,'ownerDocument').defaultView.Element))return null;\
             const s=P(n,'assignedSlot');if(s)return s;\
             const p=P(n,'parentNode');\
             if(p&&p.host&&P(p,'nodeType')===11)return p.host;\
             if(p&&P(p,'nodeType')===1)return p;\
             try{return P(n,'ownerDocument').defaultView.frameElement;}catch(_){return null;}};\
             let v=on&&cs.display!=='none'&&cs.contentVisibility!=='hidden'\
             &&cs.visibility!=='hidden'&&cs.visibility!=='collapse';\
             const o=/^opt(ion|group)$/.test(P(e,'localName'));\
             if(v&&!o&&cs.display!=='contents'&&typeof e.checkVisibility==='function'\
             &&!M(e,'checkVisibility'))v=false;\
             for(let c=e,p=up(e);v&&p;c=p,p=up(p)){\
             const s=P(p,'ownerDocument').defaultView.getComputedStyle(p);\
             if(P(p,'localName')==='canvas'||s.display==='none'\
             ||(P(p,'ownerDocument')!==P(c,'ownerDocument')&&/hidden|collapse/.test(s.visibility))\
             ||s.contentVisibility==='hidden'\
             ||(P(p,'localName')==='details'&&!M(p,'hasAttribute','open')\
             &&c!==[...P(p,'children')].find(k=>P(k,'localName')==='summary'))){v=false;break;}}\
             return JSON.stringify({a:on?1:0,v:v?1:0,\
             en:M(e,'matches',':disabled')||e.disabled===true?0:1,\
             cu:C(e)&&!M(e,'matches',':disabled')?1:0,\
             f:Focus(P(e,'ownerDocument')).includes(e)?1:0});";

    /// The one-shot state probe of an element: its match, then the
    /// cascade and the input and focus facts. Zero and fewer-than-ordinal
    /// matches are observations, not errors — a wait polls through them.
    /// A several match is the marker `amb`, which the poll loop raises
    /// at once. The css floor re-runs its selector each poll; an AX
    /// target re-resolves the tree each poll; a DOM kind re-reads its
    /// inventory — an element that appears later is found either way.
    fn state_probe(&mut self, target: &str) -> Result<Json, PageError> {
        let mut read = self.state_here(target)?;
        // A frame of another origin tells nothing of its own element.
        if read.get("v").and_then(Json::as_i64) == Some(1)
            && !self.shown_outside(Self::STATE_BODY)?
        {
            read["v"] = json!(0);
        }
        Ok(read)
    }

    /// The same, as far as the current document and those of its origin
    /// around it say.
    fn state_here(&mut self, target: &str) -> Result<Json, PageError> {
        if self.is_ax(target) {
            // The tree read and the object it names can straddle a
            // navigation commit — the form-POST redirect lands mid-poll —
            // so the re-resolved tree answers where the stale id cannot.
            let mut attempt = 0;
            loop {
                let (matched, ordinal) = self.ax_backends(target)?;
                if ordinal.is_none() && matched.len() > 1 {
                    return Ok(json!({ "amb": 1, "n": matched.len() }));
                }
                match matched.first() {
                    None => return Ok(json!({ "z": 1 })),
                    Some(&backend) => {
                        match self.ax_body(backend, matched.len() as u64, Self::STATE_BODY) {
                            Err(PageError::Backend(error))
                                if attempt == 0 && crate::page::stale_node(&error) =>
                            {
                                attempt += 1;
                                std::thread::sleep(crate::page::STALE_RETRY);
                            }
                            other => return other,
                        }
                    }
                }
            }
        }
        if self.is_dom(target) {
            return match self.dom_soft_pick(target)? {
                None => Ok(json!({ "z": 1 })),
                Some((object, count)) => self.object_body(&object, count, Self::STATE_BODY),
            };
        }
        let script = self.state_script(target)?;
        self.read_json(&script)
    }

    /// The floor's one-shot state probe script, over the current
    /// document's selector match.
    fn state_script(&self, target: &str) -> Result<String, PageError> {
        let (_, selector, ordinal) = self.parts(target)?;
        let at = ordinal.unwrap_or(1);
        Ok(format!(
            "(function(){{const D={doc};const l=D.querySelectorAll({selector});\
             if(!{plain}&&l.length>1)return JSON.stringify({{amb:1,n:l.length}});\
             if(l.length<{at})return JSON.stringify({{z:1}});\
             const e=l[{index}];{OWN}{body}}})()",
            doc = self.doc_expr(),
            plain = ordinal.is_some(),
            index = at - 1,
            body = Self::STATE_BODY,
        ))
    }

    /// `wait-network-idle`: no more than `max_inflight` requests in
    /// flight, continuously for the quiet window. The accounting runs
    /// from the page's attach, so a request that began before the wait
    /// is counted, and any request the page starts during the window
    /// restarts it.
    pub(crate) fn wait_network_idle(
        &mut self,
        quiet_ms: u64,
        max_inflight: u64,
        timeout: Duration,
    ) -> Result<u64, PageError> {
        self.gate(Capability::NetworkEvents)?;
        if self.net.is_none() {
            let why = self
                .net_error
                .clone()
                .unwrap_or_else(|| "the page attached no network watch".to_owned());
            return Err(PageError::Backend(Error::Protocol(format!(
                "Network.enable at attach: {why}"
            ))));
        }
        let quiet = Duration::from_millis(quiet_ms);
        let started = Instant::now();
        let mut quiet_since = Instant::now();
        // What was asked for before the wait does not keep it.
        self.track_network();
        if let Some(net) = self.net.as_mut() {
            net.last.clear();
        }
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            if self.track_network() <= max_inflight as usize {
                if quiet_since.elapsed() >= quiet {
                    return Ok(elapsed_ms(started));
                }
            } else {
                quiet_since = Instant::now();
            }
            if started.elapsed() >= timeout {
                let mut why = self.net.as_ref().map_or_else(String::new, |net| {
                    net.busy(|url| self.driver.transport().brief(url))
                });
                if why.is_empty() && quiet >= timeout {
                    why = " (its time is up before the quiet window can end)".to_owned();
                }
                return Err(PageError::TimedOut(
                    format!("network idle{why}"),
                    timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(POLL);
        }
    }

    /// `wait-animations-settled`: every animation of the document, or of
    /// one subtree, finished or idle. A deterministic condition the
    /// engine itself reports, never a sleep.
    pub(crate) fn wait_animations(
        &mut self,
        within: Option<&str>,
        timeout: Duration,
    ) -> Result<u64, PageError> {
        self.gate(Capability::Animations)?;
        let started = Instant::now();
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let read = self.animations_probe(within)?;
            if read.get("s").and_then(Json::as_i64) == Some(1) {
                return Ok(elapsed_ms(started));
            }
            if started.elapsed() >= timeout {
                return Err(PageError::TimedOut(
                    "settled animations".to_owned(),
                    timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(POLL);
        }
    }

    /// The one-shot animation-settlement probe: every animation of the
    /// document, or of the one subtree `within` names. An AX or DOM
    /// target resolves each poll, as the floor's selector re-runs.
    fn animations_probe(&mut self, within: Option<&str>) -> Result<Json, PageError> {
        if let Some(within) = within
            && (self.is_ax(within) || self.is_dom(within))
        {
            let (object, _) = self.single_object(within)?;
            return self.object_body(
                &object,
                1,
                "const D=P(e,'ownerDocument');if(!D.getAnimations)return JSON.stringify({s:1,n:0});\
                 let a=D.getAnimations()\
                 .filter(function(x){return x.effect&&x.effect.target&&M(e,'contains',x.effect.target);});\
                 const s=a.every(function(x){const p=x.playState;return p==='finished'||p==='idle';});\
                 return JSON.stringify({s:s?1:0,n:a.length});",
            );
        }
        let scope = match within {
            Some(within) => {
                // A subtree that matches nothing would widen the probe
                // to the whole document, so the match is proven first.
                self.single(within)?;
                format!("const W={};", self.element_expr(within)?)
            }
            None => "const W=null;".to_owned(),
        };
        let script = format!(
            "(function(){{{OWN}{scope}const D={doc};if(!D.getAnimations)return JSON.stringify({{s:1,n:0}});\
             let a=D.getAnimations();\
             if(W)a=a.filter(function(x){{return x.effect&&x.effect.target&&M(W,'contains',x.effect.target);}});\
             const s=a.every(function(x){{const p=x.playState;return p==='finished'||p==='idle';}});\
             return JSON.stringify({{s:s?1:0,n:a.length}});}})()",
            doc = self.doc_expr()
        );
        self.read_json(&script)
    }

    /// `wait-fonts`: the document's FontFaceSet reports `loaded`. A
    /// document without the API has nothing to wait for and settles at
    /// once.
    pub(crate) fn wait_fonts(&mut self, timeout: Duration) -> Result<u64, PageError> {
        self.gate(Capability::Dom)?;
        let started = Instant::now();
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let read = self.read_json(
                &"(function(){const D=DOC;if(!D.fonts)return JSON.stringify({s:1});\
                  const bad=[];if(D.fonts.forEach)D.fonts.forEach(f=>{if(f.status==='error')bad.push(f.family);});\
                  return JSON.stringify({s:D.fonts.status==='loaded'?1:0,b:[...new Set(bad)].join(', ')});})()"
                    .replacen("DOC", &self.doc_expr(), 1),
            )?;
            let bad = read.get("b").and_then(Json::as_str).unwrap_or_default();
            if read.get("s").and_then(Json::as_i64) == Some(1) {
                // The browser counts a face it gave up as loaded, and
                // never asks for it again.
                if !bad.is_empty() {
                    return Err(PageError::FontFailed(bad.to_owned()));
                }
                return Ok(elapsed_ms(started));
            }
            if started.elapsed() >= timeout {
                return Err(PageError::TimedOut(
                    "loaded fonts".to_owned(),
                    timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(POLL);
        }
    }
}

/// Whether the probe's answer says the waited state holds.
fn state_held(state: ElementState, read: &Json) -> bool {
    let flag = |key: &str| read.get(key).and_then(Json::as_i64) == Some(1);
    // Nothing is no element that is disabled or without the focus.
    let there = read.get("z").is_none();
    match state {
        ElementState::Visible => flag("v"),
        ElementState::Hidden => !flag("v"),
        ElementState::Attached => flag("a"),
        ElementState::Detached => !flag("a"),
        ElementState::Enabled => flag("en"),
        ElementState::Disabled => there && !flag("en"),
        ElementState::Focused => flag("f"),
        ElementState::NotFocused => there && !flag("f"),
        ElementState::Stable => false,
    }
}

/// The state's spelling, as the timeout names it.
fn state_spelling(state: ElementState) -> &'static str {
    match state {
        ElementState::Visible => "visible",
        ElementState::Hidden => "hidden",
        ElementState::Attached => "attached",
        ElementState::Detached => "detached",
        ElementState::Enabled => "enabled",
        ElementState::Disabled => "disabled",
        ElementState::Focused => "focused",
        ElementState::NotFocused => "not-focused",
        ElementState::Stable => "stable",
    }
}

/// A request that is not answered yet.
struct InFlight {
    url: String,
    /// The frame it is the document of.
    document_of: Option<String>,
}

impl NetWatch {
    /// One event's effect, answered as how many requests were in flight
    /// with it.
    fn track(&mut self, event: &Event) -> usize {
        let said = |at: &str| event.params.pointer(at).and_then(Json::as_str);
        // A frame that turned out to be of another site loads on in a
        // process of its own, where the page's session hears no end.
        if event.method == "Page.frameDetached" {
            let frame = said("/frameId");
            self.inflight.retain(|_, asked| {
                asked.document_of.is_none() || asked.document_of.as_deref() != frame
            });
            return self.inflight.len();
        }
        let Some(id) = event.params.get("requestId").and_then(Json::as_str) else {
            return self.inflight.len();
        };
        if event.method != "Network.requestWillBeSent" {
            if self.inflight.remove(id).is_none() {
                self.ended.insert(id.to_owned());
            }
            return self.inflight.len();
        }
        let url = said("/request/url").unwrap_or_default();
        // The page holds what a `data:` address names: nothing is asked
        // for. A worker's script, which belongs to no document, ends in the
        // worker's session alone.
        let worker = said("/type") == Some("Script") && said("/loaderId") == Some("");
        if url.starts_with("data:") || worker {
            self.ended.remove(id);
            return self.inflight.len();
        }
        self.last = url.to_owned();
        if self.ended.remove(id) {
            return self.inflight.len() + 1;
        }
        let document = said("/type") == Some("Document");
        let asked = InFlight {
            url: self.last.clone(),
            document_of: said("/frameId").filter(|_| document).map(str::to_owned),
        };
        self.inflight.insert(id.to_owned(), asked);
        self.inflight.len()
    }

    /// What kept the page from going idle, as a clause.
    fn busy(&self, brief: impl Fn(&str) -> String) -> String {
        match self.inflight.values().next() {
            Some(InFlight { url, .. }) => {
                let open = self.inflight.len();
                format!(" ({open} still open, {} among them)", brief(url))
            }
            None if self.last.is_empty() => String::new(),
            None => format!(" (the page kept asking, last for {})", brief(&self.last)),
        }
    }
}

/// What a page gave one console call, as a console shows it: the values
/// in order, those a format string asks for in their places. An object is
/// its kind alone.
fn console_words(args: &[Json]) -> String {
    let word = |arg: &Json| -> String {
        let held = |key: &str| arg.get(key).filter(|held| !held.is_null());
        match (
            held("value"),
            held("unserializableValue"),
            held("description"),
        ) {
            (Some(Json::String(text)), ..) => text.clone(),
            (Some(Json::Object(_) | Json::Array(_)), _, Some(Json::String(kind))) => kind.clone(),
            (Some(value), ..) => value.to_string(),
            (_, Some(Json::String(text)), _) | (.., Some(Json::String(text))) => text.clone(),
            _ if arg.get("subtype").and_then(Json::as_str) == Some("null") => "null".to_owned(),
            _ => arg
                .get("type")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_owned(),
        }
    };
    let mut rest = args.iter();
    let mut words = Vec::new();
    if let Some(first) = rest.next() {
        let format = word(first);
        let formats = args.len() > 1 && first.get("value").is_some_and(Json::is_string);
        let mut filled = String::new();
        let mut signs = format.chars().peekable();
        while let Some(sign) = signs.next() {
            match signs.peek() {
                Some('%') if formats && sign == '%' => {
                    signs.next();
                    filled.push('%');
                }
                Some(kind) if formats && sign == '%' && "sdifoOc".contains(*kind) => {
                    let styled = *kind == 'c';
                    match rest.next() {
                        Some(arg) => {
                            signs.next();
                            if !styled {
                                filled.push_str(&word(arg));
                            }
                        }
                        None => filled.push('%'),
                    }
                }
                _ => filled.push(sign),
            }
        }
        words.push(filled);
    }
    words.extend(rest.map(word));
    words.join(" ")
}

/// One protocol event as a console line, or none. The schema's four
/// levels cover what the protocol reports; its extra kinds map onto
/// the nearest one.
fn console_line(event: &Event) -> Option<(String, String)> {
    let text_of = |value: &Json| value.as_str().map(str::to_owned).unwrap_or_default();
    match event.method.as_str() {
        "Runtime.consoleAPICalled" => {
            let kind = event.params.get("type").and_then(Json::as_str)?;
            let level = match kind {
                // `console.assert` writes only where it fails.
                "error" | "assert" => "error",
                "warning" => "warning",
                "info" | "system" | "other" => "info",
                _ => "log",
            }
            .to_owned();
            let text = event
                .params
                .get("args")
                .and_then(Json::as_array)
                .map(|args| console_words(args))
                .unwrap_or_default();
            Some((level, text))
        }
        "Log.entryAdded" => {
            let entry = event.params.get("entry")?;
            let level = match entry.get("level").and_then(Json::as_str) {
                Some("error") => "error",
                Some("warning") => "warning",
                Some("info") => "info",
                _ => "log",
            }
            .to_owned();
            let mut text = text_of(entry.get("text").unwrap_or(&Json::Null));
            // A worker says the same itself, but for what it throws.
            if entry.get("source").and_then(Json::as_str) == Some("worker")
                && !text.starts_with("Uncaught")
            {
                return None;
            }
            // "Failed to load resource" does not say which.
            if entry.get("source").and_then(Json::as_str) == Some("network")
                && let Some(url) = entry.get("url").and_then(Json::as_str)
                && !text.contains(url)
            {
                text = format!("{text}: {url}");
            }
            Some((level, text))
        }
        _ => None,
    }
}

/// One protocol event as a guard observation, or none.
fn guard_event(event: &Event) -> Option<GuardEvent> {
    let text_of = |value: &Json| value.as_str().map(str::to_owned).unwrap_or_default();
    match event.method.as_str() {
        "Runtime.consoleAPICalled" => {
            let kind = event.params.get("type").and_then(Json::as_str);
            if !matches!(kind, Some("error" | "assert")) {
                return None;
            }
            let message = event
                .params
                .get("args")
                .and_then(Json::as_array)
                .map(|args| console_words(args))
                .filter(|joined| !joined.is_empty())
                .unwrap_or_else(|| {
                    if kind == Some("assert") {
                        "a console assertion that failed".to_owned()
                    } else {
                        "a console error".to_owned()
                    }
                });
            Some(GuardEvent::ConsoleError { message })
        }
        "Runtime.exceptionThrown" => {
            let details = event.params.get("exceptionDetails");
            let text = details
                .and_then(|details| details.get("exception"))
                .and_then(|exception| exception.get("description").or(exception.get("value")))
                .map(text_of)
                .filter(|text| !text.is_empty())
                .or_else(|| {
                    details.map(|details| text_of(details.get("text").unwrap_or(&Json::Null)))
                })
                .unwrap_or_else(|| "an uncaught exception".to_owned());
            Some(GuardEvent::PageError { message: text })
        }
        "Log.entryAdded" => {
            let entry = event.params.get("entry")?;
            if entry.get("source").and_then(Json::as_str) != Some("security") {
                return None;
            }
            Some(GuardEvent::CspViolation {
                message: text_of(entry.get("text").unwrap_or(&Json::Null)),
            })
        }
        _ => None,
    }
}

/// Elapsed milliseconds, rounded up to at least one.
fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .div_ceil(1000)
        .max(1)
}
