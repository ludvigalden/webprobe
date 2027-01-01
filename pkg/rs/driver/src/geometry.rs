//! The layout, paint and opaque-script reads: computed style,
//! geometry, overflow, hit-testing, layout shift, screenshots and
//! `eval`. Each gates its capability before any protocol call.

use std::time::Duration;

use serde_json::{Value as Json, json};
use webprobe_plan::Capability;

use crate::Error;
use crate::page::{CdpPage, OWN, Overflow, PageError, picked_list};

/// One screenshot request: exactly one scope, as the plan's one-of
/// refusal already guarantees. A rect is page coordinates.
pub enum Shot {
    Viewport,
    Full,
    Rect(f64, f64, f64, f64),
}

fn backend(error: Error) -> PageError {
    PageError::Backend(error)
}

/// The least a cast can cost: it only keeps a tab behind another drawn.
pub(crate) fn smallest_cast() -> Json {
    json!({ "format": "jpeg", "quality": 1, "maxWidth": 16, "maxHeight": 16 })
}

impl CdpPage {
    /// `style <locator> { props … }`: one row of property to computed
    /// value per matched element (`all=#true`), else the one match.
    pub(crate) fn read_style(
        &mut self,
        target: &str,
        props: &[String],
        pseudo: Option<&str>,
        all: bool,
    ) -> Result<Vec<Vec<(String, String)>>, PageError> {
        self.gate(Capability::Layout)?;
        let pseudo = pseudo.unwrap_or_default();
        let names = serde_json::to_string(props).map_err(|error| {
            PageError::Backend(Error::Protocol(format!("the style properties: {error}")))
        })?;
        let body = format!(
            "const cs=getComputedStyle(e,{pseudo:?});const out=[];\
             for(const p of {names}){{out.push(String(cs.getPropertyValue(p)).trim());}}\
             return out;"
        );
        let rows: Vec<Vec<String>> = self.over_matches(target, &body, all)?;
        for row in &rows {
            for (prop, value) in props.iter().zip(row) {
                if value.is_empty() {
                    return Err(PageError::StylePropUnknown(prop.clone(), target.to_owned()));
                }
            }
        }
        Ok(rows
            .into_iter()
            .map(|values| props.iter().cloned().zip(values).collect())
            .collect())
    }

    /// `box <locator>`: x, y, width and height in CSS pixels, per
    /// matched element (`all=#true`), else the one match.
    pub(crate) fn read_box(
        &mut self,
        target: &str,
        all: bool,
    ) -> Result<Vec<(f64, f64, f64, f64)>, PageError> {
        self.gate(Capability::Layout)?;
        let body = "const r=M(e,'getBoundingClientRect');return [r.x,r.y,r.width,r.height];";
        self.over_matches(target, body, all)
    }

    /// `overflow-x [<within>]`: scroll and client width and height of
    /// the page, or of the one element `within` names.
    pub(crate) fn read_overflow_x(&mut self, within: Option<&str>) -> Result<Overflow, PageError> {
        self.gate(Capability::Layout)?;
        let read: (f64, f64, f64, f64) = match within {
            Some(within) => self
                .over_matches(
                    within,
                    "return ['scrollWidth','clientWidth','scrollHeight','clientHeight'].map(k=>P(e,k));",
                    false,
                )?
                .pop()
                .ok_or_else(|| {
                    PageError::Backend(Error::Protocol(
                        "the overflow read answered no widths".into(),
                    ))
                })?,
            None => serde_json::from_value(self.evaluate_json(
                &"(function(){const D=DOC,s=D.scrollingElement||D.documentElement;\
                  return JSON.stringify([s.scrollWidth,s.clientWidth,s.scrollHeight,s.clientHeight]);})()"
                    .replacen("DOC", &self.doc_expr(), 1),
            )?)
            .map_err(|error| {
                PageError::Backend(Error::Protocol(format!("the overflow read: {error}")))
            })?,
        };
        Ok(Overflow {
            scroll_width: read.0.round() as u64,
            client_width: read.1.round() as u64,
            scroll_height: read.2.round() as u64,
            client_height: read.3.round() as u64,
        })
    }

    /// `hit-test <x> <y>`: the element one viewport point hits, as its
    /// record. Nothing at the point is an error, never a null capture.
    pub(crate) fn hit_test(&mut self, x: f64, y: f64) -> Result<Vec<(String, String)>, PageError> {
        self.gate(Capability::Layout)?;
        let script = format!(
            "(function(){{{OWN}const e=document.elementFromPoint({x},{y});\
             if(!e)return JSON.stringify({{z:1}});\
             const t=(P(e,'textContent')||\"\").replace(/\\s+/g,\" \").trim();\
             return JSON.stringify({{tag:P(e,'tagName').toLowerCase(),\
             id:P(e,'id')||\"\",testid:M(e,'getAttribute','data-testid')||\"\",text:t}});}})()"
        );
        let read = self.on_page(|page| page.evaluate_json(&script))?;
        if read.get("z").is_some() {
            return Err(PageError::HitTestEmpty(x, y));
        }
        let text = |key: &str| {
            read.get(key)
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        Ok(vec![
            ("tag".to_owned(), text("tag")),
            ("id".to_owned(), text("id")),
            ("testid".to_owned(), text("testid")),
            ("text".to_owned(), text("text")),
        ])
    }

    /// `cls`: the cumulative layout shift so far, from the buffered
    /// observer the driver armed at page open — the timeline's own
    /// buffer answers nothing on the verified builds. Shifts whose
    /// sources intersect an `elide` locator are left out of the sum.
    /// The record of movement is the page's own and holds nothing of a
    /// frame's, so inside one it would answer that nothing moved.
    fn whole_page(&self) -> Result<(), PageError> {
        if self.frames.is_empty() {
            return Ok(());
        }
        Err(PageError::CapabilityRefused(
            "movement reads inside in-frame",
        ))
    }

    pub(crate) fn read_cls(&mut self, elide: &[String]) -> Result<f64, PageError> {
        self.gate(Capability::Layout)?;
        self.whole_page()?;
        // A shift is told of once the frame it happened in is drawn: a
        // read right behind what moved the page would answer without it.
        self.next_frame()?;
        let (selectors, matched) = self.elide_sets(elide)?;
        let sum = "const skip=new Set();\
             for(const s of {selectors}){for(const e of document.querySelectorAll(s)){skip.add(e);}}\
             for(const e of matched){skip.add(e);}\
             let sum=0;const shifts=window.__webprobeShifts||[];\
             if(window.__webprobeShiftsDue)window.__webprobeShiftsDue();\
             for(const entry of shifts){\
             if(entry.h)continue;\
             let elided=false;\
             for(const node of (entry.s||[])){\
             if(skip.has(node)){elided=true;break;}}\
             if(!elided)sum+=entry.v;}\
             return JSON.stringify({cls:sum});"
            .replace("{selectors}", &selectors);
        let read = if matched.is_empty() {
            let script = format!("(function(){{const matched=[];{sum}}})()");
            self.evaluate_json(&script)?
        } else {
            // The matched elements join as the call's own arguments:
            // membership needs their identity, and no handle stays
            // behind on the page.
            self.ax_call_over(&matched, &sum)?
        };
        read.get("cls").and_then(Json::as_f64).ok_or_else(|| {
            PageError::Backend(Error::Protocol("the cls read answered no score".into()))
        })
    }

    /// The elision sets an elide-carrying read needs: the plain
    /// selectors as a JSON array body, and the AX/DOM-matched elements
    /// as remote objects whose identity the elision matches. An elide
    /// locator that matches nothing elides nothing.
    fn elide_sets(&mut self, elide: &[String]) -> Result<(String, Vec<String>), PageError> {
        let mut selectors = String::new();
        let mut matched: Vec<String> = Vec::new();
        for locator in elide {
            if self.is_ax(locator) {
                let (backends, _) = self.ax_soft(locator)?;
                for backend in backends {
                    matched.push(self.ax_object(backend)?);
                }
            } else if self.is_dom(locator) {
                for object in self.dom_soft_objects(locator)? {
                    matched.push(object);
                }
            } else {
                match self.parts(locator)? {
                    (_, quoted, None) => selectors.push_str(&format!("{quoted},")),
                    (_, quoted, Some(at)) => matched.extend(self.object_of(&format!(
                        "document.querySelectorAll({quoted})[{}]||null",
                        at - 1
                    ))?),
                }
            }
        }
        Ok((format!("[{selectors}]"), matched))
    }

    /// `stability arm`: open the jump observation window. The
    /// instrument itself is the driver's own (below); the arm only
    /// drops what the window held, so the reads that follow report
    /// jumps since here.
    pub(crate) fn stability_arm(&mut self) -> Result<(), PageError> {
        self.gate(Capability::Layout)?;
        self.whole_page()?;
        let script = "(function(){const S=window.__webprobeStability;\
             if(!S)return JSON.stringify({missing:1});\
             S.arm();return JSON.stringify({armed:1});})()";
        let read = self.evaluate_json(script)?;
        if read.get("armed").is_none() {
            return Err(PageError::Backend(Error::Protocol(
                "the stability instrument is not on this page".into(),
            )));
        }
        Ok(())
    }

    /// `stability`: drain the per-element jump events the instrument
    /// buffered, eliding the jumps of the elements the locators name.
    /// The drain empties the window, so each read answers only the
    /// jumps since the last one.
    pub(crate) fn read_stability(
        &mut self,
        elide: &[String],
    ) -> Result<Vec<crate::page::StabilityJump>, PageError> {
        self.gate(Capability::Layout)?;
        self.whole_page()?;
        // The instrument looks once a frame.
        self.next_frame()?;
        let (selectors, matched) = self.elide_sets(elide)?;
        let drain = "const S=window.__webprobeStability;\
             if(!S)return JSON.stringify({missing:1});\
             const skip=new Set();\
             for(const s of {selectors}){for(const e of document.querySelectorAll(s)){skip.add(e);}}\
             for(const e of matched){skip.add(e);}\
             const out=[];\
             for(const ev of S.events){\
             if(skip.has(ev.e))continue;\
             out.push([ev.n,ev.d,ev.f[0],ev.f[1]]);}\
             const truncated=S.truncated?1:0;\
             S.events.length=0;S.truncated=false;\
             return JSON.stringify({v:out,t:truncated});"
            .replace("{selectors}", &selectors);
        let read = if matched.is_empty() {
            let script = format!("(function(){{const matched=[];{drain}}})()");
            self.evaluate_json(&script)?
        } else {
            self.ax_call_over(&matched, &drain)?
        };
        if read.get("missing").is_some() {
            return Err(PageError::Backend(Error::Protocol(
                "the stability instrument is not on this page".into(),
            )));
        }
        if read.get("t").and_then(Json::as_i64) == Some(1) {
            return Err(PageError::StabilityTruncated(crate::page::STABILITY_CAP));
        }
        let rows = read
            .get("v")
            .and_then(Json::as_array)
            .ok_or_else(|| {
                PageError::Backend(Error::Protocol(
                    "the stability read answered no events".into(),
                ))
            })?
            .iter()
            .map(|row| {
                let field = |at: usize| row.get(at);
                let name = field(0)
                    .and_then(Json::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let distance = field(1).and_then(Json::as_f64).unwrap_or_default();
                let from = field(2).and_then(Json::as_u64).unwrap_or_default();
                let to = field(3).and_then(Json::as_u64).unwrap_or_default();
                crate::page::StabilityJump {
                    name,
                    distance,
                    from_frame: from,
                    to_frame: to,
                }
            })
            .collect();
        Ok(rows)
    }

    /// The capture freeze: CSS animations and transitions hold their
    /// non-animated state, so every capture answers the same pixels.
    /// `animation: none` is deterministic; a pause would freeze the
    /// clock wherever it happened to be.
    const FREEZE_RULE: &str =
        "*,*::before,*::after{animation:none !important;transition:none !important}";

    /// `screenshot`: the PNG bytes of one scope. Target and rect clips
    /// are page coordinates; the caller masks and gates the bytes.
    /// With `freeze_animations`, the freeze rule stands for the capture
    /// and withdraws after it.
    pub(crate) fn screenshot(&mut self, shot: &Shot) -> Result<Vec<u8>, PageError> {
        self.gate(Capability::Paint)?;
        self.capture(shot)
    }

    /// Hold the page's animations and transitions at their non-animated
    /// state, or let them go again. The rule is a sheet of webprobe's own
    /// world, which no page CSP is asked about. It stands among the
    /// document's adopted sheets meanwhile, where the page can see it and
    /// take it off; it is emptied as it goes, so a copy the page kept holds
    /// nothing. The document takes it off itself as it is left: one kept for
    /// `back` would else come back held.
    pub(crate) fn freeze(&mut self, hold: bool) -> Result<(), PageError> {
        self.gate(Capability::Paint)?;
        self.gate(Capability::Animations)?;
        // An element's id is a name of the window too, of any world: only a
        // property of the window's own is webprobe's.
        let free = "if(Object.hasOwn(globalThis,'wpLetGo'))globalThis.wpLetGo();";
        let script = if hold {
            format!(
                "(()=>{{{free}const sheet=new CSSStyleSheet();sheet.replaceSync('{}');\
                 document.adoptedStyleSheets=[...document.adoptedStyleSheets,sheet];\
                 const left=event=>{{if(event.isTrusted)go();}};\
                 const go=()=>{{removeEventListener('pagehide',left,true);delete globalThis.wpLetGo;\
                 sheet.replaceSync('');\
                 document.adoptedStyleSheets=document.adoptedStyleSheets.filter(one=>one!==sheet)}};\
                 Object.defineProperty(globalThis,'wpLetGo',{{value:go,configurable:true}});\
                 addEventListener('pagehide',left,true)}})()",
                Self::FREEZE_RULE
            )
        } else {
            format!("(()=>{{{free}}})()")
        };
        let params = json!({ "expression": script, "returnByValue": true });
        let page = self.session()?;
        let answer = page
            .evaluate_in_world(params, crate::session::CALL_TIMEOUT)
            .map_err(backend)?;
        crate::session::value_of(&answer, page.transport())
            .map_err(backend)?
            .map(drop)
            .map_err(|threw| {
                PageError::Backend(Error::Protocol(format!(
                    "the page's animations could not be held, or let go: {threw}"
                )))
            })
    }

    /// Whether an area in page coordinates lies whole in the window.
    fn in_window(&mut self, x: f64, y: f64, width: f64, height: f64) -> bool {
        let script = "JSON.stringify([window.scrollX,window.scrollY,\
                      document.documentElement.clientWidth,window.innerHeight])";
        let read = self
            .on_page(|page| page.evaluate_json(script))
            .unwrap_or_default();
        let at = |index: usize| read.get(index).and_then(Json::as_f64);
        let (Some(left), Some(top), Some(wide), Some(high)) = (at(0), at(1), at(2), at(3)) else {
            return false;
        };
        x >= left && y >= top && x + width <= left + wide && y + height <= top + high
    }

    /// Give the page back the scrollbar a capture past its window took:
    /// the browser leaves it off until the window's size changes. Its
    /// height, since a page's layouts turn on the width.
    pub(crate) fn settle_window(&mut self) -> Result<(), PageError> {
        if !std::mem::take(&mut self.beyond) {
            return Ok(());
        }
        let viewport = self.context().and_then(|context| context.viewport.clone());
        let session = self.session()?;
        let set = |width: u64, height: u64, dpr: Option<&str>| {
            session
                .call(
                    "Emulation.setDeviceMetricsOverride",
                    crate::context::viewport_param(width, height, dpr),
                )
                .map_err(backend)
        };
        match viewport {
            Some((width, height, dpr)) => {
                set(width, height + 1, dpr.as_deref())?;
                set(width, height, dpr.as_deref())?;
            }
            None => {
                let read = session
                    .call("Page.getLayoutMetrics", json!({}))
                    .map_err(backend)?;
                let size = |key: &str| {
                    let at = format!("/cssLayoutViewport/{key}");
                    read.pointer(&at).and_then(Json::as_u64)
                };
                if let (Some(width), Some(height)) = (size("clientWidth"), size("clientHeight")) {
                    set(width, height + 1, None)?;
                    session
                        .call("Emulation.clearDeviceMetricsOverride", json!({}))
                        .map_err(backend)?;
                }
            }
        }
        Ok(())
    }

    /// The frames of another origin that would show in an area of the page, or
    /// in all of it, and that no part of is in the window, by id or origin:
    /// the browser draws none of them. One nobody would see there anyway is
    /// left out; those in a closed shadow root or in a frame of another
    /// origin itself are not told of, nor what an `object` or an `embed`
    /// shows. Of one larger than some 1.3 times the window (measured)
    /// the browser draws a part.
    fn undrawn_in(&mut self, area: Option<[f64; 4]>) -> Vec<String> {
        let area = area.map_or("null".to_owned(), |area| json!(area).to_string());
        let script = format!(
            "(()=>{{{OWN}{place}const out=[],W=window,T=document.documentElement,X=W.scrollX,Y=W.scrollY,\
             A={area}||[0,0,T.scrollWidth,T.scrollHeight],seen=[0,0,T.clientWidth,W.innerHeight],\
             wide=W.innerWidth*1.3,high=W.innerHeight*1.3;\
             const cut=(a,b)=>{{const l=Math.max(a[0],b[0]),t=Math.max(a[1],b[1]);\
             return[l,t,Math.min(a[0]+a[2],b[0]+b[2])-l,Math.min(a[1]+a[3],b[1]+b[3])-t];}};\
             const has=b=>b[2]>=2&&b[3]>=2,box=n=>{{const r=M(n,'getBoundingClientRect');return[r.x,r.y,r.width,r.height];}};\
             const shown=k=>{{const w=P(k,'ownerDocument').defaultView;let b=box(k),\
             at=w.getComputedStyle(k).position;if(!M(k,'checkVisibility',{{opacityProperty:true,visibilityProperty:true}}))return[0,0,0,0];\
             for(let n=k;n=P(n,'assignedSlot')||P(n,'parentElement')||M(n,'getRootNode').host;){{\
             const s=w.getComputedStyle(n),holds=s.transform!=='none';\
             if(n===P(n,'ownerDocument').documentElement||n===P(n,'ownerDocument').body)break;\
             if(at==='fixed'&&!holds||at==='absolute'&&s.position==='static'&&!holds)continue;\
             if(s.overflowX!=='visible'||s.overflowY!=='visible')b=cut(b,box(n));at=s.position;}}return b;}};\
             const look=(root,up)=>{{for(const k of root.querySelectorAll('*')){{\
             const s=P(k,'shadowRoot');if(s)look(s,up);\
             if(!/^i?frame$/i.test(P(k,'tagName')))continue;\
             const b=up(shown(k)),src=P(k,'src');let d=P(k,'contentDocument');if(!has(b))continue;\
             if(d&&src&&P(k,'loading')==='lazy'&&src!=='about:blank'&&P(d,'URL')==='about:blank')d=null;\
             if(d){{const t=through(k),i=[0,0,P(k,'clientWidth'),P(k,'clientHeight')];\
             look(d,q=>{{q=cut(q,i);return has(q)?cut(up(t.box(...q)),b):q;}});continue;}}\
             const asked=cut(b,[A[0]-X,A[1]-Y,A[2],A[3]]),here=cut(asked,seen),part=has(cut(b,seen));\
             if(!has(asked)||part&&(b[2]<=wide&&b[3]<=high||here[2]>=asked[2]-1&&here[3]>=asked[3]-1))continue;\
             let o='';try{{o=new URL(src,P(k,'baseURI')).host;}}catch(_){{}}\
             const id=P(k,'id');out.push('iframe'+(id&&id.length<=200?'#'+id:o?' of '+o:'')+(part?' (a part)':''));}}}};\
             look(document,b=>b);return JSON.stringify(out);}})()",
            place = crate::page::FRAME_PLACE,
        );
        self.on_page(|page| page.evaluate_json(&script))
            .ok()
            .and_then(|read| serde_json::from_value(read).ok())
            .unwrap_or_default()
    }

    /// The PNG bytes of exactly one scope. The browser draws a frame of
    /// another origin only within the page's window, so what a block in one
    /// shows is brought there for the capture and the page put back. A picture
    /// of the page itself is taken where the page stands, and the frames that
    /// are blank in it are told of.
    fn capture(&mut self, shot: &Shot) -> Result<Vec<u8>, PageError> {
        self.undrawn.clear();
        if !self.is_abroad() {
            let area = match shot {
                Shot::Viewport => return self.capture_bare(shot),
                Shot::Full => None,
                Shot::Rect(x, y, width, height) => Some([*x, *y, *width, *height]),
            };
            self.undrawn = self.undrawn_in(area);
            return self.capture_bare(shot);
        }
        let Shot::Rect(x, y, width, height) = shot else {
            return self.capture_bare(shot);
        };
        let moved = !self.in_window(*x, *y, *width, *height);
        let held = if moved {
            let script = format!(
                "(()=>{{const w=window,d=document.documentElement,p=[w.scrollX,w.scrollY];\
                 w.scrollTo({{left:{x}+{width}/2-d.clientWidth/2,top:{y}+{height}/2-w.innerHeight/2,\
                 behavior:'instant'}});return JSON.stringify(p);}})()"
            );
            Some(self.on_page(|page| page.evaluate_json(&script))?)
        } else {
            None
        };
        let answer = if moved && !self.in_window(*x, *y, *width, *height) {
            Err(PageError::ScreenshotFailed(format!(
                "the area is {width}x{height}, larger than the window, and the browser draws a \
                 frame of another origin only within it: a larger viewport shows it whole"
            )))
        } else {
            self.next_frame()
                .and_then(|()| self.next_frame())
                .and_then(|()| self.capture_bare(shot))
        };
        if let Some(held) = held {
            let back = format!(
                "(p=>{{window.scrollTo({{left:p[0],top:p[1],behavior:'instant'}});return '1';}})({held})"
            );
            self.on_page(|page| page.evaluate_json(&back))?;
        }
        answer
    }

    fn capture_bare(&mut self, shot: &Shot) -> Result<Vec<u8>, PageError> {
        let mut params = json!({ "format": "png" });
        match shot {
            Shot::Viewport => {}
            Shot::Full => params["captureBeyondViewport"] = json!(true),
            Shot::Rect(x, y, width, height) => {
                // The browser refuses it as a fault of its own.
                if *width <= 0.0 || *height <= 0.0 {
                    return Err(PageError::ScreenshotFailed(format!(
                        "the area is {width}x{height}, so there is nothing to show; an element \
                         that is not displayed has no size"
                    )));
                }
                params["clip"] =
                    json!({ "x": x, "y": y, "width": width, "height": height, "scale": 1.0 });
                // Past the window the browser lays the page out without
                // its scrollbar, and what is centred moves; within it, it
                // shows the page as it stands.
                if !self.in_window(*x, *y, *width, *height) {
                    params["captureBeyondViewport"] = json!(true);
                }
            }
        }
        // In a person's browser the page is a tab behind theirs. Awake as
        // it is kept, chromium stops drawing it after a second or two and
        // the capture waits for a frame that never comes; one it casts, it
        // draws.
        let behind = self.driver.owned().is_some();
        self.beyond |= params.get("captureBeyondViewport").is_some();
        let session = self.session()?;
        if behind {
            session
                .call("Page.startScreencast", smallest_cast())
                .map_err(backend)?;
        }
        // Of a document that goes meanwhile the browser mostly answers
        // nothing.
        let transport = session.transport();
        let stands = transport.documents(&session.session_id);
        // Refused while another document takes the place of the one asked:
        // the same capture answers a moment later.
        let asked = std::time::Instant::now();
        let answer = loop {
            let answer = transport.call_at(
                "Page.captureScreenshot",
                params.clone(),
                &session.session_id,
                stands,
                session.patience(),
            );
            match answer {
                Err(error)
                    if error.to_string().contains("Not attached to an active page")
                        && asked.elapsed() < std::time::Duration::from_secs(2) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                answer => break answer,
            }
        };
        if behind {
            let _ = session.call("Page.stopScreencast", json!({}));
        }
        let answer = answer.map_err(backend)?;
        let encoded = answer
            .get("data")
            .and_then(Json::as_str)
            .ok_or_else(|| PageError::ScreenshotFailed("the browser answered no image".into()))?;
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| PageError::ScreenshotFailed("the answered image did not decode".into()))?;
        Ok(bytes)
    }

    /// One element's box in page coordinates: the viewport box plus the
    /// scroll offsets, the coordinate space a clip captures in.
    pub(crate) fn read_page_box(
        &mut self,
        target: &str,
        all: bool,
        from_window: bool,
    ) -> Result<Vec<(f64, f64, f64, f64)>, PageError> {
        self.gate(Capability::Layout)?;
        // One element is brought into view where a box or a frame of its own
        // scrolls it out: at its place there lies something else.
        let show = "const by=(a,z,from,size)=>z-a<=size+1?(a<from-1?a-from:z>from+size+1?z-from-size:0)\
                    :z<=from||a>=from+size?a-from:0;\
                    for(let n=e;n;){const d=P(n,'ownerDocument'),w=d.defaultView,s=d.scrollingElement;\
                    for(let c=P(n,'parentElement');c&&c!==s&&c!==d.body&&c!==d.documentElement;c=P(c,'parentElement')){\
                    const o=w.getComputedStyle(c);if(o.overflowX==='visible'&&o.overflowY==='visible')continue;\
                    const r=M(n,'getBoundingClientRect'),b=M(c,'getBoundingClientRect');\
                    const x=by(r.left,r.right,b.left+P(c,'clientLeft'),P(c,'clientWidth')),\
                    y=by(r.top,r.bottom,b.top+P(c,'clientTop'),P(c,'clientHeight'));\
                    if(x||y)M(c,'scrollBy',{left:x,top:y,behavior:'instant'});}\
                    if(w===w.parent)break;const k=w.frameElement,r=M(n,'getBoundingClientRect');\
                    w.scrollBy({left:by(r.left,r.right,0,P(s||d.documentElement,'clientWidth')),\
                    top:by(r.top,r.bottom,0,P(s||d.documentElement,'clientHeight')),behavior:'instant'});if(!k)break;n=k;}";
        let show = if all { "" } else { show };
        // A frame counts from its own content: its place, border, padding and
        // transforms are followed up the frame chain, and of a box in a turned
        // one the box around it answers.
        // An element with `display: contents` is where what it holds is.
        let place = "for(let w=P(e,'ownerDocument').defaultView;w!==w.parent&&w.frameElement;w=w.parent)\
                     if(through(w.frameElement).odd)return null;let r=M(e,'getBoundingClientRect');\
                     if(getComputedStyle(e).display==='contents'){const g=P(e,'ownerDocument').createRange();\
                     g.selectNodeContents(e);r=g.getBoundingClientRect();}let x=r.x,y=r.y,W=r.width,H=r.height,\
                     w=P(e,'ownerDocument').defaultView;\
                     while(w!==w.parent&&w.frameElement){[x,y,W,H]=through(w.frameElement).box(x,y,W,H);w=w.parent;}";
        let abroad = self.is_abroad();
        let end = if from_window || abroad {
            "return [x,y,W,H];"
        } else {
            "return [x+(window.scrollX||0),y+(window.scrollY||0),W,H];"
        };
        let body = format!("{}{show}{place}{end}", crate::page::FRAME_PLACE);
        let found: Vec<Option<_>> = self.over_matches(target, &body, all)?;
        let Some(found) = found.into_iter().collect::<Option<Vec<_>>>() else {
            return Err(crate::page::unplaced());
        };
        if !abroad {
            return Ok(found);
        }
        found
            .into_iter()
            .map(|found| self.box_outside(found, !all, !from_window))
            .collect()
    }

    /// `eval`: run one script and answer its JSON text. The size bound
    /// is the caller's to judge; the time bound rides the deadline.
    /// Under the light class the script runs inside the layout-API
    /// tripwire: a layout read inside it refuses the step instead of
    /// answering a number no layout engine produced.
    pub(crate) fn eval_script(
        &mut self,
        script: &str,
        timeout: Duration,
    ) -> Result<String, PageError> {
        self.gate(Capability::Js)?;
        if let Some(owned) = self.driver.owned() {
            owned.refuse_cookies(script)?;
        }
        let quoted = serde_json::to_string(script).map_err(|error| {
            PageError::Backend(Error::Protocol(format!("the eval script: {error}")))
        })?;
        // Full awaits a thenable answer within the same bound, as a
        // frame-aligned read needs. Light's layout tripwire stands only
        // while the script runs synchronously, so a thenable answer there
        // is refused by name rather than read after the tripwire is down.
        let expression = if self.light() {
            format!(
                "(function(v){{if(v!==null&&typeof v==='object'&&typeof v.then==='function')\
                 throw new Error('{ASYNC_ON_LIGHT}');return JSON.stringify(v);}})({})",
                crate::tripwire::wrap(&quoted)
            )
        } else {
            format!(
                "Promise.resolve(eval({quoted})).then(function(v){{return JSON.stringify(v);}})"
            )
        };
        let page = self.page_mut()?.clone();
        let answer = page
            .call_within(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": !self.light(),
                }),
                timeout,
            )
            .map_err(|error| deadline(error, "the eval", timeout))?;
        if let Some(details) = answer.get("exceptionDetails") {
            let text = details
                .get("exception")
                .and_then(|exception| exception.get("description"))
                .or_else(|| details.get("text"))
                .and_then(Json::as_str)
                .unwrap_or("an unnamed exception");
            if self.light()
                && let Some(api) = crate::tripwire::tripped(text)
            {
                return Err(PageError::EvalLayoutRead(api));
            }
            if self.light() && text.contains(ASYNC_ON_LIGHT) {
                return Err(PageError::EvalFailed(
                    "the script answered a promise; light evaluates synchronously, so an \
                     asynchronous read runs on class full"
                        .to_owned(),
                ));
            }
            return Err(PageError::EvalFailed(text.to_owned()));
        }
        match answer.pointer("/result/value") {
            Some(Json::String(text)) => Ok(text.clone()),
            _ => Err(PageError::EvalFailed(
                "the script answered a value json cannot carry".to_owned(),
            )),
        }
    }

    /// `init-script`: install on the current context's pages from here
    /// on, and on the current page now, should one be open.
    pub(crate) fn add_init_script(&mut self, script: &str) -> Result<(), PageError> {
        self.gate(Capability::Js)?;
        if let Some(owned) = self.driver.owned() {
            owned.refuse_cookies(script)?;
        }
        if let Some(context) = self.context_mut() {
            context.init_scripts.push(script.to_owned());
        }
        for page in self.session.clone().into_iter().chain(self.beside()) {
            page.call_all(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": script }),
            )
            .map_err(PageError::Backend)?;
        }
        Ok(())
    }

    /// Run `body` over one locator's matches, returning each match's
    /// answer. With `all` the locator's every match answers; without
    /// it, exactly one must. The body sees `e` bound and `n` the match
    /// count, as the other read paths' bodies do.
    fn over_matches<T>(&mut self, target: &str, body: &str, all: bool) -> Result<Vec<T>, PageError>
    where
        T: serde::de::DeserializeOwned,
    {
        if self.is_ax(target) {
            let (matched, count) = if all {
                self.ax_every(target)?
            } else {
                let (backend, count) = self.ax_single(target)?;
                (vec![backend], count)
            };
            let mut answers = Vec::new();
            for backend in matched {
                answers.push(self.ax_body(backend, count, body)?);
            }
            let read = json!({ "v": answers });
            return serde_json::from_value(read["v"].clone()).map_err(|error| {
                PageError::Backend(Error::Protocol(format!("the read: {error}")))
            });
        }
        if self.is_dom(target) {
            let (objects, count) = if all {
                let objects = self.dom_soft_objects(target)?;
                let count = objects.len() as u64;
                (objects, count)
            } else {
                let (object, count) = self.dom_single_object(target)?;
                (vec![object], count)
            };
            let mut answers = Vec::new();
            for object in &objects {
                answers.push(self.object_body(object, count, body)?);
            }
            let read = json!({ "v": answers });
            return serde_json::from_value(read["v"].clone()).map_err(|error| {
                PageError::Backend(Error::Protocol(format!("the read: {error}")))
            });
        }
        let (_, selector, ordinal) = self.parts(target)?;
        let script = format!(
            "(function(){{const D={doc};const l=D.querySelectorAll({selector});const N=l.length;\
             if(N===0)return JSON.stringify({{z:1,n:N}});\
             if({one}&&N>1)return JSON.stringify({{a:1,n:N}});\
             if(N<{at})return JSON.stringify({{z:1,n:N}});\
             {OWN}const out=[];for(const e of {list}){{const n=N;\
             out.push((function(){{{body}}})(e));}}\
             return JSON.stringify({{v:out,n:N}});}})()",
            doc = self.doc_expr(),
            one = !all && ordinal.is_none(),
            list = picked_list("l", ordinal),
            at = ordinal.unwrap_or(1),
        );
        let read = self.evaluate_json(&script)?;
        self.resolved(target, &read)?;
        serde_json::from_value(read.get("v").cloned().ok_or_else(|| {
            PageError::Backend(Error::Protocol("the read answered no rows".into()))
        })?)
        .map_err(|error| PageError::Backend(Error::Protocol(format!("the read: {error}"))))
    }
}

/// A call deadline inside a step's own bound is the step timing out.
fn deadline(error: Error, what: &str, timeout: Duration) -> PageError {
    match error {
        Error::CallDeadline(_) => PageError::TimedOut(what.to_owned(), timeout.as_millis() as u64),
        other => PageError::Backend(other),
    }
}

/// The layout-shift observer, installed on every document a page with
/// layout loads: `performance.getEntriesByType` answers nothing for
/// layout shift, so the driver keeps its own buffered collection.
/// The marker light's eval throws when a script answers a thenable.
const ASYNC_ON_LIGHT: &str = "__webprobeAsyncOnLight__";

const LAYOUT_SHIFT_OBSERVER: &str = "(function(){\
             if(Object.hasOwn(window,'__webprobeShifts'))return;\
             const shifts=[];\
             const take=function(entries){for(const e of entries){\
             shifts.push({v:e.value,h:e.hadRecentInput,\
             s:(e.sources||[]).map(function(x){return x.node;})});}};\
             try{const o=new PerformanceObserver(function(list){take(list.getEntries());});\
             o.observe({type:'layout-shift',buffered:true});\
             Object.defineProperty(window,'__webprobeShiftsDue',\
             {value:function(){take(o.takeRecords());}});\
             }catch(_e){}\
             Object.defineProperty(window,'__webprobeShifts',{value:shifts});})();";

/// The jump instrument a `stability` read drains: one event per element
/// that moved a whole CSS pixel between frames, capped so a full buffer
/// refuses the read rather than report a silent prefix.
fn stability_observer() -> String {
    const CAP: usize = crate::page::STABILITY_CAP;
    format!(
        "(function(){{\
             if(Object.hasOwn(window,'__webprobeStability'))return;{OWN}\
             const events=[];\
             const S={{\
             arm:function(){{events.length=0;S.truncated=false;}},\
             events:events,truncated:false}};\
             Object.defineProperty(window,'__webprobeStability',{{value:S}});\
             let frame=0;let seen=new WeakMap();\
             function name(el){{\
             const i=P(el,'id');if(i)return'#'+i;\
             const t=M(el,'getAttribute','data-testid');if(t)return'testid='+t;\
             return P(el,'tagName').toLowerCase();}}\
             function tick(){{\
             frame+=1;const sx=window.scrollX||0,sy=window.scrollY||0;\
             const all=document.body?document.body.querySelectorAll('*'):[];\
             const next=new WeakMap();\
             for(const el of all){{\
             const r=M(el,'getBoundingClientRect');if(!r.width&&!r.height)continue;\
             const x=r.x+sx,y=r.y+sy;next.set(el,[x,y]);\
             const p=seen.get(el);if(!p)continue;\
             const d=Math.max(Math.abs(x-p[0]),Math.abs(y-p[1]));\
             if(d>=1){{\
             if(events.length>={CAP}){{S.truncated=true;}}\
             else{{events.push({{n:name(el),d:Math.round(d*10)/10,\
             f:[frame-1,frame],e:el}});}}}}}}\
             seen=next;requestAnimationFrame(tick);}}\
             if(window.requestAnimationFrame)requestAnimationFrame(tick);}})();"
    )
}

/// Install the layout instruments on a page's session: on the document
/// it holds now and on every document it navigates to.
pub(crate) fn install_layout_observers(page: &crate::session::Session) -> Result<(), PageError> {
    for source in layout_observer_sources() {
        page.evaluate_in_world(
            json!({ "expression": source, "returnByValue": true }),
            crate::session::CALL_TIMEOUT,
        )
        .map_err(backend)?;
        page.call(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": source, "worldName": crate::session::WORLD }),
        )
        .map_err(backend)?;
    }
    Ok(())
}

/// The layout-shift observer and the stability instrument, as scripts.
pub(crate) fn layout_observer_sources() -> [String; 2] {
    [LAYOUT_SHIFT_OBSERVER.to_owned(), stability_observer()]
}

/// Install init scripts on a page's session, for every document it
/// loads from here on.
pub(crate) fn install_init_scripts(
    page: &crate::session::Session,
    scripts: &[String],
) -> Result<(), PageError> {
    for script in scripts {
        page.call(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": script }),
        )
        .map_err(backend)?;
    }
    Ok(())
}
