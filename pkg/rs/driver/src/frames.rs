//! The documents the `in-frame` blocks opened, and the frames of other
//! origins among them: entering one, and what a step asks of the
//! documents around it.

use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};
use webprobe_plan::Capability;

use crate::Error;
use crate::page::{CdpPage, OWN, PageError, frame_gone, frame_mark};
use crate::session::Session;

/// How often a frame still on its way is looked at.
const POLL: Duration = Duration::from_millis(50);
/// How long a frame may take to have the focus its element was given.
const FOCUS_CAP: Duration = Duration::from_secs(1);

/// The documents of the `in-frame` blocks the walk is inside, the current
/// one last.
#[derive(Default)]
pub(crate) struct Nest {
    /// Each a JS expression naming a Document.
    docs: Vec<String>,
    /// Those of other origins than what holds them, outermost first.
    abroad: Vec<Abroad>,
}

/// A frame of another origin than the document that holds it.
#[derive(Clone)]
struct Abroad {
    /// Its place among the documents.
    at: usize,
    /// The frame as a page of its own: the session that serves it, and
    /// webprobe's world in the one document it was entered on.
    page: Session,
    /// The frame's element, an object of the holding document's world, and
    /// the session that document is served by.
    owner: String,
    holder: Session,
}

impl Nest {
    pub(crate) fn is_empty(&self) -> bool {
        self.docs.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.docs.len()
    }

    pub(crate) fn last(&self) -> Option<&String> {
        self.docs.last()
    }

    pub(crate) fn push(&mut self, doc: String) {
        self.docs.push(doc);
    }

    pub(crate) fn pop(&mut self) {
        self.docs.pop();
        if self
            .abroad
            .last()
            .is_some_and(|frame| frame.at >= self.docs.len())
            && let Some(left) = self.abroad.pop()
        {
            let _ = left.holder.transport().send(
                "Runtime.releaseObject",
                json!({ "objectId": left.owner }),
                Some(&left.holder.session_id),
            );
        }
    }

    pub(crate) fn clear(&mut self) {
        while !self.is_empty() {
            self.pop();
        }
    }

    /// The page of the innermost frame of another origin, if any.
    pub(crate) fn abroad(&self) -> Option<&Session> {
        self.abroad.last().map(|frame| &frame.page)
    }

    /// Whether the current document is that frame's own, and no frame of
    /// its origin inside it.
    pub(crate) fn at_border(&self) -> bool {
        self.abroad
            .last()
            .is_some_and(|frame| frame.at + 1 == self.docs.len())
    }
}

/// One try to enter a frame of another origin.
enum Entry {
    Entered,
    /// Its document is not there yet.
    Coming,
}

/// Where a point of a frame lies in the document around it.
struct Outside {
    x: f64,
    y: f64,
    /// Whether that is in the window.
    seen: bool,
    /// What lies there over the frame.
    cover: Option<String>,
}

/// `out(p)`: a point of the frame's window in the window of the document
/// that holds its element `e`.
const OUT: &str = "const W0=P(e,'ownerDocument').defaultView;\
    const out=p=>{const f=M(e,'getBoundingClientRect'),c=W0.getComputedStyle(e);\
    return[f.left+(P(e,'clientLeft')+parseFloat(c.paddingLeft)+p[0])*(f.width/P(e,'offsetWidth')||1),\
    f.top+(P(e,'clientTop')+parseFloat(c.paddingTop)+p[1])*(f.height/P(e,'offsetHeight')||1)];};\
    if(!P(e,'isConnected'))return JSON.stringify({g:1});";

impl CdpPage {
    /// What serves the document the walk is in: the page, or the frame of
    /// another origin the block entered.
    pub(crate) fn here(&mut self) -> Result<Session, PageError> {
        match self.frames.abroad() {
            Some(page) => Ok(page.clone()),
            None => self.page_mut().cloned(),
        }
    }

    /// Whether the walk is in a frame of another origin.
    pub(crate) fn is_abroad(&self) -> bool {
        self.frames.abroad().is_some()
    }

    /// Ask something of the page itself, whatever frame the walk is in.
    pub(crate) fn on_page<T>(&mut self, ask: impl FnOnce(&mut Self) -> T) -> T {
        let frames = std::mem::take(&mut self.frames);
        let answer = ask(self);
        self.frames = frames;
        answer
    }

    /// Enter the frame `target` matches, once its document has come.
    pub(crate) fn enter(&mut self, target: &str, timeout: Duration) -> Result<(), PageError> {
        let until = Instant::now() + timeout;
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            let left = until.saturating_duration_since(Instant::now());
            // The blank document a frame begins with is of the page's own
            // origin, whatever the one to come is of.
            let went = match self.enter_frame_element(target) {
                Ok(()) => match self.frame_arrived(target, left) {
                    Err(PageError::PageThrew(why)) if frame_gone(&why).is_some() => {
                        self.frames.pop();
                        true
                    }
                    Err(error) => {
                        self.frames.pop();
                        return Err(error);
                    }
                    Ok(()) => return Ok(()),
                },
                Err(PageError::FrameElsewhere(_)) => match self.enter_abroad(target)? {
                    Entry::Entered => return Ok(()),
                    Entry::Coming => false,
                },
                Err(PageError::PageThrew(why)) if frame_gone(&why) == Some(target) => true,
                Err(error) => return Err(error),
            };
            if Instant::now() >= until {
                if went {
                    return Err(PageError::PageThrew(format!("{}{target}", frame_mark())));
                }
                let bound = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
                return Err(PageError::TimedOut(
                    format!("the load of the document in the frame {target:?}"),
                    bound,
                ));
            }
            std::thread::sleep(POLL);
        }
    }

    /// Enter the document a frame of another origin shows now.
    fn enter_abroad(&mut self, target: &str) -> Result<Entry, PageError> {
        let holder = self.here()?;
        let (owner, _) = self.single_object(target)?;
        let entered = self.world_abroad(target, &holder, &owner);
        if !matches!(entered, Ok(Some(_))) {
            let _ = holder.call("Runtime.releaseObject", json!({ "objectId": owner }));
        }
        let Some(page) = entered? else {
            return Ok(Entry::Coming);
        };
        // In a tab behind a person's own its process is told of no focus.
        if self.driver.owned().is_some() {
            let (awake, on) = crate::session::AWAKE;
            page.call(awake, json!({ on: true }))?;
        }
        self.frames.abroad.push(Abroad {
            at: self.frames.docs.len(),
            page,
            owner,
            holder,
        });
        self.frames.docs.push("document".to_owned());
        Ok(Entry::Entered)
    }

    /// webprobe's own world in the document the frame `owner` shows, or
    /// none while that is on its way.
    fn world_abroad(
        &mut self,
        target: &str,
        holder: &Session,
        owner: &str,
    ) -> Result<Option<Session>, PageError> {
        // The browser's word, not the page's.
        let shown = || -> Result<Option<String>, PageError> {
            let node = holder
                .call("DOM.describeNode", json!({ "objectId": owner }))
                .map_err(PageError::Backend)?;
            let id = node.pointer("/node/frameId").and_then(Json::as_str);
            Ok(id.map(str::to_owned))
        };
        let Some(frame) = shown()? else {
            return Ok(None);
        };
        let page = self.page_mut()?.clone();
        let serves = || page.serving(&frame).unwrap_or(holder.session_id.clone());
        let session = serves();
        let abroad = holder.of_frame(
            session.clone(),
            frame.clone(),
            format!("{}{target}", frame_mark()),
        );
        // Of a frame between two processes nobody has the document.
        let patience = abroad.patience();
        if abroad.open_world(patience).is_err() {
            return Ok(None);
        }
        let read = match abroad
            .outcome("JSON.stringify({u:location.href,r:document.readyState,o:location.origin})")
        {
            Ok(Ok(read)) => read,
            Ok(Err(why)) => return Err(PageError::PageThrew(why)),
            Err(Error::CallDeadline(said)) => {
                return Err(PageError::Backend(Error::CallDeadline(said)));
            }
            Err(_) => return Ok(None),
        };
        let read = crate::transport::parse_json(read.as_str().unwrap_or_default())
            .map_err(|error| Error::Protocol(format!("the frame's document: {error}")))?;
        let said = |key: &str| read.get(key).and_then(Json::as_str).unwrap_or_default();
        if said("u").starts_with("chrome-error:") {
            return Err(PageError::FrameElsewhere(target.to_owned()));
        }
        if said("r") == "loading" {
            return Ok(None);
        }
        let due = self.object_body_on(
            holder,
            owner,
            1,
            "return JSON.stringify({b:/^https?:/.test(P(e,'src')||'')&&!M(e,'hasAttribute','srcdoc'),\
             c:P(e,'isConnected')});",
        )?;
        let is = |key: &str| due.get(key).and_then(Json::as_bool) == Some(true);
        if said("u") == "about:blank" && is("b") {
            return Ok(None);
        }
        // Still the frame's, and still served there.
        Ok(
            (is("c") && shown()?.as_deref() == Some(&frame) && serves() == session)
                .then_some(abroad),
        )
    }

    /// Run `body` over the element of each frame of another origin the walk
    /// is in, in the document that holds it, from the innermost out, handing
    /// each what the last answered.
    fn outward<T>(
        &mut self,
        mut from: T,
        mut ask: impl FnMut(&mut Self, &T, usize) -> Result<String, PageError>,
        mut take: impl FnMut(&Json) -> Option<T>,
    ) -> Result<T, PageError> {
        for at in (0..self.frames.abroad.len()).rev() {
            let frame = self.frames.abroad[at].clone();
            let body = ask(self, &from, at)?;
            let read = self.object_body_on(&frame.holder, &frame.owner, 1, &body)?;
            if read.get("g").is_some() {
                return Err(frame.page.gone().into());
            }
            from = take(&read).ok_or_else(|| {
                PageError::Backend(Error::Protocol("the frame's place answered nothing".into()))
            })?;
        }
        Ok(from)
    }

    /// Where a point of the current window lies in the page's.
    pub(crate) fn point_outside(&mut self, x: f64, y: f64) -> Result<(f64, f64, bool), PageError> {
        let found = self.outside(x, y)?;
        Ok((found.x, found.y, found.seen))
    }

    /// What lies over the current frame, or one around it, at a point of the
    /// current window.
    pub(crate) fn cover_outside(&mut self, x: f64, y: f64) -> Result<Option<String>, PageError> {
        Ok(self.outside(x, y)?.cover)
    }

    fn outside(&mut self, x: f64, y: f64) -> Result<Outside, PageError> {
        let start = Outside {
            x,
            y,
            seen: true,
            cover: None,
        };
        let mut seen = true;
        let mut cover = None;
        let found = self.outward(
            start,
            |_, from, _| {
                Ok(format!(
                    "{{{OUT}{flat}let [x,y]=out([{},{}]),w=W0,o=0;\
                     const gone=()=>{{if(x<0||y<0||x>=w.innerWidth||y>=w.innerHeight)o=1;}};gone();\
                     const r=M(e,'getRootNode'),q=r.elementFromPoint&&r.elementFromPoint(x,y);\
                     const v=q&&!flat(e,q)&&!hosts(q)?q:above(x,y);\
                     while(w!==w.parent&&w.frameElement){{\
                     const k=w.frameElement,f=k.getBoundingClientRect(),c=w.parent.getComputedStyle(k);\
                     x=f.left+(k.clientLeft+parseFloat(c.paddingLeft)+x)*(f.width/k.offsetWidth||1);\
                     y=f.top+(k.clientTop+parseFloat(c.paddingTop)+y)*(f.height/k.offsetHeight||1);\
                     w=w.parent;gone();}}\
                     return JSON.stringify({{x:x,y:y,o:o,\
                     v:v?P(v,'tagName').toLowerCase()+(P(v,'id')?'#'+String(P(v,'id')).slice(0,200):''):null}});}}",
                    from.x,
                    from.y,
                    flat = crate::page::FLAT_TREE,
                ))
            },
            |read| {
                let at = |key: &str| read.get(key).and_then(Json::as_f64);
                seen &= at("o") == Some(0.0);
                if let Some(name) = read.get("v").and_then(Json::as_str) {
                    cover = Some(name.to_owned());
                }
                Some(Outside {
                    x: at("x")?,
                    y: at("y")?,
                    seen: true,
                    cover: None,
                })
            },
        )?;
        Ok(Outside {
            seen,
            cover,
            ..found
        })
    }

    /// Scroll a point of the current window into the page's, in every
    /// document around the frames of other origins. In a `round` after a
    /// cover was found, the point is put elsewhere in each window.
    pub(crate) fn reveal_outside(
        &mut self,
        x: f64,
        y: f64,
        round: Option<&str>,
    ) -> Result<(), PageError> {
        // Away from the edges, where bars that stay put lie.
        let put = match round {
            None => "null",
            Some("center") => "0.5",
            Some("end") => "0.75",
            Some(_) => "0.25",
        };
        self.outward(
            (x, y),
            |_, (x, y), _| {
                Ok(format!(
                    "{{{OUT}let n=e,at=()=>out([{x},{y}]);\
                     for(;;){{const d=P(n,'ownerDocument'),w=d.defaultView;\
                     const up=c=>P(c,'assignedSlot')||P(c,'parentElement')||M(c,'getRootNode').host||null;\
                     for(let c=up(n);c&&c!==d.body&&c!==d.documentElement;c=up(c)){{\
                     const s=w.getComputedStyle(c);if(s.overflowX==='visible'&&s.overflowY==='visible')continue;\
                     const b=M(c,'getBoundingClientRect'),[p,q]=at();\
                     const h=p<b.left||p>=b.right?p-(b.left+b.right)/2:0,v=q<b.top||q>=b.bottom?q-(b.top+b.bottom)/2:0;\
                     if(h||v)M(c,'scrollBy',{{left:h,top:v,behavior:'instant'}});}}\
                     const [p,q]=at();\
                     const h=p<0||p>=w.innerWidth?p-w.innerWidth/2:0,v=q<0||q>=w.innerHeight||{put}?q-w.innerHeight*({put}||0.5):0;\
                     if(h||v)w.scrollBy({{left:h,top:v,behavior:'instant'}});\
                     const k=w!==w.parent&&w.frameElement;const got=at();\
                     if(!k)return JSON.stringify({{x:got[0],y:got[1]}});\
                     n=k;at=()=>{{const f=k.getBoundingClientRect(),c=w.parent.getComputedStyle(k);\
                     return[f.left+(k.clientLeft+parseFloat(c.paddingLeft)+got[0])*(f.width/k.offsetWidth||1),\
                     f.top+(k.clientTop+parseFloat(c.paddingTop)+got[1])*(f.height/k.offsetHeight||1)];}};}}}}"
                ))
            },
            |read| {
                let at = |key: &str| read.get(key).and_then(Json::as_f64);
                Some((at("x")?, at("y")?))
            },
        )
        .map(|_| ())
    }

    /// Where a box of the current window lies in the page's window, or in
    /// the page (`scrolled`); with `show`, brought into view in each document
    /// between, though not in the page's own window.
    pub(crate) fn box_outside(
        &mut self,
        found: (f64, f64, f64, f64),
        show: bool,
        scrolled: bool,
    ) -> Result<(f64, f64, f64, f64), PageError> {
        let (left, top, width, height) = found;
        self.outward(
            [left, top, width, height],
            |_, [left, top, width, height], at| {
                Ok(format!(
                    "{{{OUT}const by=(a,z,from,size)=>z-a<=size+1?(a<from-1?a-from:z>from+size+1?z-from-size:0)\
                     :z<=from||a>=from+size?a-from:0;\
                     let n=e,at=()=>{{const [l,t]=out([{left},{top}]),[r,b]=out([{left}+{width},{top}+{height}]);\
                     return{{left:l,top:t,right:r,bottom:b}};}};\
                     for(;;){{const d=P(n,'ownerDocument'),w=d.defaultView,s=d.scrollingElement;\
                     if({show})for(let c=P(n,'parentElement');c&&c!==s&&c!==d.body&&c!==d.documentElement;c=P(c,'parentElement')){{\
                     const o=w.getComputedStyle(c);if(o.overflowX==='visible'&&o.overflowY==='visible')continue;\
                     const r=at(),b=M(c,'getBoundingClientRect');\
                     const x=by(r.left,r.right,b.left+P(c,'clientLeft'),P(c,'clientWidth')),\
                     y=by(r.top,r.bottom,b.top+P(c,'clientTop'),P(c,'clientHeight'));\
                     if(x||y)M(c,'scrollBy',{{left:x,top:y,behavior:'instant'}});}}\
                     if({show}&&w!==w.parent){{const r=at();\
                     w.scrollBy({{left:by(r.left,r.right,0,P(s||d.documentElement,'clientWidth')),\
                     top:by(r.top,r.bottom,0,P(s||d.documentElement,'clientHeight')),behavior:'instant'}});}}\
                     const k=w!==w.parent&&w.frameElement,g=at();\
                     if(!k){{const X={scrolled}?w.scrollX:0,Y={scrolled}?w.scrollY:0;\
                     return JSON.stringify({{b:[g.left+X,g.top+Y,g.right-g.left,g.bottom-g.top]}});}}\
                     n=k;at=()=>{{const f=k.getBoundingClientRect(),c=w.parent.getComputedStyle(k),\
                     sx=f.width/k.offsetWidth||1,sy=f.height/k.offsetHeight||1,\
                     x=f.left+(k.clientLeft+parseFloat(c.paddingLeft)+g.left)*sx,\
                     y=f.top+(k.clientTop+parseFloat(c.paddingTop)+g.top)*sy;\
                     return{{left:x,top:y,right:x+(g.right-g.left)*sx,bottom:y+(g.bottom-g.top)*sy}};}};}}}}",
                    scrolled = scrolled && at == 0,
                ))
            },
            |read| serde_json::from_value(read.get("b")?.clone()).ok(),
        )
        .map(|[left, top, width, height]| (left, top, width, height))
    }

    /// Whether each frame of another origin around the current document is
    /// itself shown: `probe` answers `{v: 1}` over an element that is.
    pub(crate) fn shown_outside(&mut self, probe: &str) -> Result<bool, PageError> {
        let mut shown = true;
        self.outward(
            (),
            |_, (), _| Ok(probe.to_owned()),
            |read| {
                shown &= read.get("v").and_then(Json::as_i64) == Some(1);
                Some(())
            },
        )?;
        Ok(shown)
    }

    /// Refuse to send a key where a frame of another origin does not have
    /// the focus: it would go to a document the block is not in.
    pub(crate) fn focus_abroad(&mut self) -> Result<(), PageError> {
        if !self.is_abroad() {
            return Ok(());
        }
        self.gate(Capability::Keyboard)?;
        // Down the frames it can read: one it cannot is another origin's.
        let asked = format!(
            "(()=>{{{OWN}let d=document;if(!d.hasFocus())return'0';\
             for(;;){{const a=Focus(d).pop();\
             if(!a||!/^i?frame$/i.test(P(a,'tagName')))return'1';\
             if(!(d=P(a,'contentDocument')))return'0';}}}})()"
        );
        let until = Instant::now() + FOCUS_CAP;
        while self.evaluate_json(&asked)?.as_i64() != Some(1) {
            if Instant::now() >= until {
                return Err(PageError::NoEffect(
                    "the frame the block is in does not have the focus, so no key was sent: focus \
                     an element of it first"
                        .to_owned(),
                ));
            }
            std::thread::sleep(POLL);
        }
        Ok(())
    }
}
