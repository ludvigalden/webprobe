//! The files a run saves in a browser somebody else started. That
//! browser keeps every download in its person's own folder, and webprobe
//! leaves the setting alone: it follows the downloads its own pages
//! begin, by the browser's word of where each one lies, and moves those
//! files to the run once they are whole. A download the person begins is
//! never read, moved or ended.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::Error;
use crate::attach::Owned;
use crate::session::{Session, WORLD};
use crate::transport::{Event, Transport};

/// How long a call about a download may take.
const CALL_CAP: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(30);
/// How long the end of a page waits for a file that nothing said is
/// coming: a `download` step awaited it in vain. One that is known to come
/// is given all the time it takes.
const UNHEARD: Duration = Duration::from_secs(10);
/// How long after its download began a click may still be told.
const EARLY: Duration = Duration::from_secs(2);
/// How often a run that waits for a file says so on standard error.
const TOLD: Duration = Duration::from_secs(30);
/// How long after a navigation stopped the file it was may begin.
const STOPPED: Duration = Duration::from_secs(1);
/// How many downloads are followed at once, the person's among them: a
/// record of one ends with it.
const FOLLOWED: usize = 256;

/// The browser tells nothing of a click on a `download` link until the
/// server answers, and nothing at all once the page is closed, though it
/// saves the file: so the click itself is told, from webprobe's own world.
/// Any other link is a navigation, which ends with its page. A control
/// within the link that takes the click for itself leaves it unfollowed.
pub(crate) const TELL: &str = "wpSaves";
pub(crate) const LISTEN: &str = "Object.hasOwn(globalThis,'wpHears')||(Object.defineProperty(globalThis,'wpHears',{value:1}),addEventListener('click',v=>{\
     if(!(v instanceof MouseEvent))return;\
     const p=v.composedPath(),i=p.findIndex(n=>n instanceof HTMLAnchorElement||n instanceof HTMLAreaElement),a=p[i];\
     if(!a||!a.hasAttribute('download')||a.origin!==location.origin||!/^https?:$/.test(a.protocol))return;\
     if(p.slice(0,i).some(n=>n instanceof Element&&n.matches('input:is([type=checkbox],[type=radio],[type=file],[type=color]),summary,:disabled')||n instanceof HTMLLabelElement&&n.control))return;\
     if(!v.bubbles&&i)return;\
     const u=a.href;wpSaves(JSON.stringify({u}));\
     setTimeout(()=>{if(v.defaultPrevented)wpSaves(JSON.stringify({u,no:1}));});},true))";

/// Have a page be left without Chrome's question, which brings its tab
/// before the person and is accepted anyway: what the page does as it is
/// left still runs, and only the asking is taken from it. It must stand
/// before the page's own listeners, in the page's world.
const UNASKED: &str = "addEventListener('beforeunload',e=>{\
     Object.defineProperty(e,'preventDefault',{value(){}});\
     Object.defineProperty(e,'returnValue',{get(){return ''},set(){}});\
     const h=onbeforeunload;if(typeof h!=='function')return;\
     onbeforeunload=null;setTimeout(()=>{onbeforeunload??=h;});\
     h.call(window,e);},true)";

/// What Chrome would ask the person on a tab they do not see: whether the
/// page may notify, locate, read what was copied, print. Left open, the
/// question counts as ignored as the page goes, and after a few Chrome
/// blocks the site for the person. So it is not asked, and the page hears
/// what it does when someone closes the question. What they allowed or
/// blocked before is as they left it.
const UNPROMPTED: &str = "(()=>{const N=()=>new DOMException('Permission dismissed','NotAllowedError'),\
     Q=navigator.permissions,ask=Q&&Q.query.bind(Q),\
     open=async(n,o)=>{try{return (await ask({name:n,...o})).state==='prompt'}catch(e){return false}},\
     put=(o,k,names,no,more)=>{const own=o&&Object.getOwnPropertyDescriptor(o,k);if(!own||typeof own.value!=='function')return;\
     const f={[k](...a){const t=this;return (async()=>{for(const n of names(a))if(await open(n,more))return no(a);\
     return own.value.apply(t,a);})();}}[k];Object.defineProperty(o,k,{...own,value:f});},\
     of=k=>globalThis[k]&&globalThis[k].prototype,refuse=()=>{throw N()};if(!ask)return;\
     put(globalThis.Notification,'requestPermission',()=>['notifications'],a=>{typeof a[0]==='function'&&a[0]('default');return 'default'});\
     let geo;ask({name:'geolocation'}).then(s=>{geo=s.state;s.onchange=()=>{geo=s.state};},()=>{});\
     for(const k of ['getCurrentPosition','watchPosition']){const G=of('Geolocation'),own=G&&G[k];if(!own)continue;\
     const f={[k](yes,no,o){const t=this;if(geo&&geo!=='prompt')return own.call(t,yes,no,o);open('geolocation').then(q=>{if(!q)own.call(t,yes,no,o);\
     else if(typeof no==='function')no({code:1,message:'User denied Geolocation',PERMISSION_DENIED:1,POSITION_UNAVAILABLE:2,TIMEOUT:3});});\
     return k==='watchPosition'?0:undefined;}}[k];\
     Object.defineProperty(G,k,{configurable:true,enumerable:true,writable:true,value:f});}\
     for(const k of ['read','readText'])put(of('Clipboard'),k,()=>['clipboard-read'],refuse);\
     put(of('MediaDevices'),'getUserMedia',([o])=>[o&&o.audio&&'microphone',o&&o.video&&'camera'].filter(Boolean),refuse);\
     const W=of('Navigator'),old=W&&W.webkitGetUserMedia;if(old)Object.defineProperty(W,'webkitGetUserMedia',{configurable:true,\
     enumerable:true,writable:true,value:{webkitGetUserMedia(o,yes,no){(async()=>{for(const n of [o&&o.audio&&'microphone',o&&o.video&&'camera'])\
     if(n&&await open(n)){if(typeof no==='function')no(N());return;}old.call(this,o,yes,no);})();}}.webkitGetUserMedia});\
     put(of('PushManager'),'subscribe',()=>['notifications'],refuse);\
     put(of('Navigator'),'requestMIDIAccess',()=>['midi'],refuse,{sysex:true});\
     put(globalThis,'getScreenDetails',()=>['window-management'],refuse);\
     put(globalThis,'queryLocalFonts',()=>['local-fonts'],refuse);\
     put(globalThis.IdleDetector,'requestPermission',()=>['idle-detection'],()=>'denied');\
     globalThis.print=function print(){dispatchEvent(new Event('beforeprint'));dispatchEvent(new Event('afterprint'));};})()";

/// Whether a log entry says that Chrome let no download come of a click in
/// a sandboxed page: nothing else ever tells of it.
pub(crate) fn forbidden(entry: &Value) -> bool {
    let text = entry.pointer("/entry/text").and_then(Value::as_str);
    text.is_some_and(|text| text.starts_with("Download is disallowed."))
}

/// One file a page of the run saved, or why the run does not have it.
#[derive(Clone, Debug)]
pub struct SavedFile {
    /// The name the site gave it.
    pub name: String,
    pub url: Option<String>,
    /// The frame that began it, where the browser said.
    pub frame: Option<String>,
    pub kept: Result<PathBuf, String>,
}

/// A download that is asked for and has not begun.
struct Asked {
    order: u64,
    page: String,
    /// `None` for one that a `download` step awaited in vain: a link
    /// outside the document is clicked unheard.
    url: Option<String>,
    /// Another site it was sent on to, by a navigation of this frame, and
    /// when that stopped: it may be a file there, or a page.
    sent_on: Option<(String, Option<Instant>)>,
}

#[derive(Clone)]
struct Going {
    order: u64,
    guid: String,
    name: String,
    url: Option<String>,
    /// The frame that began it: a page's main frame has the page's id.
    frame: Option<String>,
    /// A page the run is attached to began it, or a frame of one.
    mine: bool,
    /// The page itself has told of it, and not the browser alone.
    told: bool,
    /// The run has ended it.
    ended: bool,
    /// All of it is there since, and the browser does not call it whole:
    /// it holds it until the person says whether to keep it.
    held: Option<Instant>,
}

impl Going {
    fn comes(&self) -> bool {
        self.held.is_none_or(|since| since.elapsed() < UNHEARD)
    }
}

#[derive(Default)]
struct Inner {
    /// Where the run keeps its files.
    kept: Option<PathBuf>,
    /// The place in the order they were asked for of the next one.
    next: u64,
    asked: VecDeque<Asked>,
    /// The frames on their way to another page, and how.
    leaving: HashMap<String, Leaving>,
    /// The page a step sends elsewhere just now.
    steered: Option<String>,
    /// Addresses that began before their click was told.
    early: VecDeque<(String, Instant)>,
    going: VecDeque<Going>,
    done: VecDeque<(u64, SavedFile)>,
    /// A `download` step waits, and tells of the file itself.
    awaited: bool,
}

/// Where a frame's navigation stands before its page is there: a file it
/// turns out to be is the navigation's, not a `download` link's.
#[derive(Clone, Copy, PartialEq)]
enum Leaving {
    /// A link, a form, a script or a step asked for it.
    Requested,
    Started,
}

/// Why the run lacks a file nothing came of.
const UNANSWERED: &str = "the server had not answered when its page ended; the browser may still \
                          save it in its own download folder";

/// The part of an address that names its site.
fn origin(url: &str) -> &str {
    let host = url.find("://").map_or(0, |at| at + 3);
    let end = url[host..].find(['/', '?', '#']);
    end.map_or(url, |end| &url[..host + end])
}

impl Inner {
    /// The click that this frame's navigation came of.
    fn sent_on(&self, frame: Option<&str>) -> Option<usize> {
        self.asked.iter().position(|asked| {
            let sent_on = asked.sent_on.as_ref();
            sent_on.is_some_and(|(by, _)| Some(by.as_str()) == frame)
        })
    }

    fn order(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn leave(&mut self, frame: &str, how: Leaving) {
        if self.leaving.len() < FOLLOWED || self.leaving.contains_key(frame) {
            self.leaving.insert(frame.to_owned(), how);
        }
    }

    /// Say of each file asked for that `gone` names that it is not here.
    fn give_up(&mut self, gone: impl Fn(&Asked) -> bool) {
        let all = std::mem::take(&mut self.asked);
        let (given_up, asked): (VecDeque<Asked>, VecDeque<Asked>) = all.into_iter().partition(gone);
        self.asked = asked;
        for asked in given_up {
            if let Some(url) = asked.url {
                let name = url.split(['?', '#']).next().unwrap_or_default();
                let name = name.rsplit('/').next().unwrap_or_default().to_owned();
                let file = SavedFile {
                    name,
                    url: Some(url),
                    frame: None,
                    kept: Err(UNANSWERED.to_owned()),
                };
                self.done.push_back((asked.order, file));
            }
        }
    }

    /// The place of a download that a page of the run begins now: its
    /// click's, where that was told. A redirect changes the address; the
    /// oldest click it can come from then stands for it.
    fn begin(&mut self, url: Option<&str>, frame: Option<&str>) -> u64 {
        let own = self
            .asked
            .iter()
            .position(|asked| asked.url.as_deref() == url);
        let sent_on = self.sent_on(frame);
        let leaving = frame.is_some_and(|frame| self.leaving.contains_key(frame));
        let left = own.is_none() && sent_on.is_none() && leaving;
        let at = match own.or(sent_on) {
            None if !leaving && url.is_some_and(|url| url.starts_with("http")) => {
                self.asked.iter().position(|asked| asked.sent_on.is_none())
            }
            known => known,
        };
        if let Some(frame) = frame.filter(|_| left) {
            self.leaving.remove(frame);
        }
        if let Some(asked) = at.and_then(|at| self.asked.remove(at)) {
            return asked.order;
        }
        if let Some(url) = url.filter(|_| !left) {
            self.early.push_back((url.to_owned(), Instant::now()));
            if self.early.len() > FOLLOWED {
                self.early.pop_front();
            }
        }
        self.order()
    }
}

/// The files of the run's pages, shared by every handle on the browser.
#[derive(Clone, Default)]
pub(crate) struct Files {
    inner: Arc<Mutex<Inner>>,
    events: Arc<Mutex<Option<Receiver<Event>>>>,
}

impl Files {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Have the browser tell of its own context's downloads, and leave
    /// where they go as the person set it.
    pub(crate) fn follow(transport: &Transport) -> Result<(), Error> {
        let params = json!({ "behavior": "default", "eventsEnabled": true });
        transport.call("Browser.setDownloadBehavior", params, None, CALL_CAP)?;
        Ok(())
    }

    /// The same of a context the run made. The browser drops a download
    /// there unless it is given a folder: one of the run's.
    pub(crate) fn follow_own(&self, transport: &Transport, context: &str) -> Result<(), Error> {
        let Some(dir) = self.arriving() else {
            return Ok(());
        };
        // The browser takes no path that goes up on its way.
        let dir = std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::canonicalize(&dir))
            .map_err(|error| Error::Protocol(format!("{}: {error}", dir.display())))?;
        let params = json!({
            "behavior": "allowAndName",
            "downloadPath": dir,
            "eventsEnabled": true,
            "browserContextId": context,
        });
        transport.call("Browser.setDownloadBehavior", params, None, CALL_CAP)?;
        Ok(())
    }

    /// The folder such files arrive in, beside the one they are kept in.
    fn arriving(&self) -> Option<PathBuf> {
        let kept = self.lock().kept.clone()?;
        Some(kept.with_file_name(".arriving").join("attached"))
    }

    /// Remove that folder once nothing is in it.
    pub(crate) fn tidy(&self) {
        if let Some(dir) = self.arriving()
            && std::fs::remove_dir(&dir).is_ok()
            && let Some(root) = dir.parent()
        {
            let _ = std::fs::remove_dir(root);
        }
    }

    /// Hear the clicks of a page of the run that ask for a file.
    pub(crate) fn listen(session: &Session) -> Result<(), Error> {
        session.call(
            "Runtime.addBinding",
            json!({ "name": TELL, "executionContextName": WORLD }),
        )?;
        session.call(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": LISTEN, "worldName": WORLD }),
        )?;
        Ok(())
    }

    /// Have a page in a person's browser ask them nothing.
    pub(crate) fn quiet(session: &Session) -> Result<(), Error> {
        session.call_all(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": UNASKED }),
        )?;
        session.call_all(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": UNPROMPTED }),
        )?;
        Ok(())
    }

    /// Start the one thread that serves the connection and ends with it.
    pub(crate) fn serve(&self, owned: Owned, transport: Transport) {
        let events = transport.subscribe_all(&[
            "Runtime.bindingCalled",
            "Page.frameRequestedNavigation",
            "Page.frameStartedNavigating",
            "Page.frameNavigated",
            "Page.frameStoppedLoading",
            "Log.entryAdded",
            "Inspector.targetCrashed",
            "Target.detachedFromTarget",
            "Page.downloadWillBegin",
            "Browser.downloadWillBegin",
            "Browser.downloadProgress",
        ]);
        *self.events() = Some(events);
        let files = self.clone();
        std::thread::spawn(move || {
            while files.read(&owned, &transport) {
                std::thread::sleep(POLL);
            }
        });
    }

    fn events(&self) -> MutexGuard<'_, Option<Receiver<Event>>> {
        self.events.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take in every event there is; `false` once no more can come.
    fn read(&self, owned: &Owned, transport: &Transport) -> bool {
        let events = self.events();
        let Some(inbox) = events.as_ref() else {
            return false;
        };
        loop {
            match inbox.try_recv() {
                Ok(event) => self.hear(owned, transport, &event),
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Disconnected) => return false,
            }
        }
    }

    /// Take in what the browser had to tell until now: its answer to one
    /// more question comes behind all of it.
    fn catch_up(&self, owned: &Owned) {
        let transport = owned.transport();
        let _ = transport.call("Browser.getVersion", json!({}), None, CALL_CAP);
        self.read(owned, transport);
    }

    fn hear(&self, owned: &Owned, transport: &Transport, event: &Event) {
        let page = event.session_id.as_deref();
        // Another page this connection hears of is not the run's.
        if page.is_some_and(|page| !transport.keeps(page)) {
            return;
        }
        match event.method.as_str() {
            "Runtime.bindingCalled" => {
                if let Some(page) = page {
                    self.hear_click(page, &event.params);
                }
            }
            "Browser.downloadProgress" => self.hear_end(owned, &event.params),
            "Log.entryAdded" => {
                let mut inner = self.lock();
                let of = |asked: &Asked| Some(asked.page.as_str()) == page && asked.url.is_some();
                if forbidden(&event.params)
                    && let Some(at) = inner.asked.iter().rposition(of)
                {
                    inner.asked.remove(at);
                }
            }
            "Inspector.targetCrashed" => {
                if let Some(page) = page {
                    self.hear_gone(page);
                }
            }
            "Target.detachedFromTarget" => {
                let page = event.params.get("sessionId").and_then(Value::as_str);
                if let Some(page) = page {
                    self.hear_gone(page);
                }
            }
            method if method.starts_with("Page.frame") => {
                self.hear_leaving(page, method, &event.params);
            }
            _ => self.hear_begin(owned, transport, page, &event.params),
        }
    }

    fn hear_leaving(&self, page: Option<&str>, method: &str, params: &Value) {
        let said = |at: &str| params.pointer(at).and_then(Value::as_str);
        let Some(frame) = said("/frameId").or_else(|| said("/frame/id")) else {
            return;
        };
        let mut inner = self.lock();
        match method {
            "Page.frameRequestedNavigation" if said("/disposition") == Some("currentTab") => {
                inner.leave(frame, Leaving::Requested);
            }
            // It stays on the page it is on.
            "Page.frameStartedNavigating"
                if said("/navigationType").is_some_and(|how| how.ends_with("ameDocument")) =>
            {
                inner.leaving.remove(frame);
            }
            "Page.frameStartedNavigating" => {
                let known = inner.leaving.contains_key(frame);
                if known || inner.steered.as_deref() == page {
                    inner.leave(frame, Leaving::Started);
                    return;
                }
                // Nobody asked for it: a `download` link that was sent on
                // to another site.
                let site = origin(said("/url").unwrap_or_default());
                let asked = inner.asked.iter_mut().find(|asked| {
                    let url = asked.url.as_deref();
                    Some(asked.page.as_str()) == page
                        && asked.sent_on.is_none()
                        && url.is_some_and(|url| origin(url) != site)
                });
                if let Some(asked) = asked {
                    asked.sent_on = Some((frame.to_owned(), None));
                }
            }
            // It was a page.
            "Page.frameNavigated" => {
                inner.leaving.remove(frame);
                if let Some(at) = inner.sent_on(Some(frame)) {
                    inner.asked.remove(at);
                }
            }
            "Page.frameStoppedLoading" => {
                if let Some(at) = inner.sent_on(Some(frame))
                    && let Some((_, stopped)) = &mut inner.asked[at].sent_on
                {
                    stopped.get_or_insert_with(Instant::now);
                }
            }
            _ => {}
        }
    }

    /// Run `go`, a navigation of `page` that a step asks for, which no
    /// click in the page did.
    pub(crate) fn steer<T>(&self, owned: &Owned, page: &str, go: impl FnOnce() -> T) -> T {
        self.read(owned, owned.transport());
        self.lock().steered = Some(page.to_owned());
        let gone = go();
        self.read(owned, owned.transport());
        self.lock().steered = None;
        gone
    }

    /// The page is gone, and with it the browser's word of what it asked
    /// for.
    fn hear_gone(&self, page: &str) {
        self.lock().give_up(|asked| asked.page == page);
    }

    fn hear_click(&self, page: &str, params: &Value) {
        let said = |key: &str| params.get(key).and_then(Value::as_str);
        if said("name") != Some(TELL) {
            return;
        }
        let told = said("payload").and_then(|told| serde_json::from_str::<Value>(told).ok());
        let Some(told) = told else {
            return;
        };
        let Some(url) = told.get("u").and_then(Value::as_str) else {
            return;
        };
        let mut inner = self.lock();
        if told.get("no").is_some() {
            // The page did something else with the click.
            let at = inner
                .asked
                .iter()
                .rposition(|asked| asked.page == page && asked.url.as_deref() == Some(url));
            if let Some(at) = at {
                inner.asked.remove(at);
            }
            return;
        }
        inner.early.retain(|(_, begun)| begun.elapsed() < EARLY);
        if let Some(at) = inner.early.iter().position(|(early, _)| early == url) {
            inner.early.remove(at);
            return;
        }
        if inner.asked.len() < FOLLOWED {
            let order = inner.order();
            inner.asked.push_back(Asked {
                order,
                page: page.to_owned(),
                url: Some(url.to_owned()),
                sent_on: None,
            });
        }
    }

    fn hear_begin(&self, owned: &Owned, transport: &Transport, page: Option<&str>, params: &Value) {
        let said = |key: &str| params.get(key).and_then(Value::as_str);
        let Some(guid) = said("guid") else {
            return;
        };
        let name = said("suggestedFilename").unwrap_or("download").to_owned();
        // A frame of another site speaks for no page of its own here.
        let mine = page.is_some() || said("frameId").is_some_and(|frame| owned.holds_frame(frame));
        let clause = page.map(|page| {
            let name = transport.brief(&name);
            let clause = format!("; the page began a download of {name:?}, which the run keeps");
            (page, clause)
        });
        let mut inner = self.lock();
        if let Some((page, clause)) = clause.filter(|_| !inner.awaited) {
            transport.refuse(page, clause);
        }
        if let Some(at) = inner.going.iter().position(|known| known.guid == guid) {
            if page.is_some() && !inner.going[at].told {
                let order = inner.begin(said("url"), said("frameId"));
                inner.going[at].order = order;
                inner.going[at].told = true;
                inner.going[at].mine = true;
            }
            return;
        }
        if inner.going.len() >= FOLLOWED {
            // The person's go first: the run's are to be moved.
            let at = inner.going.iter().position(|known| !known.mine);
            inner.going.remove(at.unwrap_or_default());
        }
        let order = if page.is_some() {
            inner.begin(said("url"), said("frameId"))
        } else {
            inner.order()
        };
        inner.going.push_back(Going {
            order,
            guid: guid.to_owned(),
            name,
            url: said("url").map(str::to_owned),
            frame: said("frameId").map(str::to_owned),
            mine,
            told: page.is_some(),
            ended: false,
            held: None,
        });
    }

    fn hear_end(&self, owned: &Owned, params: &Value) {
        let said = |key: &str| params.get(key).and_then(Value::as_str);
        let state = said("state").unwrap_or_default();
        if !matches!(state, "completed" | "canceled") {
            let bytes = |key: &str| params.get(key).and_then(Value::as_f64);
            let all = bytes("totalBytes").filter(|all| *all > 0.0);
            let mut inner = self.lock();
            let mut going = inner.going.iter_mut();
            if let Some(file) = going.find(|known| Some(known.guid.as_str()) == said("guid")) {
                file.held = (all.is_some() && bytes("receivedBytes") >= all)
                    .then(|| file.held.unwrap_or_else(Instant::now));
            }
            return;
        }
        let (file, dir) = {
            let inner = self.lock();
            let file = inner
                .going
                .iter()
                .find(|known| Some(known.guid.as_str()) == said("guid"));
            let Some(file) = file else {
                return;
            };
            (file.clone(), inner.kept.clone())
        };
        // It is moved with nothing locked: another disk takes time.
        let kept = ours(owned, &file).then(|| match (state, said("filePath"), dir) {
            ("canceled", ..) if file.ended && file.held.is_some() => Err(
                "the browser held it until someone says whether to keep it, and it was ended \
                 with the run"
                    .to_owned(),
            ),
            ("canceled", ..) if file.ended => {
                Err("it was not whole when the run ended, and was ended with it".to_owned())
            }
            ("canceled", ..) => Err("the transfer broke off".to_owned()),
            (_, Some(path), Some(dir)) => {
                let path = Path::new(path);
                keep_in(&dir, path, &crate::context::file_name(&file.name)).map_err(|error| {
                    format!("it could not be moved from {}: {error}", path.display())
                })
            }
            (_, Some(path), None) => Err(format!("it lies at {path}")),
            (_, None, _) => {
                Err("the browser did not say where it lies: look in its download folder".to_owned())
            }
        });
        let mut inner = self.lock();
        inner.going.retain(|known| known.guid != file.guid);
        if let Some(kept) = kept {
            let saved = SavedFile {
                name: file.name,
                url: file.url,
                frame: file.frame,
                kept,
            };
            inner.done.push_back((file.order, saved));
        }
    }

    /// Where the run's files go from here on.
    pub(crate) fn keep(&self, dir: PathBuf) {
        self.lock().kept = Some(dir);
    }

    /// A `download` step begins: what is asked for from here on is its.
    pub(crate) fn mark(&self, owned: &Owned) -> u64 {
        self.catch_up(owned);
        let mut inner = self.lock();
        inner.awaited = true;
        inner.next + 1
    }

    /// The step ends; `vain` names the page whose file never began.
    pub(crate) fn unmark(&self, vain: Option<&str>) {
        let mut inner = self.lock();
        inner.awaited = false;
        if let Some(page) = vain {
            let order = inner.order();
            inner.asked.push_back(Asked {
                order,
                page: page.to_owned(),
                url: None,
                sent_on: None,
            });
        }
    }

    /// The first file asked for since `mark`, once its end is known.
    pub(crate) fn since(&self, owned: &Owned, mark: u64) -> Option<SavedFile> {
        owned.adopt_created();
        let mut inner = self.lock();
        let done = inner.done.iter().enumerate();
        let (at, order) = done
            .filter(|(_, (order, _))| *order >= mark)
            .map(|(at, (order, _))| (at, *order))
            .min_by_key(|(_, order)| *order)?;
        let before = inner
            .going
            .iter()
            .any(|file| (mark..order).contains(&file.order) && ours(owned, file));
        if before {
            return None;
        }
        inner.done.remove(at).map(|(_, file)| file)
    }

    /// Whether a file asked for since `mark` is still to come.
    pub(crate) fn coming(&self, owned: &Owned, mark: u64) -> bool {
        owned.adopt_created();
        let inner = self.lock();
        inner.asked.iter().any(|asked| asked.order >= mark)
            || inner
                .going
                .iter()
                .any(|file| file.order >= mark && file.comes() && ours(owned, file))
    }

    /// Every file whose end is known, in the order they were asked for.
    pub(crate) fn all(&self) -> Vec<SavedFile> {
        let mut done: Vec<(u64, SavedFile)> = self.lock().done.drain(..).collect();
        done.sort_by_key(|(order, _)| *order);
        done.into_iter().map(|(_, file)| file).collect()
    }

    /// Wait until each file that `page` (or any, for `None`) asked for has
    /// begun, and with `whole` until each is whole, however long that is,
    /// while `go` holds and the browser is there.
    pub(crate) fn wait(
        &self,
        owned: &Owned,
        page: Option<&str>,
        whole: bool,
        go: impl Fn() -> bool,
    ) {
        self.catch_up(owned);
        owned.adopt_created();
        let started = Instant::now();
        let mut told = started;
        let of = |asked: &Asked| page.is_none_or(|page| asked.page == page);
        loop {
            let waits = {
                let mut inner = self.lock();
                inner.asked.retain(|asked| {
                    let stopped = asked.sent_on.as_ref().and_then(|(_, stopped)| *stopped);
                    stopped.is_none_or(|at| at.elapsed() < STOPPED)
                });
                let still = |asked: &Asked| asked.url.is_some() || started.elapsed() < UNHEARD;
                inner.asked.iter().any(|asked| of(asked) && still(asked))
                    || whole
                        && inner
                            .going
                            .iter()
                            .any(|file| file.comes() && ours(owned, file))
            };
            if !waits || !go() || owned.transport().dead().is_some() {
                break;
            }
            if told.elapsed() >= TOLD {
                told = Instant::now();
                eprintln!(
                    "still waiting for a file a page saves; `timeout run-ms` or an interrupt ends it"
                );
            }
            std::thread::sleep(POLL);
        }
        self.lock().give_up(of);
    }

    /// End every download of the run's that is still coming, so that
    /// nothing of it grows in the person's folder; one that is whole
    /// before it could be ended is moved like any other. `transport` is
    /// another than the one listened to where that one has ended.
    pub(crate) fn stop(&self, owned: &Owned, transport: &Transport) {
        let hears = owned.transport().dead().is_none();
        if hears {
            self.catch_up(owned);
        }
        owned.adopt_created();
        let ending: Vec<Going> = {
            let mut inner = self.lock();
            let mine = inner.going.iter_mut().filter(|file| ours(owned, file));
            mine.map(|file| {
                file.ended = true;
                file.clone()
            })
            .collect()
        };
        for file in &ending {
            // Which context it is of is not told: the browser refuses an
            // id that context does not have.
            let contexts = std::iter::once(None).chain(owned.contexts().into_iter().map(Some));
            for context in contexts {
                let mut params = json!({ "guid": file.guid });
                if let Some(context) = context {
                    params["browserContextId"] = json!(context);
                }
                let _ = transport.call("Browser.cancelDownload", params, None, CALL_CAP);
            }
        }
        let until = Instant::now() + CALL_CAP;
        let left = |inner: &Inner| inner.going.iter().any(|file| file.ended);
        while hears && Instant::now() < until && left(&self.lock()) {
            self.catch_up(owned);
            std::thread::sleep(POLL);
        }
        let mut inner = self.lock();
        let (ended, going) = std::mem::take(&mut inner.going)
            .into_iter()
            .partition(|file| file.ended);
        inner.going = going;
        let ended: VecDeque<Going> = ended;
        if !hears {
            // They are ended over a connection yet to be made.
            inner.going.extend(ended.iter().cloned());
        }
        for file in ended {
            let why = "it was ended, and the browser did not say so: look in its download folder";
            let saved = SavedFile {
                name: file.name,
                url: file.url,
                frame: file.frame,
                kept: Err(why.to_owned()),
            };
            inner.done.push_back((file.order, saved));
        }
    }
}

/// Whether a page of the run began it, one its pages opened included.
fn ours(owned: &Owned, file: &Going) -> bool {
    file.mine
        || file
            .frame
            .as_deref()
            .is_some_and(|frame| owned.opened(frame))
}

/// Move a whole file into `dir`, under a name nothing there has:
/// `report.pdf`, then `report (1).pdf`. A file on another disk is copied
/// under a name of its own until it is whole, and then removed.
pub(crate) fn keep_in(dir: &Path, file: &Path, name: &str) -> std::io::Result<PathBuf> {
    if !std::fs::symlink_metadata(file)?.is_file() {
        return Err(std::io::Error::other("it is no ordinary file"));
    }
    let (stem, end) = match name.rfind('.') {
        Some(at) if at > 0 => name.split_at(at),
        _ => (name, ""),
    };
    std::fs::create_dir_all(dir)?;
    let mut kept = dir.join(name);
    let mut more = 0;
    while std::fs::symlink_metadata(&kept).is_ok() {
        more += 1;
        kept = dir.join(format!("{stem} ({more}){end}"));
    }
    match std::fs::rename(file, &kept) {
        Err(error) if error.kind() == std::io::ErrorKind::CrossesDevices => {
            let part = dir.join(format!(".{}.part", std::process::id()));
            let copied = std::fs::copy(file, &part).and_then(|_| std::fs::rename(&part, &kept));
            if let Err(error) = copied {
                let _ = std::fs::remove_file(&part);
                return Err(error);
            }
            std::fs::remove_file(file)?;
        }
        other => other?,
    }
    Ok(kept)
}
