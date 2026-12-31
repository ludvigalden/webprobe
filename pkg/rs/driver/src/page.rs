//! The page surface: one trait the interpreter runs steps over, its
//! CDP implementation on one target. css=/testid= resolve through
//! selectors, role=/label= through the AX tree, text=/focused through
//! the document's inventory.

use std::collections::{BTreeMap, VecDeque};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};
use webprobe_kdl::types::{Button, FieldKind, LoadState, ScrollTo, SelectBy};

use webprobe_plan::Capability;
use webprobe_plan::{ElementKind, History, Locator, parse_locator};

use crate::interact::{SHIFT_BIT, Took, key_of, modifier_bits, quote, set_key_fields};

use crate::Error;
use crate::launch::Driver;
use crate::session::{CALL_TIMEOUT, Session};
use crate::transport::Event;

/// Whether an answer of this status brings a page to stand on.
pub(crate) fn holds_page(status: u64) -> Result<(), PageError> {
    match status {
        204 | 205 | 304 => Err(PageError::NavigationFailed(format!(
            "HTTP {status}, an answer without a page"
        ))),
        400.. => Err(PageError::NavigationFailed(format!("HTTP {status}"))),
        _ => Ok(()),
    }
}

/// How long the round behind an action may take: a page that is busy
/// longer has told nothing, and the next step waits for it.
const OPENING_ROUND: Duration = Duration::from_secs(1);
/// One turn of the page's own loop.
const ROUND: &str = "new Promise(done=>setTimeout(done,0))";

/// How long the history-settle poll sleeps between probes.
const HISTORY_POLL: Duration = Duration::from_millis(30);

/// How long a stale-id retry waits for the navigation's commit to land
/// before it re-resolves.
pub(crate) const STALE_RETRY: Duration = Duration::from_millis(60);

/// Whether a protocol error is the navigation race — a node id the
/// document's replacement invalidated between its fetch and its use:
/// chromium spells it "node with given id", lightpanda "NodeNotFound".
/// Resolution always re-fetches, so one bounded retry is honest: the
/// new document answers where the old one's ids no longer do.
pub(crate) fn stale_node(error: &Error) -> bool {
    match error {
        Error::Protocol(message) => {
            // "Could not find node with given id", "Node with given id does
            // not belong to the document".
            message.contains("ode with given id")
                || message.contains("NodeNotFound")
                || message.contains("UnknownNode")
                // An object of a document that is gone by now.
                || message.contains("UnwrapFailed")
                || message.contains("callFunctionOn: Invalid parameters")
        }
        _ => false,
    }
}

/// How often a read a navigation interrupted is asked again.
const REREADS: usize = 5;

/// Whether a navigation took the document away under a script: the script
/// answers nothing, whatever it did.
pub fn left_behind(error: &PageError) -> bool {
    let PageError::Backend(error) = error else {
        return false;
    };
    let gone = |message: &str| {
        [
            "Inspected target navigated or closed",
            "Execution context was destroyed",
            "Cannot find context with specified id",
        ]
        .iter()
        .any(|gone| message.contains(gone))
    };
    stale_node(error) || matches!(error, Error::Protocol(message) if gone(message))
}

/// How a script says that the frame an `in-frame` block entered is gone,
/// before the locator of it. A page can throw words of its own through a
/// script, so the mark holds what no page can know.
pub(crate) fn frame_mark() -> &'static str {
    use std::hash::BuildHasher as _;
    static MARK: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    MARK.get_or_init(|| {
        let drawn = || std::hash::RandomState::new().hash_one(std::process::id());
        format!("webprobe-frame-gone-{:016x}{:016x} ", drawn(), drawn())
    })
}

/// The document of the frame `target` entered, as an expression of any
/// later script: the element entered, kept in webprobe's own world, and
/// where the page has put another in its place, that one: the locator
/// then matches as many as it did. Never one beside it.
///
/// A page's named elements answer for `window`'s properties in every
/// world, so what webprobe keeps there is read only where it is
/// `window`'s own.
pub(crate) fn frame_expr(
    doc: &str,
    target: &str,
    selector: &str,
    ordinal: Option<u64>,
) -> Result<String, PageError> {
    static ENTERED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let entered = ENTERED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let gone = quote(&format!("{}{target}", frame_mark()))?;
    Ok(format!(
        "((w,k)=>{{const m=Object.hasOwn(w,'wpFrames')?w.wpFrames:\
         Object.defineProperty(w,'wpFrames',{{value:Object.create(null)}}).wpFrames,D={doc},f=m[k]||(m[k]=Object.create(null));let e=f.e;\
         if(!e||!e.isConnected||e.ownerDocument!==D){{const l=D.querySelectorAll({selector});\
         e=({any}?!f.n||f.n===l.length:l.length===1)?l[{index}]:null;\
         if(e){{f.e=e;f.n=l.length;}}}}\
         if(!e||!e.contentDocument)throw new Error({gone});\
         return e.contentDocument;}})(globalThis,'f{entered}')",
        any = ordinal.is_some(),
        index = ordinal.unwrap_or(1) - 1,
    ))
}

/// The locator of the frame that is gone, where a script threw that.
pub fn frame_gone(threw: &str) -> Option<&str> {
    Some(threw.split_once(frame_mark())?.1)
}

/// Three JavaScript functions every script over an element has. A form
/// lets the names of its controls stand for its own properties, in any
/// world, so `<input name="childNodes">` would answer for the form:
/// `P(e,k)` is the property as the browser has it and `M(e,k,…)` calls
/// the method. `C(e)` tells a custom element, whose own `value`, `checked`
/// and `disabled` are its page's to say. `Focus(D)` is what holds the focus
/// of a document: the element, and inside each shadow root it hosts the next.
pub(crate) const OWN: &str = "const P=(e,k)=>\
     /(^|:)form$/i.test(Reflect.get(Node.prototype,'nodeName',e))?\
     Reflect.get(HTMLFormElement.prototype,k,e):e[k],\
     M=(e,k,...a)=>P(e,k).apply(e,a),\
     C=e=>P(e,'localName').includes('-')||M(e,'hasAttribute','is'),\
     Focus=D=>{const c=[];let a=D.activeElement;\
     while(a){c.push(a);const r=P(a,'shadowRoot');a=r&&r.activeElement;}return c;};";

/// The `text` read's definition: one element's whitespace-normalised
/// textContent with the subtree's script and style content excluded —
/// code never answers as text. The read, the list field extractor and
/// the `text=` locator's inventory share this one expression — one
/// semantic, never two implementations of it.
pub(crate) const TEXT_NORM: &str = "(function(e){let t='';\
     const N=Node.prototype,E=Element.prototype,G=Reflect.get;\
     let n=G(N,'firstChild',e);\
     while(n){const y=G(N,'nodeType',n);let d=null;\
     if(y===3){t+=n.data;}\
     else if(y===1){const g=G(E,'tagName',n).toUpperCase();\
     if(g!=='SCRIPT'&&g!=='STYLE'){d=G(N,'firstChild',n);}}\
     while(!d&&n){d=G(N,'nextSibling',n);\
     if(!d){n=G(N,'parentNode',n);if(n===e)n=null;}}\
     n=d;}\
     return t.replace(/\\s+/g,\" \").trim();})";

/// What a read of every match takes: all of them, or the one that a
/// trailing `~<n>` names, if there are so many.
pub(crate) fn picked_of<T>(matched: Vec<T>, ordinal: Option<u64>) -> Vec<T> {
    match ordinal {
        None => matched,
        Some(at) => matched
            .into_iter()
            .nth(at as usize - 1)
            .into_iter()
            .collect(),
    }
}

/// The same of a script's list expression.
pub(crate) fn picked_list(list: &str, ordinal: Option<u64>) -> String {
    match ordinal {
        None => format!("[...{list}]"),
        Some(at) => format!("[...{list}].slice({},{at})", at - 1),
    }
}

/// One `css=`/`testid=` floor locator's pieces: the raw selector, its
/// JSON-quoted spelling for scripts, and the ordinal a raw ordinal
/// carried. Other kinds are outside the floor — the class driver and
/// the engines' page agree on that refusal.
pub(crate) fn locator_parts(locator: &str) -> Result<(String, String, Option<u64>), PageError> {
    let kind = locator.split('=').next().unwrap_or_default();
    match parse_locator(locator) {
        Ok(Locator::Css { selector, ordinal }) => {
            let quoted = serde_json::to_string(&selector).map_err(|error| {
                PageError::Backend(Error::Protocol(format!("the selector: {error}")))
            })?;
            Ok((selector, quoted, ordinal))
        }
        Ok(Locator::TestId { id, ordinal }) => {
            // The selector reaches the page as a JSON string, quoted,
            // exactly as the css arm's does.
            let raw = format!(
                "[data-testid={}]",
                serde_json::to_string(&id).map_err(|error| {
                    PageError::Backend(Error::Protocol(format!("the test id: {error}")))
                })?
            );
            let quoted = serde_json::to_string(&raw).map_err(|error| {
                PageError::Backend(Error::Protocol(format!("the test id: {error}")))
            })?;
            Ok((raw, quoted, ordinal))
        }
        Ok(_) => Err(PageError::LocatorUnsupported(kind.to_owned())),
        // Vet refuses a literal that breaks the grammar, so a parse
        // failure here means interpolation produced the text.
        Err(_) => Err(PageError::LocatorUnparseable(locator.to_owned())),
    }
}

/// Why a page operation failed, split by the exit class its reader
/// maps it to: the step errors are execution errors, [`PageError::Backend`]
/// is infrastructure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PageError {
    #[error("the locator {0:?} matched no element")]
    LocatorZero(String),
    #[error("the locator {0:?} matched {1} elements, not one")]
    LocatorAmbiguous(String, usize),
    #[error(
        "the page answered nothing though the browser did ({0}); a script of it may be running \
         without end, or the page it was sent to has not answered"
    )]
    Silent(String),
    #[error(
        "the page answered too late ({0}): a script of it runs that long, or the page it was \
         sent to had not come"
    )]
    Busy(String),
    #[error("the locator {0:?} asked for the ordinal ~{1} of {2} matched elements")]
    LocatorOrdinalRange(String, u64, usize),
    #[error("the role/label locator {0:?} cannot resolve {1}")]
    LocatorAxScope(String, String),
    #[error("the text or focused locator {0:?} cannot resolve {1}")]
    LocatorDomScope(String, String),
    #[error("the element that {0:?} matched has no attribute {1:?}")]
    AttrAbsent(String, String),
    #[error("the {0:?} field of one item of {1:?} matched nothing")]
    FieldAbsent(String, String),
    #[error("the element that {0:?} matched has no value")]
    ValueAbsent(String),
    #[error("the engine reports no {0:?} style property on {1:?}")]
    StylePropUnknown(String, String),
    #[error("the point {0:.0},{1:.0} hits no element")]
    HitTestEmpty(f64, f64),
    #[error(
        "the element {0:?} matched is not laid out (display: none), so it has no point to act on"
    )]
    NotLaidOut(String),
    #[error(
        "the element {0:?} matched lies outside the window, at {1:.0},{2:.0}, and does not scroll into it: no pointer reaches it (a larger `viewport` may)"
    )]
    OutsideWindow(String, f64, f64),
    #[error(
        "the document in the frame {0:?} did not load: the browser shows its own error page there, or nothing"
    )]
    FrameElsewhere(String),
    #[error(
        "the frame {0:?} matched shows a document of another origin or one that did not load: class full on chromium enters one of another origin, {1} does not"
    )]
    FrameAbroad(String, &'static str),
    /// An action the element did not take, and why.
    #[error("{0}")]
    NoEffect(String),
    /// The page closed itself or went to another under the step.
    #[error("{0}")]
    PageGone(String),
    #[error("the screenshot failed: {0}")]
    ScreenshotFailed(String),
    #[error("the eval script threw: {0}")]
    EvalFailed(String),
    #[error("a script of the page threw as it was read: {0}")]
    PageThrew(String),
    #[error("the eval read layout through {0}, which class light has not")]
    EvalLayoutRead(String),
    #[error(
        "the jump buffer filled at {0} events before the stability read drained it; \
         elide the animating element or arm closer to the read"
    )]
    StabilityTruncated(usize),
    #[error(
        "the audit found more than {0} violating nodes; the page is past what one \
         read can name, so it refuses rather than answer a silent prefix"
    )]
    AxeTruncated(usize),
    #[error("the navigation failed: {0}")]
    NavigationFailed(String),
    /// The `allow-hosts` guard failed the navigation's own request, or a
    /// redirect of it: the origin it named.
    #[error(
        "allow-hosts refused the navigation: a document request to {0}, a host the document \
         does not allow"
    )]
    HostRefused(String),
    /// An address no page of a run may go to in a browser webprobe
    /// attached to, and why.
    #[error("--attach refused the step: {0}")]
    AttachRefused(String),
    /// A challenge holds the page and the automatic solver stopped at
    /// it: the document asked for was never reached.
    #[error("{0}")]
    ChallengeStopped(#[from] webprobe_solver::Stop),
    #[error("{0} did not happen within {1} ms")]
    TimedOut(String, u64),
    #[error("the session aborted the wait: its client cancelled the command or its budget ran out")]
    Cancelled,
    #[error("the {0} locator kind is outside the css=/testid= floor")]
    LocatorUnsupported(String),
    #[error("the locator {0:?} does not follow the locator grammar")]
    LocatorUnparseable(String),
    #[error("the {0} wait form has no verified event yet")]
    WaitUnsupported(String),
    #[error("this browser's declaration does not support {0}")]
    CapabilityRefused(&'static str),
    #[error(
        "the context {0:?} is re-entered with options it did not open with; a session's context \
         options are single-assignment"
    )]
    ContextOptionsDiffer(String),
    #[error(
        "the browser-process options froze when the session opened its first context; {0:?} \
         asks for different ones"
    )]
    ProcessOptionsFrozen(String),
    #[error(
        "the key chord {0:?} names no key: Enter, Tab, Escape, Space, Backspace, Delete, Home, End, PageUp, PageDown, ArrowUp, ArrowDown, ArrowLeft, ArrowRight, a letter or a digit do"
    )]
    KeyUnknown(String),
    #[error("a cookie named {0:?} matched {1} cookies, not one")]
    CookieUnmatched(String, usize),
    #[error("the browser refused to store the cookie {0}")]
    CookieWriteFailed(String),
    /// The browser gave up a font face of the document.
    #[error("the font {0} could not be loaded")]
    FontFailed(String),
    /// What a step gives the browser to set is nothing it knows.
    #[error("the browser takes no {0}")]
    Unusable(String),
    #[error("no response matched {0:?}{1}")]
    ResponseUnmatched(String, String),
    /// An `in-frame` locator that matched an element of another kind.
    #[error("the element {0:?} matched is no frame")]
    NotAFrame(String),
    #[error("the download failed: {0}")]
    DownloadFailed(String),
    #[error("the main document's response body is unavailable: {0}")]
    SourceUnavailable(String),
    #[error(transparent)]
    Backend(#[from] Error),
}

/// What an `html` read asks of the page.
#[derive(Clone, Copy, Debug, Default)]
pub struct HtmlOptions {
    /// The element's `innerHTML` (the default); false is its `outerHTML`.
    pub inner: bool,
    /// Every match in document order, the empty list over none.
    pub all: bool,
    /// Serialise the open shadow roots, never a closed one.
    pub shadow: bool,
}

/// The main document's response body and the `Content-Type` it came
/// with, when it had one.
#[derive(Clone, Debug)]
pub struct SourceBody {
    pub bytes: Vec<u8>,
    pub content_type: Option<String>,
}

/// A watch that a block arms for its steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Armed {
    Response,
    Requests,
    Download,
}

/// What the browser said about the download that completed: each field
/// is `None` where the engine announces no download event.
#[derive(Clone, Debug, Default)]
pub struct DownloadInfo {
    pub url: Option<String>,
    pub suggested_name: Option<String>,
}

/// One `field` of a list read, as the driver extracts it.
#[derive(Clone, Debug)]
pub struct ListField {
    pub name: String,
    pub kind: FieldKind,
    pub of: Option<String>,
    pub attr_name: Option<String>,
}

/// One per-element jump event a `stability` read drains: the element's
/// name (`#id`, `testid=` or tag), how far its page-coordinate box
/// moved in CSS pixels, and the pair of animation frames it moved over.
#[derive(Clone, Debug)]
pub struct StabilityJump {
    pub name: String,
    pub distance: f64,
    pub from_frame: u64,
    pub to_frame: u64,
}

/// What an `overflow-x` read answers: the scroll and client extents of
/// the page or of one scroll container, in whole CSS pixels.
#[derive(Clone, Copy, Debug)]
pub struct Overflow {
    pub scroll_width: u64,
    pub client_width: u64,
    pub scroll_height: u64,
    pub client_height: u64,
}

/// How many jump events the instrument buffers before it stops
/// recording and the read refuses. A page that animates without end
/// fills it; the refusal names the cause instead of answering a silent
/// prefix.
pub const STABILITY_CAP: usize = 1024;

/// One violated axe rule on one node: the rule id, its impact, the fix
/// hint and its documentation url, the node's selector chain and html
/// snippet.
#[derive(Clone, Debug)]
pub struct AxeViolation {
    pub rule: String,
    pub impact: String,
    pub help: String,
    pub url: String,
    pub target: String,
    pub html: String,
}

/// How many violating nodes one `axe` read answers before it refuses:
/// a page past the cap gets the refusal, never a silent prefix.
pub const AXE_ROWS_CAP: usize = 512;

/// The page operations the interpreter's steps need. One trait, one
/// attached target behind it; implementations never degrade a refusal.
pub trait BrowserDriver {
    /// Arm the shared cancellation cell the session's abort sources
    /// trip: an armed wait loop returns [`PageError::Cancelled`]
    /// within one poll slice of the trip. A one-shot run never arms
    /// it, so its waits answer only their own deadlines.
    fn arm_cancel(&mut self, cancel: crate::cancel::Cancel);
    /// Take the run's secrets out of a page's words before they are cut.
    fn arm_redaction(&mut self, _redact: crate::transport::Redact) {}
    /// What an editor made of the text the last `fill` gave it, in its own
    /// signs: the run hides it as it hides that text.
    fn take_held(&mut self) -> Vec<String> {
        Vec::new()
    }
    /// Open the run's next browser context: the jar and the pages of
    /// the block that follows belong to it. One context at a time —
    /// a context opened while another is live is refused.
    /// The document's name for it decides only in an attached browser,
    /// where a named context is one of webprobe's own, without the
    /// browser's sign-ins, and an unnamed one is the browser's.
    fn open_context(&mut self, name: Option<&str>) -> Result<(), PageError>;
    /// Close the current context and every page it holds.
    fn close_context(&mut self) -> Result<(), PageError>;
    /// Open the session's context `name` names, or re-enter the context
    /// that name already opened: the answer says whether it re-entered.
    /// An unnamed context addresses the session's persistent default.
    /// A named context persists until the session ends; re-entry with
    /// different options is refused by name.
    fn open_named_context(&mut self, name: Option<&str>) -> Result<bool, PageError>;
    /// A session's next command starts from the default context: the
    /// current page parks into its own context and the pointer returns
    /// to the default, opening nothing.
    fn enter_default_context(&mut self);
    /// A persistent-profile run shares the browser's own default
    /// context instead of creating one: the reused profile's jar is the
    /// jar the run reads and writes.
    fn enable_shared_profile(&mut self);
    /// The policy every page of the next context runs under.
    fn set_context_policy(&mut self, policy: ContextPolicy);
    /// The credential the browser's proxy challenge is answered with,
    /// for every page opened from now on. Set once, before the first
    /// context.
    fn set_proxy_credentials(&mut self, credentials: ProxyCredentials);
    /// The `allow-hosts` guard every page opened from now on routes
    /// through: a request to a host it does not allow is failed before
    /// it is sent; `None` opens pages with no guard. A page keeps the
    /// guard it was opened under, so the caller sets one while no
    /// context is live (before the first, or after a reset).
    fn set_host_guard(&mut self, guard: Option<std::sync::Arc<crate::hostguard::HostGuard>>);
    /// The guard pages open under now.
    fn host_guard(&self) -> Option<std::sync::Arc<crate::hostguard::HostGuard>>;
    /// Whether any browser context is open, the default or a named one:
    /// a context keeps the guard it was opened under.
    fn any_context_open(&self) -> bool {
        self.context_live()
    }
    /// The requests the host guard failed since the last take, and how
    /// many more it counted without keeping; none without a guard.
    fn take_host_refusals(&mut self) -> (Vec<crate::hostguard::HostRefusal>, usize);
    /// The automatic challenge solver the page's navigations use, set
    /// once, before the first context. Without one none is found and
    /// none is solved.
    fn set_challenge_solver(&mut self, solver: crate::SolverLaunch);
    /// The solver's log lines since the last take, oldest first: one
    /// per solve attempt with its outcome, and one whenever a limit or
    /// a missing key stops the solving.
    fn take_solver_log(&mut self) -> Vec<String>;
    /// Whether a context (or a live page of one) stands: an open
    /// context, a current page or a parked page. A session that keeps
    /// one context across commands asks this before opening another.
    fn context_live(&self) -> bool;
    /// Attach the page's target. Called before the page's first
    /// browser-touching step, so a page whose steps never reach a
    /// driver call never attaches.
    fn open_page(&mut self) -> Result<(), PageError>;
    /// Open one page of the current context by name, or re-enter the
    /// live page the name names. The answer says whether it re-entered.
    fn open_named_page(&mut self, name: Option<&str>) -> Result<bool, PageError>;
    /// Close the current anonymous page's target; a named page stays
    /// live for re-entry.
    fn close_page(&mut self) -> Result<(), PageError>;
    /// Close one named page of the current context.
    fn close_named_page(&mut self, name: &str) -> Result<(), PageError>;
    /// Park the current page, when one is current, keeping it live for
    /// re-entry by name; a session does this between segments so the
    /// next segment's default page restores instead of attaching a
    /// second target under the same name.
    fn park_current(&mut self);
    /// A session's default page outlives its segments: an anonymous
    /// page parks instead of closing at its block's end, and the next
    /// anonymous open re-enters it — the same target, not a fresh one
    /// at about:blank. One-shot runs keep the closing behavior.
    fn enable_sticky_default_page(&mut self);

    /// Whose silence a call that passed its deadline met. A browser that
    /// still answers for itself is sound, so the page is what hangs, and
    /// it will hang again: the step's error, not the host's.
    fn whose_silence(&mut self, error: PageError) -> PageError {
        error
    }

    /// A step was cancelled while the page kept it waiting: the page may
    /// hang, which the next navigation then ends first.
    fn let_go(&mut self) {}

    fn goto(&mut self, url: &str, until: LoadState, timeout: Duration) -> Result<(), PageError>;
    fn history(
        &mut self,
        which: History,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), PageError>;
    fn wait_load(&mut self, state: LoadState, timeout: Duration) -> Result<(), PageError>;
    fn page_url(&mut self) -> Result<String, PageError>;
    /// The address that did not load, where the current page is the
    /// browser's own error page for it: nothing on it is the site's.
    fn error_page(&mut self) -> Result<Option<String>, PageError> {
        Ok(None)
    }
    fn page_title(&mut self) -> Result<String, PageError>;
    fn count(&mut self, locator: &str) -> Result<u64, PageError>;
    fn read_element(&mut self, locator: &str, kind: ElementKind) -> Result<String, PageError>;
    /// `html`: the rendered document when `locator` is `None`, else the
    /// markup of the element it matches, or of every match with
    /// `options.all` (the empty list over none).
    fn read_html(
        &mut self,
        locator: Option<&str>,
        options: HtmlOptions,
    ) -> Result<Vec<String>, PageError>;
    /// Arm the watch a `source=#true` read needs, before the navigations
    /// it may follow. Refused where the class declares no `source-body`.
    fn arm_source(&mut self) -> Result<(), PageError>;
    /// The main document's response body as received.
    fn read_source(&mut self) -> Result<SourceBody, PageError>;
    /// What the browser named for the download `take_download` last
    /// returned.
    fn take_download_info(&mut self) -> DownloadInfo;
    fn read_attr(&mut self, locator: &str, name: &str) -> Result<String, PageError>;
    /// One row of field values per matched element, fields in the order
    /// given; `None` in a cell is an absent field the caller names.
    fn read_list(
        &mut self,
        locator: &str,
        fields: &[ListField],
        limit: Option<u64>,
    ) -> Result<Vec<Vec<Option<String>>>, PageError>;

    /// `style <locator> { props … }`: one row of property to computed
    /// value per match when `all`, else the one match's row.
    fn read_style(
        &mut self,
        target: &str,
        props: &[String],
        pseudo: Option<&str>,
        all: bool,
    ) -> Result<Vec<Vec<(String, String)>>, PageError>;
    /// `box <locator>`: x, y, width, height in CSS pixels, per match
    /// when `all`, else the one match.
    fn read_box(&mut self, target: &str, all: bool)
    -> Result<Vec<(f64, f64, f64, f64)>, PageError>;
    /// The same boxes in page coordinates, the space a clip captures in:
    /// viewport boxes plus the scroll offsets, and a frame's place added.
    /// With `from_window`, as they lie in the window.
    fn read_page_box(
        &mut self,
        target: &str,
        all: bool,
        from_window: bool,
    ) -> Result<Vec<(f64, f64, f64, f64)>, PageError>;
    /// How many pixels of a screenshot make a CSS pixel.
    fn pixel_ratio(&mut self) -> f64;
    /// Whether the page goes on to the left of where it starts, as one
    /// written from right to left does.
    fn runs_left(&mut self) -> bool {
        false
    }
    /// `overflow-x`: scroll and client extents of the page, or of the
    /// one scroll container `within` names.
    fn read_overflow_x(&mut self, within: Option<&str>) -> Result<Overflow, PageError>;
    /// `hit-test <x> <y>`: the record of the element the point hits.
    fn hit_test(&mut self, x: f64, y: f64) -> Result<Vec<(String, String)>, PageError>;
    /// `cls`: the cumulative layout shift, eliding the shifts of the
    /// elements the locators name.
    fn read_cls(&mut self, elide: &[String]) -> Result<f64, PageError>;
    /// `stability arm`: open the per-element jump observation window.
    /// The instrument itself is the driver's own, installed at page
    /// open; the arm drops what the window held.
    fn stability_arm(&mut self) -> Result<(), PageError>;
    /// `stability`: the per-element jump events since the window
    /// opened, eliding the jumps of the elements the locators name.
    /// The drain empties the window.
    fn read_stability(&mut self, elide: &[String]) -> Result<Vec<StabilityJump>, PageError>;
    /// `axe`: inject the resolved axe-core bundle into the page and
    /// answer the violated rules of the audited tags, scoped to the
    /// page or one element. The script is webprobe's own.
    fn run_axe(
        &mut self,
        bundle: &str,
        scope: Option<&str>,
        tags: &[String],
        timeout: Duration,
    ) -> Result<Vec<AxeViolation>, PageError>;
    /// Give the page, where it went to another document by itself, what the
    /// document it left was given and is to hold on.
    fn keep_up(&mut self) -> Result<(), PageError> {
        Ok(())
    }
    /// How many documents the page has gone to: another number than before
    /// says that it stands at another one.
    fn documents(&self) -> u64 {
        0
    }
    /// `screenshot`: the PNG bytes of exactly one scope.
    fn screenshot(&mut self, shot: &crate::geometry::Shot) -> Result<Vec<u8>, PageError>;

    /// The frames of another origin the last `screenshot` shows blank, since
    /// they lie outside the window.
    fn undrawn(&self) -> &[String] {
        &[]
    }

    /// Hold the page's CSS animations and transitions at their
    /// non-animated state, or let them go again: a picture and the places
    /// read for it are of one state then. On the channel `emulate
    /// text-zoom` rides.
    fn freeze(&mut self, hold: bool) -> Result<(), PageError>;
    /// Once a `screenshot` and what is read for it are done: the page as
    /// it was laid out before.
    fn settle_window(&mut self) -> Result<(), PageError> {
        Ok(())
    }
    /// `eval`: run one script, answer its JSON text, within the bound.
    fn eval_script(&mut self, script: &str, timeout: Duration) -> Result<String, PageError>;
    /// `init-script`: install on every page the context opens from here
    /// on, and on the current page now.
    fn add_init_script(&mut self, script: &str) -> Result<(), PageError>;

    /// Click one element: node-addressed on the light class, a trusted
    /// coordinate dispatch on full. The coordinate forms (a button,
    /// count or modifiers beyond the plain one) need real geometry.
    /// An element a person could not click is waited for, at most `wait`,
    /// and then is not clicked: [`PageError::NoEffect`].
    fn click(
        &mut self,
        target: &str,
        button: webprobe_kdl::types::Button,
        count: u64,
        modifiers: &[String],
        wait: Duration,
    ) -> Result<String, PageError>;
    /// Type into one field.
    /// A field a person cannot use is waited for, at most `wait`, then
    /// left as it is.
    fn fill(&mut self, target: &str, value: &str, wait: Duration) -> Result<String, PageError>;
    /// Whether the last `click` or `fill` did what a person could not
    /// have, which its words then say; asking clears it.
    fn take_doubt(&mut self) -> bool {
        false
    }
    /// What the page asked for since the last action began and was
    /// refused (a question, a download into a person's folder), as a
    /// clause; asking clears it.
    fn take_refused(&mut self) -> Option<String> {
        None
    }
    /// Watch from here on for a page the next action opens.
    fn watch_opening(&mut self) -> Result<(), PageError> {
        Ok(())
    }
    /// Where the action since [`BrowserDriver::watch_opening`] opened
    /// another page in the place of this one, wait until its document is
    /// there, so that the next step meets that page and not the last;
    /// `false` where it was not within `timeout`.
    fn await_opening(&mut self, _timeout: Duration) -> Result<bool, PageError> {
        Ok(true)
    }
    /// Dispatch key chords, to the focused element or `on`.
    fn press(&mut self, keys: &[String], on: Option<&str>) -> Result<String, PageError>;
    /// Hover, focus, check, uncheck and tap one element.
    fn hover(&mut self, target: &str) -> Result<String, PageError>;
    fn focus(&mut self, target: &str) -> Result<String, PageError>;
    fn check(&mut self, target: &str, uncheck: bool) -> Result<String, PageError>;
    /// As a `click`, `wait`s for an element a finger could not reach.
    fn tap(&mut self, target: &str, wait: Duration) -> Result<String, PageError>;
    fn blur(&mut self) -> Result<String, PageError>;
    /// Scroll the page or one element, by offsets or to an end.
    fn scroll(&mut self, scroll: Scroll) -> Result<String, PageError>;
    /// Choose one option of a select element.
    fn select(
        &mut self,
        target: &str,
        option: &str,
        by: SelectBy,
        wait: Duration,
    ) -> Result<String, PageError>;
    /// Give one file input its files.
    fn upload(&mut self, target: &str, files: &[std::path::PathBuf]) -> Result<String, PageError>;
    /// Move the pointer to an element in bounded steps.
    fn mouse_path(&mut self, target: &str, steps: u64) -> Result<String, PageError>;
    /// Wheel over one element.
    fn wheel(&mut self, target: &str, dx: i64, dy: i64) -> Result<String, PageError>;
    /// Remove or hide the elements the locators match.
    fn mutate(&mut self, targets: &[String], hide: bool) -> Result<String, PageError>;
    fn set_attr(&mut self, target: &str, name: &str, value: &str) -> Result<String, PageError>;
    fn remove_attr(&mut self, target: &str, name: &str) -> Result<String, PageError>;
    /// Whether the focus assertion holds: the active element is the
    /// target, or inside `within`, or — with `none` — is nothing.
    fn focused(
        &mut self,
        target: Option<&str>,
        within: Option<&str>,
        none: bool,
    ) -> Result<bool, PageError>;
    /// The element that has the focus, by its tag and id, or a class.
    fn focus_name(&mut self) -> String {
        "the focus elsewhere".to_owned()
    }
    /// Run the children of an `in-frame` against one frame's document.
    fn enter_frame(&mut self, target: &str, timeout: Duration) -> Result<(), PageError>;
    /// Hold a read behind a page an action left arriving, so that half a
    /// document never answers for the whole.
    fn await_arrival(&mut self, _timeout: Duration) -> Result<(), PageError> {
        Ok(())
    }
    fn leave_frame(&mut self) -> Result<(), PageError>;
    /// `wait <target> <state>`: poll to the condition or the deadline;
    /// the answer is the ms it took.
    fn wait_for(
        &mut self,
        target: &str,
        state: webprobe_kdl::types::ElementState,
        timeout: Duration,
    ) -> Result<u64, PageError>;
    /// `wait-network-idle`: no more than `max_inflight` requests in
    /// flight, continuously for the quiet window.
    fn wait_network_idle(
        &mut self,
        quiet_ms: u64,
        max_inflight: u64,
        timeout: Duration,
    ) -> Result<u64, PageError>;
    /// `wait-animations-settled`, optionally inside one subtree.
    fn wait_animations(
        &mut self,
        within: Option<&str>,
        timeout: Duration,
    ) -> Result<u64, PageError>;
    /// `wait-fonts`: the document's FontFaceSet reports loaded.
    fn wait_fonts(&mut self, timeout: Duration) -> Result<u64, PageError>;
    /// Every guard observation since the last drain.
    fn drain_guard_events(&mut self) -> Vec<crate::waits::GuardEvent>;
    /// Every request URL the page started since the last drain, for the
    /// external guard. A page whose network watch could not arm answers
    /// the error, never silence.
    fn take_request_urls(&mut self) -> Result<Vec<String>, PageError>;
    /// Arm the run-wide HAR capture: the browser's network events
    /// accumulate from here on, across every page and context, for one
    /// HAR at the run's end.
    fn arm_har(&mut self) -> Result<(), PageError>;
    /// The accumulated HAR 1.2 document, every buffered entry folded
    /// in. Refused when no capture was armed.
    fn take_har(&mut self) -> Result<String, PageError>;

    /// The context's cookies, matched to `url` by the browser's own jar
    /// semantics; a `name` that matches zero or several is an error.
    fn read_cookies(
        &mut self,
        name: Option<&str>,
        url: Option<&str>,
    ) -> Result<Vec<crate::context::CookieRecord>, PageError>;
    /// The url each live page of the current context stands at, parked
    /// pages first in the order they were opened, the current page
    /// last; the blank page is not listed.
    fn page_urls(&mut self) -> Result<Vec<String>, PageError>;
    /// Write one cookie into the context's jar.
    fn write_cookie(&mut self, cookie: &crate::context::CookieWrite) -> Result<(), PageError>;
    /// Clear the context's jar, or one cookie of it by name.
    fn clear_cookies(&mut self, name: Option<&str>) -> Result<(), PageError>;
    /// The browser's own default-context jar, read browser-wide: the
    /// jar a persistent-profile run leaves behind in the reused
    /// profile. No page is needed or opened.
    fn profile_jar(&mut self) -> Result<Vec<crate::context::CookieRecord>, PageError>;
    /// One storage area of the current page's origin, key to value.
    fn read_storage(
        &mut self,
        area: webprobe_kdl::types::StorageArea,
    ) -> Result<Vec<(String, String)>, PageError>;
    /// The current page's console lines since it attached, oldest
    /// first: each its level and its text.
    fn read_console(&mut self) -> Result<Vec<(String, String)>, PageError>;
    /// The context's extra request headers, applied to every page it
    /// opens and to the current page now.
    fn set_extra_headers(&mut self, headers: &[(String, String)]) -> Result<(), PageError>;
    /// Add one route rule; the context's pages route by every rule.
    fn add_route(&mut self, rule: crate::context::RouteRule) -> Result<(), PageError>;
    /// The context's viewport, applied to every page it opens and to
    /// the current page now.
    fn set_viewport(
        &mut self,
        width: u64,
        height: u64,
        dpr: Option<String>,
    ) -> Result<(), PageError>;
    /// The static and media emulation forms, gated per property.
    #[allow(clippy::too_many_arguments)]
    fn emulate(
        &mut self,
        color_scheme: Option<&str>,
        reduced_motion: Option<&str>,
        media: Option<&str>,
        touch: Option<bool>,
        javascript: Option<bool>,
        locale: Option<&str>,
        timezone: Option<&str>,
        text_zoom: Option<u64>,
    ) -> Result<String, PageError>;
    /// Arm response capture on the current page: every response from
    /// here on is a candidate for the read-back.
    fn arm_response(&mut self) -> Result<(), PageError>;
    /// The first response that matched `pattern` (and `method`, when
    /// named) since the arm, with its body read back.
    fn take_response(
        &mut self,
        pattern: &str,
        method: Option<&str>,
        timeout: Duration,
    ) -> Result<crate::context::ResponseRecord, PageError>;
    /// Arm a request watch on the current page for an
    /// `expect-no-request` container.
    fn arm_requests(&mut self) -> Result<(), PageError>;
    /// The first request since the arm that matched `pattern` (and
    /// `method` and the request `kind`, when named), waiting up to
    /// `window`; `None` when none was sent.
    fn watch_requests(
        &mut self,
        pattern: &str,
        method: Option<&str>,
        kind: Option<&str>,
        window: Duration,
    ) -> Result<Option<crate::context::RequestRecord>, PageError>;
    /// Begin watching for a download into `dir` on the current page.
    fn arm_download(&mut self, dir: std::path::PathBuf) -> Result<(), PageError>;
    /// Where files go that a page saves in an attached browser.
    fn keep_files(&mut self, _dir: std::path::PathBuf) {}
    /// Those files, once none is still coming, but for the ones a
    /// `download` took.
    fn settle_files(&mut self) -> (Vec<crate::files::SavedFile>, Option<PageError>) {
        (Vec::new(), None)
    }
    /// The time the next step has, and whether the document itself sets it.
    fn limit_step(&mut self, _bound: Option<Duration>, _written: bool) {}
    /// End a watch whose block ended before it was read: a later step is
    /// not to be judged by it.
    fn disarm(&mut self, _armed: Armed) {}
    /// What the last `watch_requests` saw without hearing what it asked for.
    fn unheard(&self) -> crate::context::Unheard {
        crate::context::Unheard::default()
    }
    /// Hear every request the browser can tell of, for `guard
    /// external=block`, on the pages opened from here on.
    fn hear_external(&mut self) {}
    /// Be ready, from the pages opened from here on, for a `route` or an
    /// `expect-no-request` that comes later.
    fn hear_requests(&mut self) {}
    /// The download that began after the arm: its file, once it is whole. `timeout` is how long nothing may be
    /// coming; a file on its way is given all its time, unless `firm`.
    fn take_download(
        &mut self,
        timeout: Duration,
        firm: bool,
    ) -> Result<std::path::PathBuf, PageError>;
    /// Arm a `popup` block on the current page: the page the triggers
    /// open next is the block's.
    fn arm_popup(&mut self) -> Result<(), PageError>;
    /// Bind the armed block's popup as page `name` of the opener's
    /// context, once loaded, and answer its url; the opener stays
    /// current. No popup within `timeout` is a timed-out step.
    fn bind_popup(&mut self, name: &str, timeout: Duration) -> Result<String, PageError>;
    /// Make the armed block's opener the current page again.
    fn resume_opener(&mut self) -> Result<(), PageError>;
    /// End the armed block whatever its outcome: close its popup and
    /// leave the opener current.
    fn close_popup(&mut self) -> Result<(), PageError>;
}

/// One of the ways to run a body over a target's element: in webprobe's
/// own world, or in the page's.
type PageAct = fn(&mut CdpPage, &str, &str) -> Result<Json, PageError>;

/// One scroll request, in whichever form the document wrote.
pub struct Scroll {
    pub target: Option<String>,
    pub x: Option<i64>,
    pub y: Option<i64>,
    pub to: Option<webprobe_kdl::types::ScrollTo>,
}

/// `through(k)`: how the window of a frame, whose element `k` is, lies in the
/// window of the document that holds it: `at(x,y)` maps a point, `box` a box.
/// Turned, mirrored or skewed, by itself or by what holds it, the middle of
/// the frame stays the middle of the box around it, and what lies beside it
/// goes by the product of the transforms' linear parts, as far as each
/// reaches the frame: none does of an element that takes no transform, nor
/// of what holds one in the top layer, and depth ends at the first element
/// that does not keep it. A zoom, which no transform tells of, is found by
/// the box's size. `odd` says that perspective moves a point of it by more
/// than a few pixels, which the box then evens out in part, or that it is turned
/// along a path: then no point of it is known.
macro_rules! frame_place {
    () => {
        "const through=k=>{const W=P(k,'ownerDocument').defaultView,f=M(k,'getBoundingClientRect'),\
         c=W.getComputedStyle(k),ow=P(k,'offsetWidth'),oh=P(k,'offsetHeight'),\
         left=P(k,'clientLeft')+parseFloat(c.paddingLeft),top=P(k,'clientTop')+parseFloat(c.paddingTop);\
         const far=(a,b,o)=>Math.max(Math.abs(a-o),Math.abs(b-o));let m=new DOMMatrix(),odd=false;\
         for(let n=k;n;n=P(n,'assignedSlot')||P(n,'parentElement')||M(n,'getRootNode').host){\
         const s=W.getComputedStyle(n);\
         if(n===k||!/^(inline|contents)$/.test(s.display)||P(n,'namespaceURI')!=='http://www.w3.org/1999/xhtml'){\
         if(n!==k){if(s.perspective!=='none'){const r=M(n,'getBoundingClientRect'),\
         o=s.perspectiveOrigin.split(' ').map(parseFloat);\
         if((Math.abs(m.m13)*ow+Math.abs(m.m23)*oh)/2/parseFloat(s.perspective)\
         *Math.hypot(far(f.left,f.right,r.left+o[0]),far(f.top,f.bottom,r.top+o[1]))>4)odd=true;}\
         if(s.transformStyle!=='preserve-3d'||!/^(visible|clip)$/.test(s.overflowX)||s.opacity<1||s.filter!=='none'||(s.backdropFilter||'none')!=='none'||\
         /opacity|filter|clip-path|mask|mix-blend|isolation/.test(s.willChange)||\
         s.clipPath!=='none'||s.isolation==='isolate'||s.mixBlendMode!=='normal'||(s.maskImage||'none')!=='none'||\
         /paint|strict|content/.test(s.contain))m=new DOMMatrix([m.m11,m.m12,0,m.m14,m.m21,m.m22,0,m.m24,0,0,1,0,0,0,0,1]);}\
         const l=new DOMMatrix();\
         if(s.rotate&&s.rotate!=='none'){const t=s.rotate.split(' '),d=t.pop(),v=t.length===3?t:\
         t[0]==='x'?[1,0,0]:t[0]==='y'?[0,1,0]:[0,0,1];l.multiplySelf(new DOMMatrix(`rotate3d(${v},${d})`));}\
         if(s.scale&&s.scale!=='none'){const[a,b=a,c=1]=s.scale.split(' ');l.multiplySelf(new DOMMatrix(`scale3d(${a},${b},${c})`));}\
         if(s.offsetPath&&s.offsetPath!=='none'){if(/^-?[\\d.]+deg$/.test(s.offsetRotate))\
         l.multiplySelf(new DOMMatrix(`rotate(${s.offsetRotate})`));else odd=true;}\
         if(s.transform!=='none')l.multiplySelf(new DOMMatrix(s.transform));\
         l.m41=l.m42=l.m43=0;m=l.multiply(m);if(l.m14||l.m24||l.m34){const r=M(n,'getBoundingClientRect'),\
         o=s.transformOrigin.split(' ').map(parseFloat);\
         if((Math.abs(m.m14)*ow+Math.abs(m.m24)*oh)/2*Math.hypot(far(f.left,f.right,r.left+o[0]),far(f.top,f.bottom,r.top+o[1]))>4)odd=true;}}\
         if([':modal',':popover-open',':fullscreen'].some(q=>{try{return M(n,'matches',q);}catch{return false;}}))break;}\
         let{a,b,c:g,d}=m;const near=v=>Math.abs(v)<1e-5;\
         if(near(b)&&near(g)&&a>0&&d>0){a=f.width/ow||1;d=f.height/oh||1;b=g=0;\
         return{odd,at:(x,y)=>[f.left+(left+x)*a,f.top+(top+y)*d],\
         box:(x,y,w,h)=>[f.left+(left+x)*a,f.top+(top+y)*d,w*a,h*d]};}\
         const z=f.width/(Math.abs(a)*ow+Math.abs(g)*oh)||1,high=(Math.abs(b)*ow+Math.abs(d)*oh)*z;\
         const at=(x,y)=>{const u=(left+x-ow/2)*z,v=(top+y-oh/2)*z;\
         return[(f.left+f.right)/2+a*u+g*v,(f.top+f.bottom)/2+b*u+d*v];};\
         return{odd:odd||Math.abs(high-f.height)>2+f.height/100,at,box:(x,y,w,h)=>{\
         const q=[at(x,y),at(x+w,y),at(x,y+h),at(x+w,y+h)],X=q.map(p=>p[0]),Y=q.map(p=>p[1]),\
         l=Math.min(...X),t=Math.min(...Y);return[l,t,Math.max(...X)-l,Math.max(...Y)-t];}};};"
    };
}

/// [`frame_place`] for the scripts of another module.
pub(crate) const FRAME_PLACE: &str = frame_place!();

/// `flat(from,to)`: whether `to` is `from` or holds it, over slots and
/// shadow hosts as a click travels. `kept(k,x,y)`: what keeps the pointer
/// from the frame `k` at a point of the window that holds it: what lies over
/// it, or why the browser passes the frame by, after a `!`. `above(x,y)`:
/// the same of the frames around this document, where the browser tells.
macro_rules! flat_tree {
    () => {
        concat!(frame_place!(),
        "const flat=(n,to)=>{while(n){if(n===to)return true;\
         n=P(n,'assignedSlot')||P(n,'parentNode')||P(n,'host');}return false;};\
         const kept=(k,x,y)=>{const r=M(k,'getRootNode'),q=r.elementFromPoint&&r.elementFromPoint(x,y);\
         if(!q||q===k)return null;\
         const s=P(k,'ownerDocument').defaultView.getComputedStyle(k);\
         if(s.visibility!=='visible')return'!it has visibility: '+s.visibility;\
         if(s.pointerEvents==='none')return'!it has pointer-events: none';\
         for(let n=k;n;n=P(n,'assignedSlot')||P(n,'parentElement')||M(n,'getRootNode').host)\
         if(M(n,'hasAttribute','inert'))return'!it is inert';\
         return flat(k,q)?'!it is clipped away there, or something drawn around it lies over it':q;};\
         const above=(x,y)=>{let w=P(e,'ownerDocument').defaultView;\
         while(w&&w!==w.parent&&w.frameElement){\
         const k=w.frameElement;[x,y]=through(k).at(x,y);\
         w=w.parent;const q=kept(k,x,y);if(q)return q;}return null;};\
         const hosts=g=>{let r=M(e,'getRootNode');\
         while(r&&r.nodeType===11&&r.host){if(r.host===g)return true;r=r.host.getRootNode();}\
         return false;};")
    };
}

/// How long a frame of another origin is given to tell of the pointer.
const HOVER_ARRIVES: Duration = Duration::from_secs(1);
/// A tap is sent once, so a busy browser gets longer to hand it on.
const TAP_ARRIVES: Duration = Duration::from_secs(5);

/// [`flat_tree`] for the scripts of another module.
pub(crate) const FLAT_TREE: &str = flat_tree!();

/// Two JavaScript functions over an element `e`. `hit(e)` is the point a
/// pointer aims at: the middle of its box where that is the element's own
/// and in view, else the middle of the first of its lines or visible
/// parts that is; where none is, as under a cover, the middle of what is
/// in view. `at(p)` is what lies at a point.
macro_rules! hit_point {
    () => {
        "const root=M(e,'getRootNode'),view=P(e,'ownerDocument').defaultView;\
         const at=p=>root.elementFromPoint?root.elementFromPoint(p[0],p[1]):null;\
         const hit=e=>{const mid=(r,c)=>{const cut=(a,b,m)=>c?(Math.max(a,0)+Math.min(b,m))/2:(a+b)/2;\
         return[cut(r.left,r.right,view.innerWidth),cut(r.top,r.bottom,view.innerHeight)];};\
         const all=M(e,'getBoundingClientRect'),whole=mid(all),seen=mid(all,1);\
         const own=p=>{const h=at(p),l=h&&M(h,'closest','label');\
         return h&&(h===e||M(e,'contains',h)||l&&l.control===e);};\
         const parts=e=>[...M(e,'getClientRects')].filter(r=>r.width&&r.height).map(r=>mid(r,1));\
         const bare=!M(e,'getClientRects').length,within=bare||P(e,'tagName')==='g'?\
         [...M(e,'querySelectorAll','*')].slice(0,100).flatMap(parts):[];\
         const found=[...(bare?[]:[whole,seen]),...parts(e),...within].find(own);if(found)return found;\
         return bare?[-1,-1]:at(whole)?whole:seen;};\
         const frames=(e,p)=>{const h=at(p);return !!h&&/^i?frame$/i.test(P(h,'tagName'));};"
    };
}

/// What tells of a page an action opens, in the order it happened: the
/// page being left may still be loading, and its own late events say
/// nothing of the next one.
const OPENING_EVENTS: &[&str] = &[
    "Page.frameStartedNavigating",
    "Page.frameNavigated",
    "Page.domContentEventFired",
    "Page.frameStoppedLoading",
    "Page.downloadWillBegin",
    "Network.loadingFailed",
    "Network.requestWillBeSent",
    "Network.responseReceived",
];

/// What tells that the page a `goto` or `reload` brings has loaded, in
/// the order it happened.
const LANDING_EVENTS: &[&str] = &[
    "Page.frameNavigated",
    "Page.domContentEventFired",
    "Page.loadEventFired",
    "Network.loadingFailed",
];

/// How far the page an action opens has come.
#[derive(Default)]
struct Opening {
    /// The document on its way, by its loader.
    coming: Option<String>,
    /// It stands, and is still being read.
    stands: bool,
    /// It is there, or came to nothing.
    settled: bool,
    /// The address it was asked of.
    address: Option<String>,
    /// What the browser gave as the reason it could not load it.
    why: Option<String>,
    /// The address the browser shows its own error page for.
    unreachable: Option<String>,
    /// The status its answer came with.
    status: Option<u64>,
    /// Its answer is one a browser keeps the page for: none at all, or a
    /// file.
    keeps_page: bool,
    /// It said it is a file to save.
    attached: bool,
}

fn is_attachment(headers: &serde_json::Map<String, Json>) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-disposition")
            && value.as_str().is_some_and(|value| {
                value
                    .trim_start()
                    .to_ascii_lowercase()
                    .starts_with("attachment")
            })
    })
}

impl Opening {
    fn note(&mut self, event: &Event, page: &crate::session::Session) {
        if event.session_id.as_deref() != Some(&page.session_id) {
            return;
        }
        let named = |at: &str| event.params.pointer(at).and_then(Json::as_str);
        let own = named("/frameId") == Some(&page.target_id);
        let coming = self.coming.as_deref();
        match event.method.as_str() {
            "Page.frameStartedNavigating"
                if own
                    && !named("/navigationType").is_some_and(|kind| kind.starts_with("same")) =>
            {
                *self = Self {
                    coming: named("/loaderId").map(str::to_owned),
                    address: named("/url").map(str::to_owned),
                    ..Self::default()
                };
            }
            // A redirect asks another address under the same request.
            "Network.requestWillBeSent" if coming.is_some() && named("/requestId") == coming => {
                self.address = named("/request/url").map(str::to_owned);
            }
            "Network.responseReceived" if coming.is_some() && named("/requestId") == coming => {
                self.status = event
                    .params
                    .pointer("/response/status")
                    .and_then(Json::as_u64);
                let headers = event
                    .params
                    .pointer("/response/headers")
                    .and_then(Json::as_object);
                let header = |wanted: &str| {
                    headers.and_then(|all| {
                        all.iter()
                            .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                            .and_then(|(_, value)| value.as_str())
                    })
                };
                self.attached = headers.is_some_and(is_attachment);
                self.keeps_page = matches!(self.status, Some(204 | 205))
                    || self.attached
                    || header("content-type").is_none_or(|value| !value.contains("html"));
            }
            "Page.frameNavigated" if coming.is_some() => {
                self.stands |= named("/frame/loaderId") == coming;
                if named("/frame/id") == Some(&page.target_id) {
                    let shown = named("/frame/unreachableUrl").map(str::to_owned);
                    self.unreachable = shown.or(self.unreachable.take());
                }
            }
            "Page.domContentEventFired" => self.settled |= self.stands,
            // A page the server answered nothing for, none or a file for
            // is not opened; another failure brings an error page.
            "Page.frameStoppedLoading" | "Page.downloadWillBegin" => {
                self.settled |= own && coming.is_some()
            }
            "Network.loadingFailed" if coming.is_some() && named("/requestId") == coming => {
                match named("/errorText") {
                    Some("net::ERR_ABORTED") => self.settled = true,
                    why => self.why = why.map(str::to_owned),
                }
            }
            _ => {}
        }
    }
}

/// The cause chromium's own error page shows, spelled as a navigation's
/// failure spells it.
pub(crate) fn error_code(page: &crate::session::Session) -> Option<String> {
    let look = "document.querySelector('.error-code')?.textContent??''";
    let params = json!({ "expression": look, "returnByValue": true });
    let answer = page.evaluate_in_world(params, CALL_TIMEOUT).ok()?;
    let code = crate::session::value_of(&answer, page.transport())
        .ok()?
        .ok()?;
    let code = code.as_str()?.trim().replace("HTTP ERROR ", "HTTP ");
    (!code.is_empty()).then_some(code)
}

/// Where a navigation to `url` had been sent on to, for one that failed:
/// the address of `loader`'s last request, where it is another.
fn led_to(sent: &Receiver<Event>, loader: Option<&str>, url: &str) -> String {
    let named = |event: &Event, at: &str| {
        event
            .params
            .pointer(at)
            .and_then(Json::as_str)
            .map(str::to_owned)
    };
    let last = sent
        .try_iter()
        .filter(|event| {
            named(event, "/loaderId").as_deref() == loader
                && named(event, "/type").as_deref() == Some("Document")
                && event.params.get("redirectResponse").is_some()
        })
        .last()
        .and_then(|event| named(&event, "/request/url"));
    last.filter(|last| last != url)
        .map(|last| format!(" after a redirect to {last}"))
        .unwrap_or_default()
}

/// The CDP page: the browser contexts the run or session holds — the
/// unnamed default first among them, named contexts beside it — each
/// context owning its jar, its parked pages and the settings its pages
/// open under, the current context's page attached, `about:blank` until
/// a navigation names somewhere else.
pub struct CdpPage {
    pub(crate) driver: Driver,
    pub(crate) session: Option<Session>,
    /// The current page's name; an anonymous page has none.
    pub(crate) current_name: Option<String>,
    /// What tells of a page the action in hand opens.
    opening: Option<Receiver<Event>>,
    /// What tells of a link a page handed to another application, and the
    /// scheme of the last one of each page's session.
    asked: Receiver<Event>,
    handed: std::collections::HashMap<String, String>,
    /// The browser contexts, in the order they opened; `current` picks
    /// the one whose settings and parked pages the page operations
    /// address. The unnamed entry is the session's (or run's) default.
    pub(crate) contexts: Vec<crate::context::ContextState>,
    /// The request headers the session's command in hand gives every
    /// page it uses; empty in a run and between commands.
    pub(crate) command_headers: Vec<(String, String)>,
    pub(crate) current: usize,
    /// The policy the next context the caller opens runs its pages
    /// under; the open applies it, and a re-entry compares against it.
    pub(crate) pending_policy: ContextPolicy,
    /// The credential the browser's proxy challenge is answered with,
    /// when the run declared a proxy with one.
    pub(crate) proxy_auth: Option<std::sync::Arc<ProxyCredentials>>,
    /// The `allow-hosts` guard, when the run declared one.
    pub(crate) host_guard: Option<std::sync::Arc<crate::hostguard::HostGuard>>,
    /// The light browser's own user agent, read from a page before the
    /// first override: lightpanda's `Browser.getVersion` names a
    /// chromium agent it never sends, so a language-only identity sends
    /// this one beside the language.
    pub(crate) own_agent: Option<String>,
    /// The time zone the current page emulates, `None` for the
    /// browser's own.
    pub(crate) zone: Option<String>,
    /// The time zone the light browser process was last set to, `None`
    /// for its own: lightpanda's override is process-wide, so the
    /// driver moves it to the current page's own zone whenever a page
    /// becomes current.
    pub(crate) light_zone: Option<String>,
    /// The media each page was told to be shown for: its features, and its
    /// type.
    pub(crate) media: BTreeMap<String, (Vec<Json>, Option<String>)>,
    /// The browser-process stance (certificate failures ignored) frozen
    /// at the first context a session opens; a later context asking for
    /// a different one is refused by name.
    pub(crate) process_stance: Option<bool>,
    /// The response capture's channels, armed by a `response` container.
    pub(crate) responses: Option<crate::context::ResponseWatch>,
    /// The request watch an `expect-no-request` container armed.
    pub(crate) request_watch: Option<crate::requests::RequestWatch>,
    /// The document sets the running step's limit itself.
    pub(crate) limited: bool,
    pub(crate) unheard: crate::context::Unheard,
    /// Whether `guard external=block` judges what the pages ask for.
    pub(crate) hears_external: bool,
    /// Whether the run has a `route` or an `expect-no-request`, or may.
    pub(crate) hears_requests: bool,
    /// The requests paused for it that are still to be told.
    pub(crate) paused: crate::requests::Paused,
    /// The shared and service workers, once something is to hear them.
    pub(crate) workers: Option<crate::workers::Workers>,
    /// What went past a route since the last guard drain.
    pub(crate) past: crate::workers::Past,
    /// The download watch a `download` container armed.
    pub(crate) download: Option<crate::context::DownloadWatch>,
    /// Where downloads arrive, from the first watch on.
    pub(crate) arrivals: Option<crate::context::Arrivals>,
    /// The frame that began the file the last `download` took.
    pub(crate) download_frame: Option<String>,
    /// The run-wide popup log, where the backend announces popups.
    pub(crate) popup_log: Option<crate::popup::PopupLog>,
    /// The `popup` block armed on the current page, if any.
    pub(crate) popup: Option<crate::popup::PopupWatch>,
    /// The documents of the `in-frame` blocks the walk is inside, each
    /// a JS expression naming a Document; the last one is current.
    pub(crate) frames: crate::frames::Nest,
    /// The pointer position the last dispatch left, viewport pixels.
    pub(crate) pointer: (f64, f64),
    /// Whether the last action did what a person could not have.
    doubtful: bool,
    /// What an editor holds after a `fill`, until the run has asked.
    held: Vec<String>,
    /// Whether a capture past the window took the page's scrollbar.
    pub(crate) beyond: bool,
    /// The frames the last picture shows blank.
    pub(crate) undrawn: Vec<String>,
    /// When the last few `download` steps began.
    pub(crate) downloads: VecDeque<Instant>,
    /// Whether the page left a step without an answer, by a script that
    /// may run without end.
    pub(crate) unanswered: bool,
    /// The guard channels, subscribed when the target attached.
    pub(crate) watch: Vec<std::sync::mpsc::Receiver<crate::transport::Event>>,
    /// The console channels, subscribed when the target attached, and
    /// the lines they have accumulated for a `console` read.
    pub(crate) console: Vec<std::sync::mpsc::Receiver<crate::transport::Event>>,
    pub(crate) console_lines: Vec<(String, String)>,
    /// The network accounting, armed when the target attached, and why
    /// it could not be when it could not.
    pub(crate) net: Option<crate::waits::NetWatch>,
    pub(crate) net_error: Option<String>,
    /// The load the last `goto` started, by the browser's own name.
    pub(crate) gone_to: Option<String>,
    /// The request channel the external guard observes: its own
    /// subscription, so draining it never touches the idle accounting's.
    pub(crate) requests: Option<std::sync::mpsc::Receiver<crate::transport::Event>>,
    /// The run-wide HAR recorder, armed by the `har` header's opt-in.
    pub(crate) har: Option<crate::har::HarWatch>,
    /// The document responses a `source=#true` read looks up.
    pub(crate) source: Option<crate::source::SourceWatch>,
    /// The url and name of the download the last take returned.
    pub(crate) last_download: Option<DownloadInfo>,
    /// The page, and the address, that answered an action on light with
    /// nothing to show in place of the page there was.
    emptied: Option<(String, String, bool)>,
    /// The last action's page had not come when its step ended.
    arriving: bool,
    /// Where the windows the pages opened were seen standing.
    pub(crate) window_urls: Vec<String>,
    /// The page being closed, whose requests are still the run's.
    pub(crate) closing: Option<Session>,
    /// What the pages closed since the last drain asked for.
    pub(crate) closed_urls: Vec<String>,
    /// The content type the page's last document was answered with.
    answered_type: Option<String>,
    /// A persistent-profile run shares the browser's own default
    /// context: its jar is the reused profile's, so no context is
    /// created or disposed.
    pub(crate) shared_profile: bool,
    /// The driver sheet of the current document — the DevTools
    /// inspector channel, browser-applied so no page CSP is
    /// consulted — or `None` until the next write creates it.
    pub(crate) inspector_sheet: Option<String>,
    /// The text zoom each page was given, by its session.
    pub(crate) zoomed: std::collections::HashMap<String, crate::context::Zoomed>,
    /// Whether the current session's CSS channel is on; per-session,
    /// like the sheet it carries.
    pub(crate) css_on: bool,
    /// A session's default page outlives its segments: the anonymous
    /// page parks instead of closing, and the next anonymous open
    /// re-enters it — the same target, its navigation intact.
    pub(crate) sticky_default: bool,
    /// The armed cancellation cell; untripped until a session abort
    /// source trips it. One-shot runs keep the fresh cell.
    pub(crate) cancel: crate::cancel::Cancel,
    /// The automatic challenge solver, when the tool set one; `None`
    /// means none is found and none is solved.
    pub(crate) solver: Option<webprobe_solver::Solver>,
}

/// What a context asks of the browser for every page it opens. Both
/// fields are per-session commands, so two contexts of one browser may
/// differ; the `service-workers` stance is compared exactly, so a
/// re-entry that writes a stance the context did not open with refuses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextPolicy {
    /// `ignore-https-errors`: server-certificate failures are ignored
    /// for this context's pages.
    pub ignore_https_errors: bool,
    /// The context's `service-workers` stance, when it wrote one; only
    /// `block` asks the browser for anything.
    pub service_workers: Option<webprobe_kdl::types::ServiceWorkers>,
    /// The context's declared `identity`, sent for every page and
    /// worker target it opens; `None` keeps the browser's own.
    pub identity: Option<webprobe_plan::IdentityRecord>,
}

/// The credential of the run's proxy, held for the browser's challenge
/// and for nothing else. It is built from a secret the run's vault
/// already holds, never printed (`Debug` names no byte) and never
/// compared or logged.
#[derive(Clone)]
pub struct ProxyCredentials {
    username: String,
    password: String,
}

impl ProxyCredentials {
    /// `user:password`, split at the first colon; a value with no colon
    /// or an empty user is no credential.
    pub fn parse(secret: &str) -> Option<Self> {
        let (username, password) = secret.split_once(':')?;
        (!username.is_empty()).then(|| Self {
            username: username.to_owned(),
            password: password.to_owned(),
        })
    }

    /// The answer to a proxy's `Fetch.authRequired`.
    pub(crate) fn answer(&self, request_id: &str) -> serde_json::Value {
        serde_json::json!({
            "requestId": request_id,
            "authChallengeResponse": {
                "response": "ProvideCredentials",
                "username": self.username,
                "password": self.password,
            },
        })
    }
}

impl std::fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyCredentials(<redacted>)")
    }
}

impl ContextPolicy {
    /// Whether the stance asks the browser to bypass the controlling
    /// service worker for this context's pages.
    pub fn blocks_service_workers(&self) -> bool {
        matches!(
            self.service_workers,
            Some(webprobe_kdl::types::ServiceWorkers::Block)
        )
    }
}

impl CdpPage {
    pub fn new(driver: Driver) -> Self {
        let asked = driver
            .transport()
            .subscribe("Page.frameRequestedNavigation");
        let host_guard = driver.owned().map(|owned| owned.guard());
        Self {
            driver,
            session: None,
            current_name: None,
            opening: None,
            asked,
            handed: Default::default(),
            contexts: Vec::new(),
            command_headers: Vec::new(),
            current: 0,
            pending_policy: ContextPolicy::default(),
            proxy_auth: None,
            host_guard,
            own_agent: None,
            zone: None,
            light_zone: None,
            media: BTreeMap::new(),
            process_stance: None,
            responses: None,
            request_watch: None,
            limited: false,
            unheard: crate::context::Unheard::default(),
            hears_external: false,
            hears_requests: false,
            paused: crate::requests::Paused::default(),
            workers: None,
            past: crate::workers::Past::default(),
            download: None,
            arrivals: None,
            download_frame: None,
            popup_log: None,
            popup: None,
            frames: crate::frames::Nest::default(),
            pointer: (0.0, 0.0),
            doubtful: false,
            held: Vec::new(),
            beyond: false,
            undrawn: Vec::new(),
            downloads: VecDeque::new(),
            unanswered: false,
            watch: Vec::new(),
            console: Vec::new(),
            console_lines: Vec::new(),
            net: None,
            net_error: None,
            gone_to: None,
            requests: None,
            har: None,
            source: None,
            last_download: None,
            emptied: None,
            arriving: false,
            window_urls: Vec::new(),
            closing: None,
            closed_urls: Vec::new(),
            answered_type: None,
            shared_profile: false,
            inspector_sheet: None,
            zoomed: std::collections::HashMap::new(),
            css_on: false,
            sticky_default: false,
            cancel: crate::cancel::Cancel::new(),
            solver: None,
        }
    }

    /// The current context, when one stands. Every page operation and
    /// every per-context setting addresses it.
    pub(crate) fn context(&self) -> Option<&crate::context::ContextState> {
        self.contexts.get(self.current)
    }

    /// The current context, mutable, when one stands.
    pub(crate) fn context_mut(&mut self) -> Option<&mut crate::context::ContextState> {
        self.contexts.get_mut(self.current)
    }

    /// The default context's place, when it stands.
    pub(crate) fn default_at(&self) -> Option<usize> {
        self.contexts
            .iter()
            .position(|context| context.name.is_none())
    }

    /// The browser's network counter, where its engine declares one.
    pub fn net_counts(&self) -> Option<crate::netcount::NetCounts> {
        self.driver.net_counts()
    }

    /// The identity the launched browser answered with.
    pub fn identity(&self) -> &crate::Identity {
        self.driver.identity()
    }

    /// Hand the browser back for the whole-scope teardown.
    pub fn into_driver(mut self) -> Driver {
        self.session = None;
        self.driver
    }

    pub(crate) fn page_mut(&mut self) -> Result<&Session, PageError> {
        self.session
            .as_ref()
            .ok_or_else(|| PageError::Backend(Error::Protocol("the page was never opened".into())))
    }

    pub(crate) fn session(&mut self) -> Result<&Session, PageError> {
        self.page_mut()
    }

    /// The declaration this binary speaks for; the gate reads it.
    pub(crate) fn declaration(&self) -> webprobe_plan::Declaration {
        self.driver.capabilities()
    }

    /// The document the current `in-frame` nesting resolves against.
    pub(crate) fn doc_expr(&self) -> String {
        match self.frames.last() {
            Some(inner) => inner.clone(),
            None => "document".to_owned(),
        }
    }

    /// A script that only reads, asked again of the next page where a
    /// navigation took the last one away under it. Never for a script
    /// that acts: it may have.
    pub(crate) fn read_json(&mut self, script: &str) -> Result<Json, PageError> {
        self.reread(|page| page.evaluate_json(script))
    }

    pub(crate) fn reread<T>(
        &mut self,
        mut read: impl FnMut(&mut Self) -> Result<T, PageError>,
    ) -> Result<T, PageError> {
        for _ in 0..REREADS {
            match read(self) {
                Err(error) if left_behind(&error) => std::thread::sleep(STALE_RETRY),
                other => return other,
            }
        }
        read(self)
    }

    /// One evaluate whose expression returns a JSON string; decoded.
    pub(crate) fn evaluate_json(&mut self, script: &str) -> Result<Json, PageError> {
        let text = self.text(script)?;
        crate::transport::parse_json(&text)
            .map_err(|error| PageError::Backend(Error::Protocol(format!("the page read: {error}"))))
    }

    /// The same in the page's own world, for what its scripts alone know.
    pub(crate) fn page_json(&mut self, script: &str) -> Result<Json, PageError> {
        match self.page_mut()?.evaluate(script)?.as_str() {
            Some(text) => crate::transport::parse_json(text)
                .map_err(|error| Error::Protocol(format!("the page read: {error}")).into()),
            None => Err(Error::Protocol("the page read answered no string".into()).into()),
        }
    }

    pub(crate) fn text(&mut self, script: &str) -> Result<String, PageError> {
        let answer = self
            .here()?
            .outcome(script)?
            .map_err(PageError::PageThrew)?;
        answer.as_str().map(str::to_owned).ok_or_else(|| {
            PageError::Backend(Error::Protocol("the page read answered no string".into()))
        })
    }

    /// Stop the navigation a cancel ended the wait for: left alone, it
    /// lands under the next command.
    fn stop_cancelled(&self, gone: &Result<(), PageError>) {
        if gone.is_err()
            && self.cancel.tripped()
            && let Some(page) = &self.session
        {
            let _ = page.call_within("Page.stopLoading", json!({}), Duration::from_secs(1));
        }
    }

    fn goto_impl(
        &mut self,
        url: &str,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), PageError> {
        let started = Instant::now();
        if let Some(why) = self.driver.owned().and_then(|owned| owned.refuses(url)) {
            return Err(PageError::AttachRefused(why));
        }
        self.pump_source();
        self.end_hung_script();
        self.gone_to = None;
        let page = self.page_mut()?.clone();
        let landing = page.transport().subscribe_all(LANDING_EVENTS);
        let loads = page.subscribe(reached_by(until));
        let answers = page.subscribe("Network.responseReceived");
        let sent = page.subscribe("Network.requestWillBeSent");
        if let Some(guard) = &self.host_guard {
            guard.begin_navigation();
        }
        // The step's own deadline governs the navigation: a browser
        // that answers nothing past it is a timed-out step, not a
        // crashed backend.
        let go = || page.call_within("Page.navigate", json!({ "url": url }), timeout);
        let answered = match self.driver.owned() {
            Some(owned) => owned.files().steer(&owned, &page.session_id, go),
            None => go(),
        };
        let answered = match answered.map_err(|error| deadline(error, "the navigation", timeout)) {
            // The watch has its own word on how long a file may take.
            Err(PageError::TimedOut(..)) if self.awaits_file() => return Ok(()),
            Err(PageError::Backend(Error::Protocol(why))) if why.contains("invalid URL") => {
                return Err(PageError::NavigationFailed(format!(
                    "{url:?} is no address a browser can go to"
                )));
            }
            answered => answered?,
        };
        self.gone_to = answered
            .get("loaderId")
            .and_then(Json::as_str)
            .map(str::to_owned);
        if let Some(reason) = answered.get("errorText").and_then(Json::as_str) {
            if !reason.is_empty() {
                // An armed download owns an aborted navigation: the
                // abort is the handover to the watch, which fails
                // closed on its own timeout when nothing downloads.
                if reason == "net::ERR_ABORTED" && self.download.is_some() {
                    return Ok(());
                }
                // A refusal of the guard's own is no transport failure:
                // the same navigation is refused every time.
                let frame = answered.get("frameId").and_then(Json::as_str);
                if let Some((guard, origin)) = self
                    .host_guard
                    .as_ref()
                    .zip(frame)
                    .and_then(|(guard, frame)| Some((guard, guard.refused_navigation(frame)?)))
                {
                    return Err(refused_by(guard, origin));
                }
                // An error answer without a body: what the server said.
                if reason == "net::ERR_HTTP_RESPONSE_CODE_FAILURE"
                    && let Ok(Some(status)) = self.heard_status(&answers)
                {
                    holds_page(status)?;
                }
                let reason = match reason {
                    "net::ERR_ABORTED" => {
                        "net::ERR_ABORTED: the address answers with a file or with nothing, not a \
                         page (a `download` takes a file)"
                    }
                    other => other,
                };
                let led = led_to(&sent, self.gone_to.as_deref(), url);
                return Err(PageError::NavigationFailed(format!("{reason}{led}")));
            }
        }
        // A same-document navigation (a fragment hop) answers without a
        // loader: the document stays, so no load event will follow and
        // the navigation itself is the settle.
        if answered.get("loaderId").is_none() {
            return Ok(());
        }
        self.frames.clear();
        // The new document owns no sheet: retire the old one and carry
        // the context's zoom across, as the target-level emulations
        // carry themselves.
        self.inspector_sheet = None;
        let left = timeout.saturating_sub(started.elapsed());
        let loader = answered.get("loaderId").and_then(Json::as_str);
        let what = format!("the load of {url}");
        let led = |error| match error {
            PageError::NavigationFailed(why) => {
                PageError::NavigationFailed(format!("{why}{}", led_to(&sent, loader, url)))
            }
            other => other,
        };
        self.await_landing(&landing, &loads, loader, until, left, &what)
            .map_err(led)?;
        // A challenge the document landed on is passed before its
        // status is judged, within what the step's own deadline left.
        self.pass_challenge(timeout.saturating_sub(started.elapsed()))?;
        // Chromium refuses an error-status navigation as the errorText
        // only when the answer has no body; an error page with a body
        // renders as content, as lightpanda renders every one. Each
        // class therefore observes the landed document's status itself.
        // The blank page is no response and has no status. By the
        // address asked for, never the one landed on: a navigation
        // that failed may leave a blank page too.
        if !(self.light() && url == "about:blank") {
            self.fail_on_landed_status(&answers, true)
                .map_err(|error| self.of_later_page(error, loader, timeout))
                .map_err(led)?;
        }
        self.apply_text_zoom()
    }

    /// A status the landed document answered may be that of a page the
    /// one asked for went on to: the failure names where.
    fn of_later_page(
        &mut self,
        error: PageError,
        asked: Option<&str>,
        timeout: Duration,
    ) -> PageError {
        let PageError::NavigationFailed(why) = error else {
            return error;
        };
        let moved = self
            .loader(timeout)
            .ok()
            .is_some_and(|now| asked.is_some_and(|asked| now != asked));
        let at = moved
            .then(|| {
                self.on_page(|page| page.read_json("JSON.stringify({u:location.href})"))
                    .ok()
            })
            .flatten()
            .and_then(|read| read.get("u").and_then(Json::as_str).map(str::to_owned));
        PageError::NavigationFailed(match at {
            Some(at) => format!("{why} at {at}, where the page went on to"),
            None => why,
        })
    }

    fn history_impl(
        &mut self,
        which: History,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), PageError> {
        let started = Instant::now();
        self.end_hung_script();
        let page = self.page_mut()?.clone();
        let answers = page.subscribe("Network.responseReceived");
        let before = self.loader(timeout)?;
        if let Some(guard) = &self.host_guard {
            guard.begin_navigation();
        }
        match which {
            History::Reload => {
                let landing = page.transport().subscribe_all(LANDING_EVENTS);
                let loads = page.subscribe(reached_by(until));
                let answer = call_settled(&page, "Page.reload", json!({}), timeout)?;
                self.frames.clear();
                self.inspector_sheet = None;
                self.await_landing(
                    &landing,
                    &loads,
                    None,
                    until,
                    timeout,
                    "the history navigation",
                )?;
                self.refused_landing(&answer, timeout)?;
            }
            History::Back | History::Forward => {
                let history = call_settled(&page, "Page.getNavigationHistory", json!({}), timeout)?;
                let entries = history
                    .get("entries")
                    .and_then(Json::as_array)
                    .ok_or_else(|| {
                        PageError::Backend(Error::Protocol("the history named no entries".into()))
                    })?;
                let at = history
                    .get("currentIndex")
                    .and_then(Json::as_u64)
                    .ok_or_else(|| {
                        PageError::Backend(Error::Protocol("the history named no index".into()))
                    })? as usize;
                let to = if which == History::Back {
                    at.checked_sub(1)
                } else {
                    Some(at)
                        .and_then(|at| at.checked_add(1))
                        .filter(|to| *to < entries.len())
                };
                let to = to.filter(|to| *to < entries.len()).ok_or_else(|| {
                    PageError::NavigationFailed(format!(
                        "the history has no entry {} to go to",
                        if which == History::Back {
                            "back"
                        } else {
                            "forward"
                        }
                    ))
                })?;
                let id = entries[to].get("id").cloned().ok_or_else(|| {
                    PageError::Backend(Error::Protocol("a history entry named no id".into()))
                })?;
                let left = self.loader(timeout)?;
                let go = || {
                    let entry = json!({ "entryId": id });
                    call_settled(&page, "Page.navigateToHistoryEntry", entry, timeout)
                };
                let answer = match self.driver.owned() {
                    Some(owned) => owned.files().steer(&owned, &page.session_id, go),
                    None => go(),
                }?;
                self.frames.clear();
                self.inspector_sheet = None;
                self.settle_history(&answer, to, &left, until, timeout)?;
                // At `commit` the document has not loaded: there is
                // nothing to judge yet.
                if until != LoadState::Commit {
                    self.refused_landing(&answer, timeout)?;
                }
            }
        }
        // The same contract as a `goto`: an error page is no landing. A
        // step within one document asked the server for nothing.
        if until != LoadState::Commit && self.loader(timeout)? != before {
            self.pass_challenge(timeout.saturating_sub(started.elapsed()))?;
            self.fail_on_landed_status(&answers, false)?;
        }
        self.apply_text_zoom()
    }

    /// End the script a page that answers nothing is held by, so that it
    /// can be left: asked by a navigation after a step the page did not
    /// answer in time. Until then the script goes on, for it may be only
    /// slow, and a page that answers keeps its scripts.
    fn end_hung_script(&mut self) {
        if !std::mem::take(&mut self.unanswered) {
            return;
        }
        let brief = Duration::from_secs(1);
        let Some(page) = self.session.clone().filter(|_| !self.light()) else {
            return;
        };
        let asked = page.call_within("Runtime.evaluate", json!({ "expression": "1" }), brief);
        if matches!(asked, Err(Error::CallDeadline(_))) {
            let _ = page.call_within("Runtime.terminateExecution", json!({}), brief);
        }
    }

    /// Whether a step that ran out of its built-in time leaves the wait to
    /// the `download` around it, which has its own word on a file's time.
    fn awaits_file(&self) -> bool {
        self.download.is_some() && !self.limited
    }

    /// The status of the document the page now stands on, by its class.
    /// `ask` lets light ask the address again where the engine told of no
    /// answer: a history entry's own document, a sent form's say, is not
    /// what its address answers now.
    fn fail_on_landed_status(
        &mut self,
        answers: &Receiver<Event>,
        ask: bool,
    ) -> Result<(), PageError> {
        if self.light() {
            self.fail_on_error_status(answers, ask)?;
            // A type light renders nothing of, as `+json`, would read as
            // an empty page.
            if let Some(kind) = self.answered_type.take()
                && self.download.is_none()
                && !matches!(
                    kind.as_str(),
                    "text/html" | "application/xhtml+xml" | "text/plain" | "application/json"
                )
                && self.shows_nothing()?
            {
                return Err(PageError::NavigationFailed(format!(
                    "the light browser shows nothing of {} answer: read it with `http`, or \
                         use class full",
                    if kind.is_empty() {
                        "an untyped".to_owned()
                    } else {
                        format!("this {kind:?}")
                    }
                )));
            }
            Ok(())
        } else {
            match self.fail_on_document_status() {
                // The document put another in its own place before it was
                // read: what the server answered for it stands.
                Err(error) if left_behind(&error) => match self.heard_status(answers)? {
                    Some(status) => holds_page(status),
                    None => Err(error),
                },
                judged => judged,
            }
        }
    }

    /// The status the page's last document was answered with, where the
    /// engine told of one.
    fn heard_status(&mut self, answers: &Receiver<Event>) -> Result<Option<u64>, PageError> {
        let page = self.page_mut()?.clone();
        // The engine answers a connection the server reset with the status
        // 0 and an empty page.
        let last = answers
            .try_iter()
            .filter(|event| {
                let named = |key: &str| event.params.get(key).and_then(Json::as_str);
                event
                    .session_id
                    .as_deref()
                    .is_none_or(|id| id == page.session_id)
                    && named("type") == Some("Document")
                    && named("frameId").is_none_or(|frame| frame == page.target_id)
            })
            .last();
        let Some(last) = last else { return Ok(None) };
        let said = |at: &str| last.params.pointer(at);
        // Chromium downloads such an answer; light stands on an empty page,
        // or shows the file as the site's page.
        let mime = said("/response/mimeType").and_then(Json::as_str);
        if self.light() && self.download.is_none() {
            let attached = said("/response/headers")
                .and_then(Json::as_object)
                .is_some_and(is_attachment);
            if attached || mime == Some("application/octet-stream") {
                let mime = mime.unwrap_or_default();
                return Err(PageError::NavigationFailed(format!(
                    "the answer is a file ({mime}), not a page"
                )));
            }
        }
        let status = said("/response/status").and_then(Json::as_u64);
        self.answered_type = said("/response/headers")
            .and_then(Json::as_object)
            .map(|headers| {
                headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                    .and_then(|(_, value)| value.as_str())
                    .unwrap_or_default()
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase()
            });
        Ok(status.filter(|status| *status > 0))
    }

    /// Light's half of the one goto contract: an error status fails
    /// the navigation, as chromium's errorText does, and so does an answer
    /// that carries no page. The navigation's own answer names the
    /// status. Where the engine told of none, the page's own same-origin
    /// re-fetch of its settled URL observes it; an unobservable status is
    /// the failure, never a pass. That re-fetch is the driver's, not the
    /// page's: it carries a token the network counter leaves out, so the
    /// `net` meter counts what full counts.
    fn fail_on_error_status(
        &mut self,
        answers: &Receiver<Event>,
        ask: bool,
    ) -> Result<(), PageError> {
        if let Some(status) = self.heard_status(answers)? {
            return holds_page(status);
        }
        if !ask {
            return Ok(());
        }
        let page = self.page_mut()?.clone();
        let token = crate::netcount::own_token();
        let header = crate::netcount::OWN_REQUEST_HEADER;
        let params = json!({
            "expression": format!(
                "fetch(location.href,{{headers:{{'{header}':'{token}'}}}})\
                 .then(r=>String(r.status)).catch(()=>'')"
            ),
            "returnByValue": true,
            "awaitPromise": true,
        });
        let net = page.transport().net();
        net.exempt(&token);
        let answer = page.evaluate_in_world(params, CALL_TIMEOUT);
        net.retire(&token);
        let answer = answer.map_err(|error| deadline(error, "the status read", CALL_TIMEOUT))?;
        let observed = answer
            .pointer("/result/value")
            .and_then(Json::as_str)
            .unwrap_or_default();
        match observed.parse::<u64>() {
            Ok(0) => Err(PageError::NavigationFailed(
                "the connection gave no answer".to_owned(),
            )),
            Ok(status) => holds_page(status),
            _ => Err(PageError::NavigationFailed(
                "the document answered no observable status".to_owned(),
            )),
        }
    }

    /// Full's half of the one goto contract: the landed document's
    /// own navigation entry names its status, so an error page with a
    /// body fails as an empty one does. An http(s) document whose
    /// status the entry does not name is the failure, never a pass;
    /// a document of another scheme has no status to read.
    fn fail_on_document_status(&mut self) -> Result<(), PageError> {
        let read = self.on_page(|page| {
            page.read_json(
                "(function(){const n=performance.getEntriesByType('navigation')[0];\
             return JSON.stringify({s:n&&typeof n.responseStatus==='number'?n.responseStatus:0,\
             p:location.protocol});})()",
            )
        })?;
        let status = read.get("s").and_then(Json::as_u64).unwrap_or(0);
        let scheme = read.get("p").and_then(Json::as_str).unwrap_or_default();
        if status >= 400 {
            return Err(PageError::NavigationFailed(format!("HTTP {status}")));
        }
        if status == 0 && matches!(scheme, "http:" | "https:") {
            return Err(PageError::NavigationFailed(
                "the document answered no observable status".to_owned(),
            ));
        }
        Ok(())
    }

    /// A locator's pieces: the raw selector, its JSON-quoted spelling
    /// for scripts, and the ordinal a raw ordinal carried.
    pub(crate) fn parts(&self, locator: &str) -> Result<(String, String, Option<u64>), PageError> {
        locator_parts(locator)
    }

    /// The CSS selector and ordinal a floor locator names, both quoted
    /// and raw, against the current document.
    fn selector(&self, locator: &str) -> Result<(String, Option<u64>), PageError> {
        let (_, quoted, ordinal) = self.parts(locator)?;
        Ok((quoted, ordinal))
    }

    /// A script that binds `e` to the one element a css=/testid=
    /// locator matches and runs `body`, which returns a JSON string;
    /// zero and ambiguous matches answer the markers the read path
    /// uses.
    pub(crate) fn act_on(&self, target: &str, body: &str) -> Result<String, PageError> {
        let (_, selector, ordinal) = self.parts(target)?;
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

    /// Resolve one target and run `body` over its single match: the
    /// css floor through the marker script, `role=`/`label=` and the
    /// DOM kinds through their own resolution with the verdicts already
    /// fired. The answer is the body's JSON; a floor answer keeps its
    /// markers for `resolved`.
    pub(crate) fn act_eval(&mut self, target: &str, body: &str) -> Result<Json, PageError> {
        if self.is_ax(target) {
            // The tree read and the object it names can straddle a
            // navigation commit; the re-resolved tree answers.
            let mut attempt = 0;
            loop {
                let (backend, count) = self.ax_single(target)?;
                match self.ax_body(backend, count, body) {
                    Err(PageError::Backend(error)) if attempt == 0 && stale_node(&error) => {
                        attempt += 1;
                        std::thread::sleep(STALE_RETRY);
                    }
                    other => return other,
                }
            }
        }
        if self.is_dom(target) {
            let (object, count) = self.dom_single_object(target)?;
            return self.object_body(&object, count, body);
        }
        let script = self.act_on(target, body)?;
        self.evaluate_json(&script)
    }

    /// Refuse text the light engine drops without a word: it types into no
    /// field of a shadow root, nor into one that takes a date or a color.
    fn types_on_light(&mut self, keys: &[String]) -> Result<(), PageError> {
        let types = |chord: &String| {
            let text = key_of(chord).ok().and_then(|key| key.text);
            text.is_some_and(|text| !text.contains(char::is_control))
        };
        if !keys.iter().any(types) {
            return Ok(());
        }
        let script = format!(
            "(function(){{{OWN}const e=Focus({doc}).at(-1);if(!e)return '{{}}';\
             const field=/^(input|textarea)$/i.test(P(e,'tagName'));\
             return JSON.stringify({{s:field&&!!M(e,'getRootNode').host,\
             t:field&&/^(date|time|month|week|datetime-local|color|range)$/.test(e.type)?e.type:null}});}})()",
            doc = self.doc_expr(),
        );
        let read = self.evaluate_json(&script)?;
        let what = if read.get("s").and_then(Json::as_bool) == Some(true) {
            "a field in a shadow root".to_owned()
        } else if let Some(kind) = read.get("t").and_then(Json::as_str) {
            format!("a field of type {kind}")
        } else {
            return Ok(());
        };
        Err(PageError::NoEffect(format!(
            "the light class types nothing into {what}: `fill` sets it, or class full types"
        )))
    }

    /// Let the page draw once: the browser tells it of a wheel, a scroll and
    /// a new size with its next frame, and the step's effect is there for
    /// the one after. A page that draws nothing is not waited for.
    pub(crate) fn next_frame(&mut self) -> Result<(), PageError> {
        if self.light() {
            return Ok(());
        }
        let frame = "new Promise(done=>{requestAnimationFrame(()=>setTimeout(done,0));\
             setTimeout(done,200);})";
        let mut pages = vec![self.page_mut()?.clone()];
        if self.is_abroad() {
            pages.push(self.here()?);
        }
        for page in pages {
            let _ = page.evaluate_in_world(
                json!({ "expression": frame, "awaitPromise": true }),
                OPENING_ROUND,
            );
        }
        Ok(())
    }

    /// Whether the element is a custom one: its `value`, `checked` and
    /// `focus` are properties its page wrote, which webprobe's own world
    /// does not see.
    pub(crate) fn is_custom(&mut self, target: &str) -> Result<bool, PageError> {
        let read = self.act_checked(target, "return JSON.stringify({c:C(e)});")?;
        Ok(read.get("c").and_then(Json::as_bool) == Some(true))
    }

    /// `act_checked` in the page's own world, for a custom element's own
    /// properties: the element is found in webprobe's, and handed over.
    pub(crate) fn act_in_page(&mut self, target: &str, body: &str) -> Result<Json, PageError> {
        let (object, count) = self.single_object(target)?;
        let object = self.handed_over(&object)?;
        self.object_body(&object, count, body)
    }

    /// One element of webprobe's own world as the page's world has it.
    fn handed_over(&mut self, object: &str) -> Result<String, PageError> {
        let page = self.here()?;
        let node = page
            .call("DOM.describeNode", json!({ "objectId": object }))
            .map_err(PageError::Backend)?;
        let resolved = page
            .call(
                "DOM.resolveNode",
                json!({ "backendNodeId": node.pointer("/node/backendNodeId") }),
            )
            .map_err(PageError::Backend)?;
        resolved
            .pointer("/object/objectId")
            .and_then(Json::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::Protocol("the element resolved to no object".into()).into())
    }

    /// Put the values of the custom elements a list's rows name in their
    /// cells, asked of the page: `rows` answers `{c: at}` for the element at
    /// `at` of the ones the read kept, in the order it met them.
    fn custom_values(
        &mut self,
        mut rows: Vec<Json>,
    ) -> Result<Vec<Vec<Option<String>>>, PageError> {
        let password = |cell: &Json| cell.get("p").is_some();
        let custom_value = |cell: &Json| cell.get("p").and_then(Json::as_u64) == Some(2);
        if rows
            .iter()
            .filter_map(Json::as_array)
            .flatten()
            .any(custom_value)
        {
            return Err(custom_refused("an `attr` field of the list"));
        }
        if rows
            .iter()
            .filter_map(Json::as_array)
            .flatten()
            .any(password)
        {
            return Err(password_refused("a `value` field of the list"));
        }
        let named = |cell: &Json| cell.get("c").and_then(Json::as_u64);
        let custom = |row: &Json| {
            row.as_array()
                .is_some_and(|cells| cells.iter().any(|cell| named(cell).is_some()))
        };
        if rows.iter().any(custom) {
            if self.driver.owned().is_some() {
                return Err(custom_refused("a `value` field of the list"));
            }
            let values = self.kept_values()?;
            for cell in rows.iter_mut().filter_map(Json::as_array_mut).flatten() {
                if let Some(at) = named(cell) {
                    *cell = values.get(at as usize).cloned().unwrap_or(Json::Null);
                }
            }
        }
        Ok(rows.iter().map(list_row_of).collect())
    }

    /// The `value` of each element the last list read kept, as the page's
    /// own world has it.
    fn kept_values(&mut self) -> Result<Vec<Json>, PageError> {
        const GROUP: &str = "webprobe-list";
        let page = self.here()?;
        let read = || -> Result<Vec<Json>, PageError> {
            let kept = page.evaluate_in_world(
                json!({
                    "expression": "globalThis.__webprobeOwn",
                    "returnByValue": false,
                    "objectGroup": GROUP,
                }),
                page.patience(),
            )?;
            let Some(kept) = kept.pointer("/result/objectId") else {
                return Ok(Vec::new());
            };
            let held = page.call(
                "Runtime.getProperties",
                json!({ "objectId": kept, "ownProperties": true }),
            )?;
            let mut elements = Vec::new();
            for held in held
                .get("result")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
            {
                let index = held.get("name").and_then(Json::as_str).unwrap_or_default();
                let (Ok(at), Some(object)) =
                    (index.parse::<usize>(), held.pointer("/value/objectId"))
                else {
                    continue;
                };
                let node = page.call("DOM.describeNode", json!({ "objectId": object }))?;
                let element = page.call(
                    "DOM.resolveNode",
                    json!({
                        "backendNodeId": node.pointer("/node/backendNodeId"),
                        "objectGroup": GROUP,
                    }),
                )?;
                elements.push((
                    at,
                    json!({ "objectId": element.pointer("/object/objectId") }),
                ));
            }
            elements.sort_by_key(|(at, _)| *at);
            let elements: Vec<Json> = elements.into_iter().map(|(_, element)| element).collect();
            let Some(first) = elements.first() else {
                return Ok(Vec::new());
            };
            let out = page.call(
                "Runtime.callFunctionOn",
                json!({
                    "functionDeclaration": "function(...all){return JSON.stringify(all.map(e=>\
                         e.value===undefined?null:String(e.value)));}",
                    "objectId": first["objectId"],
                    "arguments": elements,
                    "returnByValue": true,
                }),
            )?;
            if let Some(threw) = crate::session::threw(&out, page.transport()) {
                return Err(PageError::PageThrew(threw));
            }
            let text = out.pointer("/result/value").and_then(Json::as_str);
            let values = crate::transport::parse_json(text.unwrap_or_default())
                .map_err(|error| Error::Protocol(format!("the custom values: {error}")))?;
            Ok(values.as_array().cloned().unwrap_or_default())
        };
        let values = read();
        let _ = page.call(
            "Runtime.releaseObjectGroup",
            json!({ "objectGroup": GROUP }),
        );
        values
    }

    /// `act_eval` with the floor's zero, ambiguous and out-of-range
    /// markers turned into their errors: an action must never report
    /// done over an element it never reached.
    pub(crate) fn act_checked(&mut self, target: &str, body: &str) -> Result<Json, PageError> {
        let read = self.act_eval(target, body)?;
        self.resolved(target, &read)?;
        Ok(read)
    }

    /// The one match of any locator, as its remote object and its
    /// match count: the AX read, the DOM kinds, or the floor selector —
    /// the resolution a `focused within` container and a frame entry
    /// need, whatever kind the target spells.
    pub(crate) fn single_object(&mut self, target: &str) -> Result<(String, u64), PageError> {
        if self.is_ax(target) {
            let (backend, count) = self.ax_single(target)?;
            return Ok((self.ax_object(backend)?, count));
        }
        if self.is_dom(target) {
            return self.dom_single_object(target);
        }
        self.single(target)?;
        let expression = self.element_expr(target)?;
        self.object_of(&expression)?
            .map(|object| (object, 1))
            .ok_or_else(|| PageError::LocatorZero(target.to_owned()))
    }

    /// Run `body` — a script fragment seeing `e` and `n` — over one
    /// remote element object. A body that answers a JSON string parses
    /// as the read paths' marker objects; one that answers a raw value
    /// arrives as that value.
    pub(crate) fn object_body(
        &mut self,
        object: &str,
        count: u64,
        body: &str,
    ) -> Result<Json, PageError> {
        let page = self.here()?;
        self.object_body_on(&page, object, count, body)
    }

    /// The same over an object of another document than the current one.
    pub(crate) fn object_body_on(
        &self,
        page: &Session,
        object: &str,
        count: u64,
        body: &str,
    ) -> Result<Json, PageError> {
        let out = page
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "functionDeclaration": format!("function(e,n){{{OWN}{body}}}"),
                    "objectId": object,
                    "arguments": [ { "objectId": object }, { "value": count } ],
                    "returnByValue": true,
                }),
            )
            .map_err(PageError::Backend)?;
        if let Some(threw) = crate::session::threw(&out, page.transport()) {
            return Err(PageError::PageThrew(threw));
        }
        match out.pointer("/result/value") {
            Some(Json::String(text)) => crate::transport::parse_json(text)
                .map_err(|error| PageError::Backend(Error::Protocol(format!("the read: {error}")))),
            Some(other) => Ok(other.clone()),
            None => Err(PageError::Backend(Error::Protocol(
                "the read over the matched element answered no value".into(),
            ))),
        }
    }

    /// The browser's id of the frame an `in-frame` block is in, if one
    /// inside the page, or the frame of another origin, that serves it.
    pub(crate) fn frame_id(&mut self) -> Result<Option<String>, PageError> {
        if self.frames.is_empty() || self.frames.at_border() {
            return Ok(None);
        }
        let element = format!("{}.defaultView.frameElement", self.doc_expr());
        let object = self.object_of(&element)?;
        let node = self
            .here()?
            .call("DOM.describeNode", json!({ "objectId": object }))
            .map_err(PageError::Backend)?;
        node.pointer("/node/frameId")
            .and_then(Json::as_str)
            .map(|id| Some(id.to_owned()))
            .ok_or_else(|| Error::Protocol("the frame has no id".into()).into())
    }

    /// Park one element on the page under a stable index: the one
    /// handle a later evaluation must reach again, as an `in-frame`
    /// document expression.
    pub(crate) fn keep_object(&mut self, object: &str, index: usize) -> Result<(), PageError> {
        self.here()?
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "functionDeclaration": format!(
                        "function(){{const k='__webprobeKeep';if(!Object.hasOwn(window,k))\
                         Object.defineProperty(window,k,{{value:[]}});window[k][{index}]=this;}}"
                    ),
                    "objectId": object,
                    "arguments": [],
                    "returnByValue": true,
                }),
            )
            .map_err(PageError::Backend)?;
        Ok(())
    }

    /// The z/a markers a resolution script answered, as the error they
    /// name, or the script's own answer.
    pub(crate) fn resolved(&self, locator: &str, read: &Json) -> Result<(), PageError> {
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

    /// Prove a locator matches exactly one element, ahead of a dispatch
    /// that cannot see the count itself.
    pub(crate) fn single(&mut self, target: &str) -> Result<(), PageError> {
        if self.is_ax(target) {
            self.ax_single(target)?;
            return Ok(());
        }
        if self.is_dom(target) {
            self.dom_single_object(target)?;
            return Ok(());
        }
        let script = self.act_on(target, "return JSON.stringify({n:n});")?;
        let read = self.evaluate_json(&script)?;
        self.resolved(target, &read)
    }

    /// The node id of the one element a locator matches, in the current
    /// document: the DOM domain in the main document, a resolved remote
    /// object inside frames.
    pub(crate) fn node_id(&mut self, target: &str) -> Result<i64, PageError> {
        if self.is_ax(target) {
            let (backend, _) = self.ax_single(target)?;
            return self.ax_node(backend);
        }
        if self.is_dom(target) {
            let (object, _) = self.dom_single_object(target)?;
            let node = self
                .here()?
                .call("DOM.requestNode", json!({ "objectId": object }))
                .map_err(backend)?;
            return node
                .get("nodeId")
                .and_then(Json::as_i64)
                .filter(|id| *id != 0)
                .ok_or_else(|| {
                    PageError::Backend(Error::Protocol(
                        "the matched element resolved to no DOM node".into(),
                    ))
                });
        }
        self.single(target)?;
        let expression = self.element_expr(target)?;
        let page = self.here()?;
        let out = page
            .evaluate_in_world(
                json!({ "expression": expression, "returnByValue": false }),
                page.patience(),
            )
            .map_err(backend)?;
        // The page took the element away since it was counted.
        let object = out
            .pointer("/result/objectId")
            .and_then(Json::as_str)
            .ok_or_else(|| PageError::LocatorZero(target.to_owned()))?;
        // A node has an id only once its document was asked for.
        page.call("DOM.enable", json!({})).map_err(backend)?;
        page.call("DOM.getDocument", json!({ "depth": 0 }))
            .map_err(backend)?;
        let node = page
            .call("DOM.requestNode", json!({ "objectId": object }))
            .map_err(backend)?;
        node.get("nodeId")
            .and_then(Json::as_i64)
            .filter(|id| *id != 0)
            .ok_or_else(|| PageError::LocatorZero(target.to_owned()))
    }

    /// The JS expression naming one element, for scripts that must
    /// re-resolve it after the count check has run.
    pub(crate) fn element_expr(&self, target: &str) -> Result<String, PageError> {
        let (_, selector, ordinal) = self.parts(target)?;
        let index = ordinal.unwrap_or(1) - 1;
        Ok(format!(
            "(function(){{return {doc}.querySelectorAll({selector})[{index}];}})()",
            doc = self.doc_expr(),
        ))
    }

    /// Scroll the one element a locator matches into view, ahead of a
    /// coordinate dispatch: a pointer at an off-screen centre meets
    /// nothing. At once, also where the page's style scrolls smoothly:
    /// the point would be measured before the page moved.
    pub(crate) fn scroll_into_view(&mut self, target: &str) -> Result<(), PageError> {
        self.act_checked(
            target,
            "const boxed=e=>M(e,'getClientRects').length;\
             const t=boxed(e)?e:[...M(e,'querySelectorAll','*')].find(boxed)||e;\
             const up=n=>P(n,'parentElement')||M(n,'getRootNode').host||null;\
             const q=M(t,'getBoundingClientRect'),m=[(q.left+q.right)/2,(q.top+q.bottom)/2];\
             const out=r=>m[0]<r.left||m[0]>r.right||m[1]<r.top||m[1]>r.bottom;\
             let slow=false,far=false,doc=P(t,'ownerDocument'),w=doc.defaultView;\
             if(out({left:0,top:0,right:w.innerWidth,bottom:w.innerHeight}))far=true;\
             for(let n=t;n;){const s=w.getComputedStyle(n);if(s.scrollBehavior==='smooth')slow=true;\
             if(n!==t&&n!==doc.documentElement&&n!==doc.body&&s.overflow!=='visible'\
             &&out(M(n,'getBoundingClientRect')))far=true;\
             n=up(n);if(!n&&w!==w.parent&&w.frameElement){n=w.frameElement;far=true;\
             doc=n.ownerDocument;w=doc.defaultView;}}\
             if(slow){if(far)M(t,'scrollIntoView',{block:'center',behavior:'instant'});}\
             else if(P(t,'scrollIntoViewIfNeeded'))M(t,'scrollIntoViewIfNeeded',true);\
             else M(t,'scrollIntoView',{block:'center',behavior:'instant'});\
             return JSON.stringify({done:1});",
        )?;
        self.reveal(target, None)
    }

    /// What a click at the target's middle would meet in its place.
    fn over(&mut self, target: &str) -> Result<Over, PageError> {
        let read = self.act_checked(
            target,
            concat!(
                "{",
                hit_point!(),
                flat_tree!(),
                "const own=h=>{if(flat(h,e))return true;\
             const l=M(h,'closest','label');return !!l&&l.control===e;};\
             const brief=(k,s)=>s.length>200?' (its '+(k==='#'?'id':'class')+' of '+s.length+' characters)':k+s;\
             const name=h=>{const c=P(h,'classList');return P(h,'tagName').toLowerCase()+\
             (P(h,'id')?brief('#',P(h,'id')):c.length?brief('.',c[0]):'');};\
             const w=P(e,'ownerDocument').defaultView,g=globalThis;\
             if(Object.hasOwn(g,'wpDown'))g.wpDown.off();\
             const heard=v=>{if(!v.isTrusted||g.wpDown.seen)return;g.wpDown.seen=1;const path=v.composedPath(),h=path[0];\
             let up=e;while(up&&up!==h)up=M(up,'getRootNode').host;\
             if(!path.includes(e)&&!up&&h.nodeType===1&&!own(h))g.wpDown.got=name(h);};\
             const came=v=>{if(!v.isTrusted||g.wpDown.up)return;g.wpDown.up=1;const path=v.composedPath(),h=path[0];\
             let up=e;while(up&&up!==h)up=M(up,'getRootNode').host;\
             if(!path.includes(e)&&!up&&!own(h))g.wpDown.lost=h.nodeType===1?name(h):'the page';};\
             const down={seen:frames(e,hit(e))?1:0,off:()=>{w.removeEventListener('mousedown',heard,true);\
             w.removeEventListener('click',came,true);if(!g.wpDown.up&&!(P(e,'isConnected')&&P(e,'ownerDocument').defaultView))g.wpDown.lost='nothing';}};\
             Object.defineProperty(g,'wpDown',{value:down,configurable:true});\
             w.addEventListener('mousedown',heard,true);w.addEventListener('click',came,true);\
             const point=hit(e),h=at(point),wg=above(point[0],point[1]);\
             const told=o=>JSON.stringify({...o,p:point});\
             if(typeof wg==='string')return told({w:wg.slice(1)});\
             if(wg)return told({i:false,o:name(wg)});\
             if(!h||own(h)||hosts(h))\
             return told({x:!!(h&&M(h,'closest',':disabled:not(fieldset)'))});\
             return told({i:flat(e,h),o:name(h)});}"
            ),
        )?;
        if self.is_abroad() {
            let at = |index: usize| read.pointer(&format!("/p/{index}")).and_then(Json::as_f64);
            if let (Some(x), Some(y)) = (at(0), at(1))
                && let Some(kept) = self.cover_outside(x, y)?
            {
                let why = lies_over(&kept, target);
                return Ok(match kept.starts_with('!') {
                    true => Over::Shut(why),
                    false => Over::Cover(why),
                });
            }
        }
        if let Some(why) = read.get("w").and_then(Json::as_str) {
            return Ok(Over::Shut(passed_by(why, target)));
        }
        let holds = |key: &str| read.get(key).and_then(Json::as_bool) == Some(true);
        Ok(match read.get("o").and_then(Json::as_str) {
            Some(name) if holds("i") => Over::Around(format!(
                "; {target} takes no click there: {name} around it got the click"
            )),
            Some(name) => Over::Cover(format!("{name} lies over {target}")),
            None if holds("x") => Over::Cover(format!("what {target} holds there is disabled")),
            None => Over::Clear,
        })
    }

    /// Where a click or tap on `target` may be made: its middle, once the
    /// element is one a person could use there. One that is disabled, not
    /// shown, inert or covered is waited for, at most `wait`, then left
    /// alone, so that nothing else takes the click in its place. The point
    /// comes with the words for an element around it that takes the click.
    fn reached(&mut self, target: &str, wait: Duration) -> Result<Reached, PageError> {
        let until = Instant::now() + wait;
        let mut covered = 0;
        let mut last = None;
        let mut came = false;
        loop {
            let tried = covered;
            // A read that fails says nothing: the click finds what is wrong.
            let read = self.act_checked(target, CLICKED).unwrap_or_default();
            let why = match barred(target, &read) {
                // One with no box at all keeps the code that says so.
                Some(why) => match self.center(target) {
                    Err(error @ PageError::NotLaidOut(_)) => error,
                    _ => not_made(&why),
                },
                None => match self.aimed(target, covered) {
                    Ok((x, y, over)) => {
                        // What still slides into its place takes no click
                        // there: two looks in a row find it at one point.
                        let still = last.replace((x, y)).is_some_and(|(a, b): (f64, f64)| {
                            (a - x).abs() < 1.0 && (b - y).abs() < 1.0
                        }) && read.get("m").and_then(Json::as_bool) != Some(true);
                        match over {
                            Over::Clear if still => return Ok((x, y, String::new(), read)),
                            Over::Around(said) if still => return Ok((x, y, said, read)),
                            // What never comes to rest is clicked as it goes.
                            Over::Clear if Instant::now() >= until => {
                                let moving = format!("; {target} was still moving");
                                return Ok((x, y, moving, read));
                            }
                            Over::Around(said) if Instant::now() >= until => {
                                return Ok((x, y, said, read));
                            }
                            Over::Clear | Over::Around(_) => {
                                std::thread::sleep(Duration::from_millis(50));
                                continue;
                            }
                            // The page may open the frame to a pointer that
                            // comes to its place, as a person's does.
                            Over::Shut(_) if !came => {
                                came = true;
                                self.come(x, y)?;
                                continue;
                            }
                            Over::Cover(why) | Over::Shut(why) => {
                                covered += 1;
                                not_made(&why)
                            }
                        }
                    }
                    // What is not laid out yet, or not in the window yet,
                    // may be on its way there.
                    Err(error @ (PageError::NotLaidOut(_) | PageError::OutsideWindow(..))) => error,
                    Err(error) => return Err(error),
                },
            };
            // Each place has been tried before a cover is believed.
            // Only a look that found a cover goes past the bound, to try the
            // places left, and a page too busy to answer not for long: what
            // turns into anything else ends here.
            let now = Instant::now();
            if now >= until
                && (covered == tried || covered > SCROLL_ROUNDS || now >= until + OVERRUN)
            {
                return Err(why);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Bring `target` into the window and read where its middle is and what
    /// lies there, in the `covered`th round after something did.
    fn aimed(&mut self, target: &str, covered: usize) -> Result<(f64, f64, Over), PageError> {
        // Under a header that stays put, a person scrolls on.
        if covered == 0 {
            self.scroll_into_view(target)?;
        } else {
            self.act_checked(target, &scrolled_on(covered))?;
            self.reveal(target, Some(place_of(covered)))?;
        }
        let (x, y) = self.center(target)?;
        Ok((x, y, self.over(target)?))
    }

    /// Refuse an action on a page that takes no input any more. The full
    /// browser's headless chromium holds a tab's input for good once a
    /// page of it has asked for another application (`tel:`, `sms:`, a
    /// scheme of an app), while it still answers each event sent: every
    /// later click would read as made. Only such a page is asked, with a
    /// mouse move, so no other page can fail here.
    fn heard(&mut self, target: Option<&str>) -> Result<(), PageError> {
        if self.light() {
            return Ok(());
        }
        let mut new = false;
        for event in self.asked.try_iter() {
            let url = event.params.get("url").and_then(Json::as_str);
            let Some((scheme, _)) = url.and_then(|url| url.split_once(':')) else {
                continue;
            };
            let web = [
                "http",
                "https",
                "about",
                "data",
                "blob",
                "file",
                "javascript",
            ];
            // A mail link leaves the tab hearing.
            if scheme != "mailto"
                && !web.contains(&scheme)
                && let Some(session) = event.session_id
            {
                self.handed.insert(session, scheme.to_owned());
                new = true;
            }
        }
        let Some(scheme) = self
            .session
            .as_ref()
            .and_then(|page| self.handed.get(&page.session_id))
            .cloned()
        else {
            return Ok(());
        };
        // The browser takes a moment to hold the input.
        if new {
            std::thread::sleep(HANDOVER);
        }
        let page = self.session()?.clone();
        let read = |script: &str| -> Option<Json> {
            let params = json!({ "expression": script, "returnByValue": true });
            let answer = page.evaluate_in_world(params, CALL_TIMEOUT).ok()?;
            crate::session::value_of(&answer, page.transport())
                .ok()?
                .ok()
        };
        // A point of the top document itself: a frame there would hear the
        // move in its stead.
        // Where the pointer stands, so that what it opened stays open.
        let (px, py) = self.pointer;
        let listen = LISTEN
            .replace("PX", &px.to_string())
            .replace("PY", &py.to_string());
        let Some(point) = read(&listen) else {
            return Ok(());
        };
        let at = |index: usize| point.get(index).and_then(Json::as_f64);
        let (Some(x), Some(y)) = (at(0), at(1)) else {
            return Ok(());
        };
        for x in [x + 1.0, x] {
            self.mouse(x, y, json!({ "type": "mouseMoved", "x": x, "y": y }))?;
        }
        let until = Instant::now() + HANDOVER;
        while read("globalThis.wpHeard").and_then(|heard| heard.as_bool()) == Some(false) {
            if Instant::now() >= until {
                let what = target.unwrap_or("the page");
                return Err(PageError::NoEffect(format!(
                    "{what} takes no input: its page asked for another application \
                     ({scheme}:), which leaves this headless browser's tab deaf; go on in a \
                     new `page`"
                )));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // It hears, so nothing asks again until the next handover.
        self.handed.remove(&page.session_id);
        Ok(())
    }

    /// Send the pointer to a point of `target` in a frame of another origin,
    /// until the frame hears it there. The browser hands input on by what it
    /// drew last: right after a scroll that is still the page around the
    /// frame, which would take a click or a wheel in the frame's stead.
    fn arrive(&mut self, target: &str, x: f64, y: f64) -> Result<(), PageError> {
        if !self.is_abroad() {
            return Ok(());
        }
        self.drawn(|page| page.arrive_at(target, x, y))
    }

    /// Do something with a frame of another origin while its page is drawn:
    /// a tab behind a person's own is drawn anew only while it is cast, and
    /// the browser hands input on by what was drawn.
    fn drawn<T>(
        &mut self,
        act: impl FnOnce(&mut Self) -> Result<T, PageError>,
    ) -> Result<T, PageError> {
        if !self.is_abroad() || self.driver.owned().is_none() {
            return act(self);
        }
        let page = self.session()?.clone();
        page.call("Page.startScreencast", crate::geometry::smallest_cast())
            .map_err(backend)?;
        let answer = self.next_frame().and_then(|()| act(self));
        let _ = page.call("Page.stopScreencast", json!({}));
        answer
    }

    fn tap_drawn(&mut self, target: &str, wait: Duration) -> Result<String, PageError> {
        let (x, y, around, _) = self.reached(target, wait)?;
        let abroad = self.is_abroad();
        if abroad {
            // A touch is handed on by the same drawing, and a page hears the
            // pointer move at a tap as well.
            self.arrive_at(target, x, y)?;
        }
        let page = self.session()?.clone();
        let touch = |first: bool, event: Json| {
            let answer = page
                .call("Input.dispatchTouchEvent", event)
                .map(drop)
                .map_err(backend);
            crate::interact::sent(&page, first, answer)
        };
        let down = touch(
            true,
            json!({ "type": "touchStart", "touchPoints": [{ "x": x, "y": y }] }),
        )?;
        let up = down == Took::Answered
            && touch(false, json!({ "type": "touchEnd", "touchPoints": [] }))? == Took::Answered;
        self.pointer = (x, y);
        // A page that closed itself at the tap has nothing more to say.
        if !up {
            self.doubtful = !around.is_empty();
            return Ok(format!("tapped {target} at {x:.0},{y:.0}{around}"));
        }
        // One that took the frame away came.
        let until = Instant::now() + TAP_ARRIVES;
        while abroad && !self.tapped().unwrap_or(true) {
            if Instant::now() >= until {
                return Err(PageError::NoEffect(format!(
                    "{target} was not seen to get the tap: the browser gave it to the page \
                     around the frame, it moved, or a script of the frame keeps taps to itself"
                )));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.doubtful = !around.is_empty();
        Ok(format!("tapped {target} at {x:.0},{y:.0}{around}"))
    }

    fn hover_drawn(&mut self, target: &str) -> Result<String, PageError> {
        self.scroll_into_view(target)?;
        let (x, y) = self.center(target)?;
        self.mouse(x, y, json!({ "type": "mouseMoved", "x": x, "y": y }))?;
        // The browser finds a frame of another origin anew where the layout
        // moved, and gives a first move to the page around it.
        let until = Instant::now() + HOVER_ARRIVES;
        while self.is_abroad() {
            let read = self.act_checked(
                target,
                "return JSON.stringify({v:M(e,'matches',':hover')});",
            )?;
            if read.get("v").and_then(Json::as_bool) == Some(true) {
                break;
            }
            if Instant::now() >= until {
                return Err(PageError::NoEffect(format!(
                    "{target} was not seen to get the pointer: something lies over it, or it moved"
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
            let (x, y) = self.center(target)?;
            self.mouse(x, y, json!({ "type": "mouseMoved", "x": x, "y": y }))?;
        }
        Ok(format!("hovered {target} at {x:.0},{y:.0}"))
    }

    fn arrive_at(&mut self, target: &str, x: f64, y: f64) -> Result<(), PageError> {
        let point = self.watch(target)?;
        let until = Instant::now() + HOVER_ARRIVES;
        let mut tries = 0;
        loop {
            tries += 1;
            for x in [x + 1.0, x] {
                self.mouse(x, y, json!({ "type": "mouseMoved", "x": x, "y": y }))?;
            }
            // The page can keep the event from webprobe, not the state; that
            // one may still be of an earlier place, so it counts later.
            if self.watched(tries > 3)? {
                break;
            }
            if Instant::now() >= until {
                return Err(PageError::NoEffect(format!(
                    "{target} does not get the pointer there: the browser gives it to the page \
                     around the frame, so nothing was done"
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // The page around hears the pointer come as well, and may lay
        // something over the frame at that. The element itself is not looked
        // up again: it may read otherwise now that the pointer is over it.
        self.next_frame()?;
        match self.cover_outside(point.0, point.1)? {
            Some(kept) => Err(PageError::NoEffect(format!(
                "{} as the pointer comes, so nothing was done",
                lies_over(&kept, target)
            ))),
            None => Ok(()),
        }
    }

    /// Bring the pointer to a point of the page, as a person's comes: the
    /// page may open what lies there to it.
    fn come(&mut self, x: f64, y: f64) -> Result<(), PageError> {
        for x in [x + 1.0, x] {
            self.mouse(x, y, json!({ "type": "mouseMoved", "x": x, "y": y }))?;
        }
        self.next_frame()
    }

    /// Listen in the document of `target` for the pointer and for a tap of a
    /// person's, and say where in its window the target takes them.
    fn watch(&mut self, target: &str) -> Result<(f64, f64), PageError> {
        let read = self.act_checked(
            target,
            concat!(
                "{",
                hit_point!(),
                "const g=globalThis,w=P(e,'ownerDocument').defaultView,how={capture:true,passive:true};\
                 if(Object.hasOwn(g,'wpCame'))g.wpCame.off();\
                 const p=hit(e),h=at(p),c={n:0,t:0,h:h||e,f:frames(e,p),\
                 off:()=>{w.removeEventListener('mousemove',on,true);w.removeEventListener('pointerdown',tap,true);}};\
                 const on=v=>{if(v.isTrusted)c.n=1;},tap=v=>{if(v.isTrusted)c.t=1;};\
                 Object.defineProperty(g,'wpCame',{value:c,configurable:true});\
                 w.addEventListener('mousemove',on,how);w.addEventListener('pointerdown',tap,how);\
                 return JSON.stringify({x:p[0],y:p[1]});}"
            ),
        )?;
        let at = |key: &str| read.get(key).and_then(Json::as_f64).unwrap_or_default();
        Ok((at("x"), at("y")))
    }

    /// Whether the pointer came; with `state`, or where a frame lies at the
    /// point, whether it is known to be over what lies there.
    fn watched(&mut self, state: bool) -> Result<bool, PageError> {
        self.came(&format!("c.n||(c.f||{state})&&c.h.matches(':hover')"))
    }

    /// Whether the tap came. One on a frame is heard in that frame alone.
    fn tapped(&mut self) -> Result<bool, PageError> {
        self.came("c.t||c.f&&c.h.matches(':hover')")
    }

    fn came(&mut self, what: &str) -> Result<bool, PageError> {
        let page = self.here()?;
        let answer = page
            .evaluate_in_world(
                json!({
                    "expression": format!(
                        "(c=>!!c&&!!({what}))(Object.hasOwn(globalThis,'wpCame')&&globalThis.wpCame)"
                    ),
                    "returnByValue": true,
                }),
                CALL_TIMEOUT,
            )
            .map_err(backend)?;
        Ok(answer.pointer("/result/value").and_then(Json::as_bool) == Some(true))
    }

    /// What got the click just dispatched, where the target moved from
    /// under it after [`Self::over`] had looked: a clause as there. A page
    /// the click has left says nothing.
    fn missed(&mut self, target: &str, button: Button) -> String {
        let abroad = self.is_abroad();
        let read = self.here().and_then(|page| {
            page.evaluate_in_world(
                json!({
                    "expression": "(d=>{if(d)d.off();return d?d.got||(d.lost?'!'+d.lost:d.seen?'':'?'):'';})(Object.hasOwn(globalThis,'wpDown')&&globalThis.wpDown)",
                    "returnByValue": true,
                }),
                OPENING_ROUND,
            )
            .map_err(backend)
        });
        let read = read.ok();
        // Its world went with it, and what that had heard.
        if read.is_none() && self.frame_taken() {
            return format!(
                "; the frame {target} is in was taken out of the page as it was pressed, so \
                 whether it got the click is not known"
            );
        }
        let told = read
            .as_ref()
            .and_then(|out| out.pointer("/result/value")?.as_str())
            .unwrap_or_default();
        match told.strip_prefix('!') {
            // Another button's click has other names.
            Some(_) if button != Button::Left => String::new(),
            Some("nothing") => format!(
                "; the page took {target} away as it was pressed, and no click on it was seen"
            ),
            // The press was the target's, and the page changed before the
            // release.
            Some(lost) => format!(
                "; the page covered or replaced {target} as it was pressed: {lost} got the click"
            ),
            // A page tells of a press on itself; one in a frame of another
            // origin the browser hands on, or does not.
            None if told == "?" && abroad => {
                format!("; the frame it is in was not seen to get the click on {target}")
            }
            None if told.is_empty() || told == "?" => String::new(),
            None => format!("; {target} moved as it was clicked: {told} got the click"),
        }
    }

    /// That the browser kept a form back for a field that is not valid,
    /// which it tells that field and a person, where the click of `read`
    /// was to send one.
    fn held_form(&mut self, read: &Json) -> Option<String> {
        let field = read.get("f").and_then(Json::as_str)?;
        let told = self
            .here()
            .ok()?
            .evaluate_in_world(
                json!({
                    "expression": "Object.hasOwn(globalThis,'wpHeld')&&globalThis.wpHeld()",
                    "returnByValue": true,
                }),
                OPENING_ROUND,
            )
            .ok()?;
        (told.pointer("/result/value").and_then(Json::as_bool) == Some(true))
            .then(|| format!("; the browser does not send its form while {field} is not valid"))
    }

    /// Where a pointer meets the one element a locator matches (its
    /// centre, wherever that is the element's), in the page's viewport
    /// pixels: real geometry, so a full-class surface only. A rect inside
    /// a frame counts from the frame's content, so the frame's place, its
    /// border and padding and its scale are added up the frame chain.
    pub(crate) fn center(&mut self, target: &str) -> Result<(f64, f64), PageError> {
        let (x, y, seen) = self.spot(target)?;
        let (x, y, shown) = if self.is_abroad() {
            self.point_outside(x, y)?
        } else {
            (x, y, true)
        };
        if !(seen && shown) {
            return Err(PageError::OutsideWindow(target.to_owned(), x, y));
        }
        Ok((x, y))
    }

    /// Bring the point of `target` a pointer aims at into view in the
    /// documents around a frame of another origin.
    fn reveal(&mut self, target: &str, round: Option<&str>) -> Result<(), PageError> {
        if !self.is_abroad() {
            return Ok(());
        }
        match self.spot(target) {
            Ok((x, y, _)) => self.reveal_outside(x, y, round)?,
            // Without a box there is nothing to bring there, and what aims
            // at the element says so.
            Err(PageError::NotLaidOut(_)) => return Ok(()),
            Err(error) => return Err(error),
        }
        // The browser finds the frame under a point by what it drew last.
        self.next_frame()
    }

    /// The same in the current frame's own window, where that is of another
    /// origin than the page's, and whether it is seen there.
    fn spot(&mut self, target: &str) -> Result<(f64, f64, bool), PageError> {
        let mut read;
        let mut again = 0;
        loop {
            read = self.act_eval(
                target,
                concat!(
                    "if(!P(e,'isConnected'))return JSON.stringify({g:1});\
                 if(![e,...M(e,'querySelectorAll','*')].some(e=>M(e,'getClientRects').length))\
                 return JSON.stringify({b:0});",
                    hit_point!(),
                    frame_place!(),
                    "let [x,y]=hit(e),w=P(e,'ownerDocument').defaultView,o=0;\
             const gone=()=>{if(x<0||y<0||x>=w.innerWidth||y>=w.innerHeight)o=1;};gone();\
             while(w&&w!==w.parent&&w.frameElement){\
             const t=through(w.frameElement);if(t.odd)return JSON.stringify({q:1});[x,y]=t.at(x,y);\
             w=w.parent;gone();}\
             return JSON.stringify({x:x,y:y,o:o});"
                ),
            )?;
            // The page may draw its elements anew as one is looked up.
            if read.get("g").is_none() || again == 5 {
                break;
            }
            again += 1;
        }
        if read.get("g").is_some() {
            return Err(PageError::PageGone(format!(
                "the page replaced {target} each time it was looked up"
            )));
        }
        self.resolved(target, &read)?;
        laid_out(target, &read)?;
        placed(&read)?;
        let at = |key: &str| {
            read.get(key).and_then(Json::as_f64).ok_or_else(|| {
                PageError::Backend(Error::Protocol(format!("the element box named no {key}")))
            })
        };
        Ok((at("x")?, at("y")?, at("o")? == 0.0))
    }
}

/// How a box's state reads: a checkbox or radio button's own, an element
/// that names one (`aria-checked`), or a custom element's `checked`; with
/// `loose`, a toggle's `aria-pressed` or an option's `aria-selected`,
/// which a menu also marks its current row by.
macro_rules! box_say {
    () => {
        "const say=(x,loose)=>{if(!x)return null;\
         const n=x.tagName==='INPUT'&&(x.type==='checkbox'||x.type==='radio');\
         const off=x.matches(':disabled')||x.getAttribute('aria-disabled')==='true'||x.disabled===true;\
         if(n)return{c:x.checked,d:off};\
         for(const k of loose?['aria-pressed','aria-selected']:['aria-checked']){\
         const a=x.getAttribute(k);if(a!==null)return{c:a==='true',d:off};}\
         return !loose&&x.tagName!=='INPUT'&&typeof x.checked==='boolean'?{c:x.checked,d:off}:null;};"
    };
}

/// The state `check` works on: the element's own, that of the box its
/// label names, or that of the one box inside it. The box found is kept
/// on the window for [`BOX_AFTER`].
pub(crate) const BOX_STATE: &str = concat!(
    "{",
    box_say!(),
    "const l=M(e,'closest','label');let b=say(e)?e:null;\
     if(!b&&l){const c=l.control||(l.htmlFor?e.ownerDocument.getElementById(l.htmlFor):null);\
     if(say(c))b=c;}\
     for(const q of['input[type=checkbox],input[type=radio]',\
     '[aria-checked]','self','[aria-pressed],[aria-selected]']){if(b)break;\
     if(q==='self'){b=say(e,1)?e:null;continue;}\
     for(const r of[P(e,'shadowRoot'),l,e]){if(b||!r)continue;\
     const f=r.host?r.querySelectorAll(q):M(r,'querySelectorAll',q);if(f.length===1)b=f[0];}}\
     if(!b)return JSON.stringify({n:1,u:C(e)||!!(l&&l.control&&C(l.control))});\
     Object.defineProperty(P(e,'ownerDocument').defaultView,'__webprobe_box',\
     {value:b,configurable:true,enumerable:false});\
     return JSON.stringify(say(b)||say(b,1));}"
);

/// The state of the box a [`BOX_STATE`] read found, whatever its locator
/// names now; none when the page replaced it or itself.
pub(crate) const BOX_AFTER: &str = concat!(
    "{",
    box_say!(),
    "const b=e.ownerDocument.defaultView.__webprobe_box;\
     return JSON.stringify(b&&b.isConnected&&(say(b)||say(b,1))||{n:1});}"
);

/// The link or button inside the element, other than its box, that a
/// click on its middle would reach: a label often holds a link.
const BOX_ASIDE: &str = concat!(
    "{",
    hit_point!(),
    "const h=at(hit(e));\
     const a=h&&M(h,'closest','a[href],button');\
     const b=P(e,'ownerDocument').defaultView.__webprobe_box;\
     return JSON.stringify(a&&a!==e&&a!==b&&M(e,'contains',a)&&!a.contains(b)?\
     {o:a.tagName==='A'?'link':'button'}:{done:1});}"
);

/// The element [`BOX_AFTER`] is read on: any document has it.
pub(crate) const BOX_AFTER_ON: &str = "css=:root";

/// Whether the box a [`BOX_STATE`] read found is checked.
pub(crate) fn box_checked(target: &str, read: &Json) -> Result<bool, PageError> {
    read.get("c").and_then(Json::as_bool).ok_or_else(|| {
        PageError::NoEffect(format!(
            "{target} is no checkbox or radio button, nor the label of one: there is nothing to check; \
             an element that shows no state is one to `click`"
        ))
    })
}

/// How long a box may take to show its click: a page can ask its server
/// before it draws the state. Only a check that fails waits it out.
const BOX_SETTLE: Duration = Duration::from_secs(5);

/// Judge the click on a box by the state it left, `before` being the
/// one it had. A page that replaced the box, or itself, took the click.
/// Only a box disabled before the click stays as it is for that: a page
/// may disable one while it saves.
pub(crate) fn box_took(
    target: &str,
    before: &Json,
    uncheck: bool,
    over: &str,
    mut read: impl FnMut() -> Result<Json, PageError>,
) -> Result<(), PageError> {
    let until = Instant::now() + BOX_SETTLE;
    let disabled = before.get("d").and_then(Json::as_bool) == Some(true);
    let mut held = false;
    loop {
        let Ok(state) = read() else { return Ok(()) };
        let Ok(checked) = box_checked(target, &state) else {
            return Ok(());
        };
        if checked != uncheck {
            // A page may take the click back in a task of its own.
            if held {
                return Ok(());
            }
            held = true;
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        held = false;
        if disabled || Instant::now() >= until {
            return Err(PageError::NoEffect(format!(
                "{target} stayed {} after the click{}{over}",
                if uncheck { "checked" } else { "unchecked" },
                if disabled { ": it is disabled" } else { "" },
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// What a `click` asks of its element first: whether it is disabled,
/// whether it is not shown, what keeps a person from it, and the field that keeps the form it sends
/// from being sent.
pub(crate) const CLICKED: &str = "\
     const up=p=>P(p,'assignedSlot')||P(p,'parentElement')||M(p,'getRootNode').host||null;\
     let h=false;for(let p=e;p&&!h;p=up(p))\
     h=P(p,'ownerDocument').defaultView.getComputedStyle(p).display==='none';\
     const seen=n=>P(e,'ownerDocument').defaultView.getComputedStyle(n).visibility==='visible';\
     if(P(e,'localName')==='area')h=false;else h=h||!seen(e)&&![...M(e,'querySelectorAll','*')].slice(0,100).some(seen);\
     const b=M(e,'closest','button,input'),o=b&&/^(submit|image)$/.test(b.type)&&b.form;\
     const i=o&&!M(o,'hasAttribute','novalidate')&&!M(b,'hasAttribute','formnovalidate')\
     &&M(o,'querySelector','input:invalid,select:invalid,textarea:invalid');\
     if(i){const w=P(e,'ownerDocument').defaultView;let held=false;\
     const told=v=>{if(v.isTrusted)held=true;};w.addEventListener('invalid',told,true);\
     Object.defineProperty(globalThis,'wpHeld',{configurable:true,\
     value:()=>{w.removeEventListener('invalid',told,true);return held;}});}\
     const own=P(e,'ownerDocument'),modal=M(own,'querySelector','dialog:modal');\
     const wn=M(e,'closest','[inert],dialog:modal');\
     const kept=wn&&M(wn,'matches','[inert]')?1:modal&&M(e,'getRootNode')===own&&!M(e,'closest','dialog:modal')?2:0;\
     const wa=M(e,'closest','a[href],button,input,select,textarea,summary');\
     const wl=M(e,'closest','label'),wc=wl&&!(wa&&M(wl,'contains',wa))&&wl.control;\
     const wd=M(e,'closest',':disabled:not(fieldset)');\
     const d=!!wd&&!(wd.localName.includes('-')&&/^(input|select|textarea)$/.test(e.localName))||!!(wc&&M(wc,'matches',':disabled'));\
     const moves=/^(transform|translate|scale|rotate|left|top|right|bottom|width|height|margin|inset|maxHeight|padding|flex)/;\
     const proto=globalThis.Document&&globalThis.Document.prototype;\
     const of=k=>Reflect.get(proto,k,own);\
     const overlaid=t=>{const r=M(e,'getBoundingClientRect'),root=M(t,'getRootNode');\
     const hit=root===own?of('elementFromPoint'):P(root,'elementFromPoint');\
     return hit.call(root,r.x+r.width/2,r.y+r.height/2)===t;};\
     let m=false;try{m=of('getAnimations').call(own).some(a=>{const f=a.effect,t=f&&f.target,u=f&&f.pseudoElement;\
     const view=!!u&&u.startsWith('::view-transition');\
     if(a.playState!=='running'||!t||u&&!view||a.timeline!==of('timeline')\
     ||!t.contains(e))return false;\
     const c=f.getComputedTiming(),at=c.localTime;\
     if(c.endTime===Infinity||at>=c.delay+c.activeDuration)return false;\
     if(view)return overlaid(t);\
     if(at<c.delay)return false;\
     const p=c.progress,all=f.getKeyframes();\
     return [...new Set(all.flatMap(k=>Object.keys(k)))].filter(n=>moves.test(n)).some(n=>{\
     const k=all.filter(x=>n in x),l=k.length-1;\
     if(l<1||p<k[0].computedOffset&&k[0].computedOffset>0\
     ||p>k[l].computedOffset&&k[l].computedOffset<1)return true;\
     let i=1;while(i<l&&k[i].computedOffset<=p)i++;\
     return k[i-1][n]!==k[i][n];});});}catch(x){}\
     return JSON.stringify({d:d,h:h,k:kept,m:m||undefined,\
     f:i?P(i,'localName')+(i.name.length>200||i.id.length>200?' (its name or id too long to show)':i.name?`[name=${i.name}]`:i.id?`#${i.id}`:''):undefined});";

/// What a click at an element's middle would meet: the element itself,
/// one around it, which takes the click as a person's would, or
/// something that keeps a person from it.
enum Over {
    Clear,
    Around(String),
    Cover(String),
    /// The frame it is in takes no pointer there.
    Shut(String),
}

/// A point to click, the words for what takes the click there, and the
/// [`CLICKED`] read.
type Reached = (f64, f64, String, Json);

/// Where in the window a covered element is tried, one place a round.
const SCROLL_PLACES: [&str; 3] = ["center", "end", "start"];

fn place_of(round: usize) -> &'static str {
    SCROLL_PLACES[(round - 1) % SCROLL_PLACES.len()]
}

/// The script of the `round`th scroll of a covered element.
pub(crate) fn scrolled_on(round: usize) -> String {
    let place = place_of(round);
    format!(
        "M(e,'scrollIntoView',{{block:'{place}',inline:'nearest',behavior:'instant'}});\
         return JSON.stringify({{done:1}});"
    )
}

/// The rounds in which each place has been tried.
pub(crate) const SCROLL_ROUNDS: usize = SCROLL_PLACES.len();

/// The longest a covered element's other places are tried past the bound.
pub(crate) const OVERRUN: Duration = Duration::from_millis(500);

/// Why a person could not click the element a [`CLICKED`] read is of.
pub(crate) fn barred(target: &str, read: &Json) -> Option<String> {
    let holds = |key: &str| read.get(key).and_then(Json::as_bool) == Some(true);
    let kept = read.get("k").and_then(Json::as_u64);
    Some(if holds("d") {
        format!("{target} is disabled")
    } else if holds("h") {
        format!("{target} is not shown")
    } else if kept == Some(1) {
        format!("{target} is inert")
    } else if kept == Some(2) {
        format!("{target} lies behind an open modal dialog")
    } else {
        return None;
    })
}

/// The error of a click or tap that was not made.
pub(crate) fn not_made(why: &str) -> PageError {
    PageError::NoEffect(format!(
        "{why}: a person could not click it, so no click was made"
    ))
}

/// Look until nothing keeps a person from an element, at most `wait`, and
/// answer what still did at the end.
pub(crate) fn kept_for(wait: Duration, mut look: impl FnMut() -> Option<String>) -> Option<String> {
    let until = Instant::now() + wait;
    loop {
        let why = look()?;
        if Instant::now() >= until {
            return Some(why);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Why a person could not use the field or select the two reads are of: a
/// [`CLICKED`] read, and, of one that takes text, a [`FIELD_STATE`] read.
pub(crate) fn unsettable(target: &str, at: &Json, field: Option<&Json>) -> Option<String> {
    barred(target, at).or_else(|| {
        let field = field?;
        let takes = |key: &str| field.get(key).and_then(Json::as_bool) == Some(true);
        (takes("v") || takes("h"))
            .then(|| locked(field))?
            .map(|why| format!("{target} is {why}"))
    })
}

/// The error of a `fill` or `select` that set nothing.
pub(crate) fn not_set(why: &str) -> PageError {
    PageError::NoEffect(format!("{why}: a person could not, so nothing was set"))
}

/// How long the browser is given to hold a tab's input after a handover,
/// and to deliver a mouse move to a page that takes it.
const HANDOVER: Duration = Duration::from_millis(500);

/// Listen for a mouse move, and answer a point of the window where the
/// top document would hear one, or null.
const LISTEN: &str = "(()=>{globalThis.wpHeard=false;\
     addEventListener('mousemove',()=>{globalThis.wpHeard=true;},{capture:true,once:true});\
     const at=[[PX,PY]];for(const fy of [0.5,0.05,0.95,0.3,0.7])for(const fx of [0.5,0.02,0.98,0.3,0.7])\
     at.push([Math.floor(innerWidth*fx),Math.floor(innerHeight*fy)]);\
     for(const [x,y] of at){const e=document.elementFromPoint(x,y);\
     if(e&&!/^(IFRAME|FRAME|OBJECT|EMBED)$/i.test(e.tagName))return [x,y];}\
     return null;})()";

/// What lies over the middle of an element, for the engines, which click
/// there: neither the element, nor what it holds or is held by, nor its
/// label.
pub(crate) const COVER: &str = concat!(
    flat_tree!(),
    "const wr=M(e,'getBoundingClientRect'),x=wr.x+wr.width/2,y=wr.y+wr.height/2,\
     root=M(e,'getRootNode');\
     const h=root.elementFromPoint&&root.elementFromPoint(x,y),wl=h&&M(h,'closest','label');\
     const own=!h||flat(h,e)||flat(e,h)||hosts(h)||wl&&wl.control===e;\
     const wg=above(x,y)||(own?null:h);if(!wg)return JSON.stringify({done:1});\
     if(typeof wg==='string')return JSON.stringify({o:wg});\
     const wc=P(wg,'classList');return JSON.stringify({o:P(wg,'tagName').toLowerCase()+\
     (P(wg,'id')?(P(wg,'id').length>200?'':'#'+P(wg,'id')):wc.length&&wc[0].length<=200?'.'+wc[0]:'')});"
);

/// Whether an element holds a password, which an attached browser may
/// have filled in from what its person saved.
const PASSWORD: &str = "return JSON.stringify({p:e.type==='password',c:C(e)||undefined});";

/// A custom element may hold a password field in a shadow root no script
/// can see into, so in an attached browser none of their values is read.
fn custom_refused(locator: &str) -> PageError {
    PageError::AttachRefused(format!(
        "{locator} is a custom element, which may hold a password field, and reading its value \
         in the browser of a person could put their password in the run's records"
    ))
}

fn password_refused(locator: &str) -> PageError {
    PageError::AttachRefused(format!(
        "{locator} is a password field, and reading its value in the browser of a person would \
         put their password in the run's records"
    ))
}

/// Focus a read-only field, as a person who clicks it does: a page may
/// hold one read-only until then, against autofill.
pub(crate) const UNLOCK: &str = "if(e.readOnly===true&&!M(e,'matches',':disabled'))M(e,'focus');";

/// What a `fill` asks of its element first.
pub(crate) const FIELD_STATE: &str = "return JSON.stringify({\
     v:'value' in e&&!(P(e,'isContentEditable')&&M(e,'hasAttribute','contenteditable')\
     &&!/^(input|textarea|select)$/i.test(P(e,'tagName')))&&!/^(BUTTON|OPTION|LI|PROGRESS|METER|DATA|PARAM|([a-z]+:)?FORM)$/i.test(P(e,'tagName'))\
     &&!(/^input$/i.test(e.tagName)&&\
     /^(button|submit|reset|image|checkbox|radio|file)$/.test(e.type)),\
     f:/^input$/i.test(e.tagName)&&e.type==='file',h:!!P(e,'isContentEditable')||\
     !!M(e,'closest','[inert]')&&!!M(e,'closest','[contenteditable]:not([contenteditable=false i])'),c:C(e),r:e.readOnly===true&&!/^(range|color)$/.test(e.type),\
     d:M(e,'matches',':disabled'),x:e.maxLength>=0?e.maxLength:undefined,\
     m:e.minLength>0?e.minLength:undefined});";

/// What a color field holds after a `fill`, and its type: it keeps a
/// default in place of what it does not take.
const FIELD_HOLDS: &str = "\
     return JSON.stringify(e.type==='color'?{t:e.type,v:e.value}:{v:1});";

/// The words for a text longer than the field's `maxlength`, which stops
/// a person's typing and no script's, or shorter than its `minlength`,
/// which holds a form back only after a person's typing.
pub(crate) fn longer(read: &Json, value: &str) -> Option<String> {
    let bound = |key: &str| read.get(key).and_then(Json::as_u64);
    let held = value.encode_utf16().count() as u64;
    if let Some(most) = bound("x").filter(|most| held > *most) {
        return Some(format!(
            "; it takes {most} characters (maxlength): a person could not type them all"
        ));
    }
    let least = bound("m").filter(|least| held > 0 && held < *least)?;
    Some(format!(
        "; it asks for {least} characters (minlength): a form a person filled in would not be sent"
    ))
}

/// Whether the field's type refuses the text, asked of a copy so that
/// the field keeps what it holds.
pub(crate) const FIELD_REFUSES: &str = "\
     {if((VALUE!==''||e.type==='range')&&(e.tagName==='INPUT'||e.tagName==='SELECT')&&e.type!=='file'){\
     const c=e.cloneNode(true);c.value=VALUE;\
     if(c.value===''||e.type==='range'&&!(VALUE.trim()!==''&&Number(c.value)===Number(VALUE))||e.type==='color'&&c.value==='#000000'&&!/^(#0+|black)$/i.test(VALUE))\
     return JSON.stringify({t:e.type||''});}\
     return JSON.stringify({v:1});}";

/// What a `select` says of an element that offers no options, before the
/// loop over them, and how that loop tells an option `o` a person could
/// not choose.
pub(crate) const NO_SELECT: &str = "\
     const off=o=>e.matches(':disabled')?'which is disabled':\
     o.matches(':disabled')||o.closest('optgroup:disabled')?'an option that is disabled':undefined;\
     const all=P(e,'options');if(!all||!all[Symbol.iterator])return JSON.stringify({n:1});";

/// Refuse the element [`NO_SELECT`] answered for.
pub(crate) fn selectable(target: &str, read: &Json) -> Result<(), PageError> {
    match read.get("n") {
        Some(_) => Err(PageError::NoEffect(format!(
            "{target} is no select: it offers no options"
        ))),
        None => Ok(()),
    }
}

/// The value a `select` chose, or why it chose none.
pub(crate) fn selected(target: &str, read: &Json, option: &str) -> Result<String, PageError> {
    if let Some(why) = read.get("p").and_then(Json::as_str) {
        return Err(not_set(&format!(
            "{option:?} of {target} is in a select or is an option, {why}"
        )));
    }
    let value = read.get("v").and_then(Json::as_str).unwrap_or(option);
    Ok(value.to_owned())
}

/// A page may put another field in a field's place as it takes the focus:
/// a value set on the one it took away reaches nothing.
pub(crate) fn still_there(target: &str, asked: &Json) -> Result<(), PageError> {
    match asked.get("gone").and_then(Json::as_u64) {
        Some(1) => Err(PageError::NoEffect(format!(
            "{target} took none of it: the page replaces the field as it takes the focus"
        ))),
        _ => Ok(()),
    }
}

/// Focus the field; `gone` when the page took it away as it did.
const FOCUSED: &str = "M(e,'focus');\
     return JSON.stringify(P(e,'isConnected')?{v:1}:{gone:1});";

/// Turn a [`FIELD_REFUSES`] answer into its error.
pub(crate) fn not_refused(target: &str, asked: &Json) -> Result<(), PageError> {
    match asked.get("t").and_then(Json::as_str) {
        Some(kind) => Err(PageError::NoEffect(format!(
            "{target} takes no such text: it is a field of type {kind:?}, and keeps what it held"
        ))),
        None => Ok(()),
    }
}

/// Refuse a `fill` the element cannot take: one that holds no value, or a
/// locked one.
pub(crate) fn fillable(target: &str, read: &Json) -> Result<(), PageError> {
    let is = |key: &str| read.get(key).and_then(Json::as_bool) == Some(true);
    if !is("v") && !is("h") {
        if is("f") {
            return Err(PageError::NoEffect(format!(
                "{target} is a file field: `upload` gives it a file"
            )));
        }
        return Err(PageError::NoEffect(format!(
            "{target} is no field: it holds no value to fill"
        )));
    }
    match locked(read) {
        Some(why) => Err(PageError::NoEffect(format!(
            "{target} takes no text: it is {why}"
        ))),
        None => Ok(()),
    }
}

/// Whether the element of a [`FIELD_STATE`] read holds a value; one that
/// [`fillable`] passed without it is an editable element.
pub(crate) fn holds_value(read: &Json) -> bool {
    read.get("v").and_then(Json::as_bool) == Some(true)
}

/// The words for an editable element that was filled.
pub(crate) fn filled(target: &str, said: Option<&str>) -> String {
    match said {
        Some(said) => format!("filled {target}, {said}"),
        None => format!("filled {target}"),
    }
}

impl crate::editable::Editor for CdpPage {
    fn over(&mut self, target: &str, body: &str) -> Result<Json, PageError> {
        self.act_checked(target, body)
    }

    fn ask(&mut self, script: &str) -> Result<Json, PageError> {
        self.evaluate_json(script)
    }

    fn put(&mut self, text: &str) -> Result<(), PageError> {
        self.focus_abroad()?;
        self.here()?
            .call("Input.insertText", json!({ "text": text }))
            .map_err(backend)?;
        Ok(())
    }

    fn new_line(&mut self) -> Result<(), PageError> {
        self.press(&["Shift+Enter".to_owned()], None)?;
        Ok(())
    }

    fn puts_lines(&self) -> bool {
        !self.light()
    }

    fn holds(&mut self, text: String) {
        self.held.push(text);
    }

    fn erase(&mut self) -> Result<(), PageError> {
        self.press(&["Delete".to_owned()], None)?;
        Ok(())
    }
}

/// Ask the page, character by character, whether it lets `VALUE` be typed.
const TYPING_ASKED: &str = "const w=P(e,'ownerDocument').defaultView;let no=0;\
     for(const c of Array.from(VALUE).slice(0,256)){\
     if(!M(e,'dispatchEvent',new w.InputEvent('beforeinput',\
     {bubbles:true,cancelable:true,composed:true,inputType:'insertText',data:c})))no=1;}\
     return JSON.stringify({no:no});";

/// Why a person could not type into the field a [`FIELD_STATE`] read
/// found, if they could not.
fn locked(read: &Json) -> Option<&'static str> {
    let is = |key: &str| read.get(key).and_then(Json::as_bool) == Some(true);
    if is("d") {
        Some("a disabled field")
    } else if is("r") {
        Some("a read-only field")
    } else {
        None
    }
}

/// What keeps the pointer from `target`, as `cover_outside` tells it.
pub(crate) fn lies_over(kept: &str, target: &str) -> String {
    match kept.strip_prefix('!') {
        Some(why) => passed_by(why, target),
        None => format!("{kept} lies over {target}"),
    }
}

fn passed_by(why: &str, target: &str) -> String {
    format!("the frame {target} is in takes no pointer: {why}")
}

/// Refuse a place in a frame whose drawing no script can follow.
pub(crate) fn placed(read: &Json) -> Result<(), PageError> {
    if read.get("q").is_some() {
        return Err(unplaced());
    }
    Ok(())
}

pub(crate) fn unplaced() -> PageError {
    PageError::NoEffect(
        "a frame around it is drawn in perspective or along a path, or is turned in a way \
         webprobe cannot follow, so where on the screen its elements are is not known, and \
         nothing was done"
            .to_owned(),
    )
}

/// Refuse an element the center script answered `b` for: it has no box,
/// and the zeros its rectangle reads as are the page's own corner, where
/// a pointer would act on whatever is there.
pub(crate) fn laid_out(target: &str, read: &Json) -> Result<(), PageError> {
    if read.get("b").is_some() {
        return Err(PageError::NotLaidOut(target.to_owned()));
    }
    Ok(())
}

/// The argument of a scroll by an offset that is done when it returns,
/// also where the page's style scrolls smoothly.
fn at_once(x: Option<i64>, y: Option<i64>) -> String {
    let (x, y) = (x.unwrap_or(0), y.unwrap_or(0));
    format!("{{left:{x},top:{y},behavior:'instant'}}")
}

/// Why an element is no frame a block can enter.
fn no_frame(target: &str, read: &Json) -> PageError {
    if read.get("w").and_then(Json::as_bool) == Some(true) {
        return PageError::FrameElsewhere(target.to_owned());
    }
    PageError::NotAFrame(target.to_owned())
}

/// The per-item cell extractors of a list read, as one script
/// fragment: each pushes one cell of `row` for `item`.
impl CdpPage {
    fn list_cells(&self, fields: &[ListField]) -> Result<String, PageError> {
        let mut cells = String::new();
        for field in fields {
            let scope = match &field.of {
                Some(of) => {
                    let (_, inner, ordinal) = self.parts(of)?;
                    let at = ordinal.unwrap_or(1) - 1;
                    format!("e=>M(e,'querySelectorAll',{inner})[{at}]||null")
                }
                None => "e=>e".to_owned(),
            };
            let extract = match field.kind {
                FieldKind::Text => TEXT_NORM.to_owned(),
                FieldKind::Html => "(function(e){return P(e,'innerHTML');})".to_owned(),
                FieldKind::Value => {
                    // What a custom element calls its value is asked of its
                    // page: the cell names the element kept for that.
                    let kept = if self.driver.owned().is_some() {
                        "if(e.type==='password')return{p:1};"
                    } else {
                        ""
                    };
                    format!(
                        "(function(e){{{kept}if(C(e))return{{c:own.push(e)-1}};\
                         const v=P(e,'value');return v===undefined?null:String(v);}})"
                    )
                }
                FieldKind::Attr => {
                    let name =
                        serde_json::to_string(field.attr_name.as_deref().unwrap_or_default())
                            .map_err(|error| {
                                PageError::Backend(Error::Protocol(format!(
                                    "the attribute name: {error}"
                                )))
                            })?;
                    let value = field.attr_name.as_deref().unwrap_or_default();
                    let kept =
                        if self.driver.owned().is_some() && value.eq_ignore_ascii_case("value") {
                            "if(e.type==='password')return{p:1};if(C(e))return{p:2};"
                        } else {
                            ""
                        };
                    format!("(function(e){{{kept}return M(e,'getAttribute',{name});}})")
                }
                FieldKind::Style => {
                    let property =
                        serde_json::to_string(field.attr_name.as_deref().unwrap_or(&field.name))
                            .map_err(|error| {
                                PageError::Backend(Error::Protocol(format!(
                                    "the style property: {error}"
                                )))
                            })?;
                    format!(
                        "(function(e){{const v=document.defaultView\
                         .getComputedStyle(e).getPropertyValue({property}).trim();\
                         return v===''?null:v;}})"
                    )
                }
            };
            cells.push_str(&format!(
                "row.push((function(e){{const s=({scope})(e);\
                 return s===null?null:({extract})(s);}})(item));"
            ));
        }
        Ok(cells)
    }

    /// What names the page's document: another one has another.
    fn loader(&mut self, within: Duration) -> Result<String, PageError> {
        let page = self.page_mut()?.clone();
        let tree = call_settled(&page, "Page.getFrameTree", json!({}), within)?;
        Ok(tree
            .pointer("/frameTree/frame/loaderId")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    /// Wait until the document a navigation brings has loaded. The page
    /// it left may still have been loading, as one a click just opened,
    /// and its late `load` event says nothing of the new one: on chromium
    /// the event counts from the new document's own commit on, by its
    /// `loader` where the browser named one.
    fn await_landing(
        &mut self,
        landing: &Receiver<Event>,
        loads: &Receiver<Event>,
        loader: Option<&str>,
        until: LoadState,
        timeout: Duration,
        what: &str,
    ) -> Result<(), PageError> {
        if self.light() {
            return await_load(self.driver.transport(), loads, timeout, what);
        }
        let page = self.page_mut()?.clone();
        let started = Instant::now();
        let mut stands = false;
        // The document whose body the page reads: its request goes by the
        // same id.
        let mut reading = loader.map(str::to_owned);
        loop {
            let Ok(event) = page
                .transport()
                .next(landing, timeout.saturating_sub(started.elapsed()))
            else {
                self.unanswered = true;
                return Err(PageError::TimedOut(
                    what.to_owned(),
                    timeout.as_millis() as u64,
                ));
            };
            if event.session_id.as_deref() != Some(&page.session_id) {
                continue;
            }
            if event.method == "Page.loadEventFired" || event.method == "Page.domContentEventFired"
            {
                if stands && event.method == reached_by(until) {
                    return Ok(());
                }
            } else if event.method == "Network.loadingFailed" {
                // A document that breaks off never loads. One canceled gave
                // way to another, which may.
                let said = |key: &str| event.params.get(key).and_then(Json::as_str);
                let canceled = event.params.get("canceled").and_then(Json::as_bool) == Some(true);
                if let Some(why) = said("errorText")
                    && reading.is_some()
                    && said("requestId") == reading.as_deref()
                    && !canceled
                    && why != "net::ERR_ABORTED"
                {
                    return Err(PageError::NavigationFailed(format!(
                        "{why}: the document broke off"
                    )));
                }
            } else if event.params.pointer("/frame/parentId").is_none() {
                let named = event.params.pointer("/frame/loaderId");
                stands |= loader.is_none() || named.and_then(Json::as_str) == loader;
                if loader.is_none() {
                    reading = named.and_then(Json::as_str).map(str::to_owned);
                }
                if stands && until == LoadState::Commit {
                    return Ok(());
                }
            }
        }
    }

    /// A back/forward settle proof: Chromium restores a history entry
    /// without a single Page event, so completion is proven from the
    /// history index, the document's readiness and the target's url.
    fn settle_history(
        &mut self,
        answer: &Json,
        to: usize,
        left_loader: &str,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), PageError> {
        let started = Instant::now();
        loop {
            let page = self.page_mut()?.clone();
            let left = timeout.saturating_sub(started.elapsed());
            let history = call_settled(&page, "Page.getNavigationHistory", json!({}), left)?;
            let committed = history.get("currentIndex").and_then(Json::as_u64) == Some(to as u64);
            // The entry's address as it stands: a document that answers
            // with a redirect now moves it.
            let url = history
                .pointer(&format!("/entries/{to}/url"))
                .and_then(Json::as_str);
            // A document the browser could not load never reaches the
            // entry's address: its own error page stands there instead.
            if committed && until != LoadState::Commit {
                self.refused_landing(answer, left)?;
            }
            // `commit` is the browser's own move to the entry: the
            // history's index names it, before the document has loaded.
            let reached = committed
                && (until == LoadState::Commit
                    || match self
                        .on_page(|page| page.text("document.readyState"))
                        .as_deref()
                    {
                        Ok("complete") => true,
                        Ok("interactive") => until == LoadState::Domcontentloaded,
                        _ => false,
                    })
                && match url {
                    Some(url) => {
                        matches!(self.on_page(|page| page.text("location.href")).as_deref(), Ok(href) if href == url)
                            // The light engine keeps the entry's old
                            // address when its document now redirects:
                            // there a new document is the landing.
                            || (self.light() && self.loader(left)? != left_loader)
                    }
                    None => true,
                };
            if reached {
                return Ok(());
            }
            if started.elapsed() >= timeout {
                return Err(PageError::TimedOut(
                    "the history navigation".to_owned(),
                    timeout.as_millis() as u64,
                ));
            }
            std::thread::sleep(HISTORY_POLL);
        }
    }

    fn guard_refused(&self) -> bool {
        self.host_guard
            .as_ref()
            .zip(self.session.as_ref())
            .is_some_and(|(guard, page)| guard.refused_navigation(&page.target_id).is_some())
    }

    /// Whether the run itself keeps `at` from loading: the guard, which
    /// reports its own, or a route that aborts and was asked to.
    fn refused_on_purpose(&mut self, at: &str) -> bool {
        self.guard_refused()
            || self
                .contexts
                .get(self.current)
                .is_some_and(|context| crate::context::aborts(&context.routes.lock().unwrap(), at))
    }

    /// Push the document of the frame element `target` matches.
    pub(crate) fn enter_frame_element(&mut self, target: &str) -> Result<(), PageError> {
        self.gate(Capability::Dom)?;
        if self.is_ax(target) || self.is_dom(target) {
            let (object, _) = self.single_object(target)?;
            let read = self.object_body(
                &object,
                1,
                "return JSON.stringify({v:!!(e.contentDocument&&e.contentWindow),w:!!e.contentWindow});",
            )?;
            if read.get("v").and_then(Json::as_bool) != Some(true) {
                return Err(no_frame(target, &read));
            }
            // The frame expression must reach the same element across
            // later evaluations, so the one retained handle parks on
            // the page under its frame depth.
            let index = self.frames.len();
            self.keep_object(&object, index)?;
            let gone = quote(&format!("{}{target}", frame_mark()))?;
            self.frames.push(format!(
                "((e)=>{{if(!e||!e.contentDocument)throw new Error({gone});\
                 return e.contentDocument;}})\
                 (Object.hasOwn(window,'__webprobeKeep')?window.__webprobeKeep[{index}]:null)"
            ));
            return Ok(());
        }
        let script = self.act_on(
            target,
            "return JSON.stringify({v:!!(e.contentDocument&&e.contentWindow),w:!!e.contentWindow});",
        )?;
        let read = self.evaluate_json(&script)?;
        self.resolved(target, &read)?;
        if read.get("v").and_then(Json::as_bool) != Some(true) {
            return Err(no_frame(target, &read));
        }
        let (_, selector, ordinal) = self.parts(target)?;
        let entered = frame_expr(&self.doc_expr(), target, &selector, ordinal)?;
        // Read once now, which keeps this element and no later one.
        self.evaluate_json(&format!("JSON.stringify({{v:!!{entered}}})"))?;
        self.frames.push(entered);
        Ok(())
    }

    /// Wait until `script` answers `true` over the current page.
    fn until_told(&mut self, script: &str, timeout: Duration, what: &str) -> Result<(), PageError> {
        let started = Instant::now();
        loop {
            if self.cancel.tripped() {
                return Err(PageError::Cancelled);
            }
            match self.reread(|page| page.text(script)) {
                Ok(told) if told == "true" => return Ok(()),
                Err(error) if !left_behind(&error) => return Err(error),
                _ if started.elapsed() >= timeout => {
                    let bound = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
                    return Err(PageError::TimedOut(what.to_owned(), bound));
                }
                _ => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }

    /// Wait for the document of the frame just entered: the blank one a
    /// frame stands with until its own has come answers every check that
    /// something is not there. A lazy frame loads once scrolled to.
    pub(crate) fn frame_arrived(
        &mut self,
        target: &str,
        timeout: Duration,
    ) -> Result<(), PageError> {
        let come = format!(
            "(d=>{{const e=d.defaultView&&d.defaultView.frameElement;\
             if(e&&e.loading==='lazy')e.scrollIntoView();\
             return String(d.readyState!=='loading'&&!(d.URL==='about:blank'&&e\
             &&!e.hasAttribute('srcdoc')&&/^https?:/.test(e.src)))}})({})",
            self.doc_expr()
        );
        let what = format!("the load of the document in the frame {target:?}");
        self.until_told(&come, timeout, &what)
    }

    /// Whether light's `Tab` stopped on an element nobody can see, or
    /// stayed where it was with one there to stop it: its walk passes
    /// neither, where a browser's does.
    fn tab_stuck(&mut self) -> Result<bool, PageError> {
        let script = "(function(){const d=(DOC),e=d.activeElement;\
             if(!e||e===d.body)return JSON.stringify({h:0});\
             const hidden=x=>{const style=n=>n.ownerDocument.defaultView.getComputedStyle(n);\
             if(/hidden|collapse/.test(style(x).visibility))return true;\
             for(let n=x;n&&n.nodeType===1;n=n.parentElement){\
             if(style(n).display==='none'||n.hidden===true\
             ||(n.localName==='dialog'&&!n.hasAttribute('open')))return true;\
             const p=n.parentElement;\
             if(p&&p.localName==='details'&&!p.hasAttribute('open')\
             &&n!==[...p.children].find(c=>c.localName==='summary'))return true;}\
             return false;};\
             const can='a[href],button,input,select,textarea,[tabindex]';\
             const h=hidden(e)||e===window.__webprobeTab\
             &&[...d.querySelectorAll(can)].some(x=>x!==e&&!x.disabled&&hidden(x));\
             return JSON.stringify({h:h?1:0});})()"
            .replace("DOC", &self.doc_expr());
        let read = self.evaluate_json(&script)?;
        Ok(read.get("h").and_then(Json::as_u64) == Some(1))
    }

    /// Whether the current page has no element and no text to show.
    fn shows_nothing(&mut self) -> Result<bool, PageError> {
        let empty = "String(!document.body||!document.body.firstElementChild\
             &&!document.body.textContent.trim())";
        Ok(self.on_page(|page| page.reread(|page| page.text(empty)))? == "true")
    }

    /// An action whose page could not be loaded fails: the browser shows
    /// its own error page there, which reads as any page does.
    fn opened(&mut self, opening: Opening) -> Result<(), PageError> {
        if self.light() && opening.keeps_page {
            let at = opening.address.clone().unwrap_or_default();
            let attached = opening.attached;
            self.emptied = self
                .session
                .as_ref()
                .map(|page| (page.target_id.clone(), at, attached));
        }
        // The light engine shows a reset connection as status 0 and an
        // error status with no body as an empty page.
        let failed = opening.why.is_some() || opening.unreachable.is_some();
        let why = match opening.status {
            Some(0) => Some("the connection gave no answer".to_owned()),
            Some(status @ 400..) if failed || (self.light() && self.shows_nothing()?) => {
                Some(format!("HTTP {status}"))
            }
            _ => opening.why,
        };
        if why.is_none() && opening.unreachable.is_none() {
            return Ok(());
        }
        let at = opening.unreachable.or(opening.address).unwrap_or_default();
        if self.refused_on_purpose(&at) {
            return Ok(());
        }
        let why = why.map_or_else(String::new, |why| format!(": {why}"));
        Err(PageError::NavigationFailed(format!(
            "the page it opened did not load{why} ({at})"
        )))
    }

    /// The history navigation landed on nothing the site answered: the
    /// host guard refused the page's document, or the browser shows its
    /// own error page, which the light engine says in its `answer` to
    /// the move and chromium shows under a scheme of its own. An HTTP
    /// error status with a body is judged once the page stands, by the
    /// document's own answer.
    fn refused_landing(&mut self, answer: &Json, within: Duration) -> Result<(), PageError> {
        let page = self.page_mut()?.clone();
        let tree = call_settled(&page, "Page.getFrameTree", json!({}), within)?;
        let frame = |field: &str| {
            tree.pointer(&format!("/frameTree/frame/{field}"))
                .and_then(Json::as_str)
                .unwrap_or_default()
        };
        if let Some(guard) = self.host_guard.clone()
            && let Some(origin) = guard.refused_navigation(frame("id"))
        {
            return Err(refused_by(&guard, origin));
        }
        let said = answer
            .get("errorText")
            .and_then(Json::as_str)
            .filter(|text| !text.is_empty());
        let unloaded = match said {
            Some(_) => self.on_page(|page| page.text("location.href"))?,
            None if matches!(
                self.on_page(|page| page.text("location.protocol"))
                    .as_deref(),
                Ok("chrome-error:")
            ) =>
            {
                frame("unreachableUrl").to_owned()
            }
            None => return Ok(()),
        };
        // A route of the document's own that aborts the address does so
        // again next time.
        let blocked = self.contexts.get(self.current).is_some_and(|context| {
            crate::context::aborts(&context.routes.lock().unwrap(), &unloaded)
        });
        Err(PageError::NavigationFailed(match said {
            _ if blocked => "net::ERR_BLOCKED_BY_CLIENT: a route aborted the document".to_owned(),
            Some(text) => text.to_owned(),
            None => {
                let cause = self
                    .session
                    .as_ref()
                    .and_then(error_code)
                    .map_or_else(String::new, |code| format!(": {code}"));
                format!(
                    "the browser shows its own error page: the document did not load{cause} ({unloaded})"
                )
            }
        }))
    }

    /// The focus fact `body` answers over one locator's match: zero and
    /// several hold nothing, an ordinal picks its own match or nothing
    /// — the marker script's own answer, never a resolution error.
    fn focus_held_over(&mut self, target: &str, body: &str) -> Result<bool, PageError> {
        if self.is_dom(target) {
            return Ok(match self.dom_assert_pick(target)? {
                Some((object, count)) => {
                    let read = self.object_body(&object, count, body)?;
                    read.get("v").and_then(Json::as_bool).unwrap_or(false)
                }
                None => false,
            });
        }
        if !self.is_ax(target) {
            let script = self.act_on(target, body)?;
            return Ok(self
                .read_json(&script)?
                .get("v")
                .and_then(Json::as_bool)
                .unwrap_or(false));
        }
        let (matched, ordinal) = self.ax_backends(target)?;
        let pick = match ordinal {
            None => (matched.len() == 1).then(|| matched[0]),
            Some(at) => matched.get(at as usize - 1).copied(),
        };
        match pick {
            None => Ok(false),
            Some(backend) => {
                let read = self.ax_body(backend, matched.len() as u64, body)?;
                Ok(read.get("v").and_then(Json::as_bool).unwrap_or(false))
            }
        }
    }
}

/// One call, asked again while it meets the page as chromium puts
/// another document in its place, a history entry's or the error page of
/// a `goto` that just failed: the same call answers a moment later.
fn call_settled(
    page: &Session,
    method: &str,
    params: Json,
    within: Duration,
) -> Result<Json, PageError> {
    let started = Instant::now();
    loop {
        match page.call(method, params.clone()) {
            Err(error)
                if error.to_string().contains("Not attached to an active page")
                    && started.elapsed() < within =>
            {
                std::thread::sleep(HISTORY_POLL);
            }
            answer => return answer.map_err(backend),
        }
    }
}

fn backend(error: Error) -> PageError {
    PageError::Backend(error)
}

/// One list row's cells as text: a string as itself, a number or flag
/// as its spelling, anything else an absent cell.
fn list_row_of(row: &Json) -> Vec<Option<String>> {
    row.as_array()
        .map(|cells| {
            cells
                .iter()
                .map(|cell| match cell {
                    Json::String(text) => Some(text.clone()),
                    Json::Number(number) => Some(number.to_string()),
                    Json::Bool(flag) => Some(flag.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

impl BrowserDriver for CdpPage {
    fn arm_redaction(&mut self, redact: crate::transport::Redact) {
        self.driver.transport().redact_with(redact);
    }

    fn arm_cancel(&mut self, cancel: crate::cancel::Cancel) {
        self.driver.transport().cancel_with(cancel.clone());
        self.cancel = cancel;
    }

    fn open_context(&mut self, name: Option<&str>) -> Result<(), PageError> {
        self.open_context_impl(name)
    }

    fn close_context(&mut self) -> Result<(), PageError> {
        self.close_context_impl()
    }

    fn open_named_context(&mut self, name: Option<&str>) -> Result<bool, PageError> {
        self.open_named_context_impl(name)
    }

    fn enter_default_context(&mut self) {
        if let Some(at) = self.default_at() {
            self.park_current_into_context();
            self.current = at;
        }
    }

    fn enable_shared_profile(&mut self) {
        self.shared_profile = true;
    }

    fn enable_sticky_default_page(&mut self) {
        self.sticky_default = true;
    }

    fn set_context_policy(&mut self, policy: ContextPolicy) {
        self.pending_policy = policy;
    }

    fn set_proxy_credentials(&mut self, credentials: ProxyCredentials) {
        self.proxy_auth = Some(std::sync::Arc::new(credentials));
    }

    fn any_context_open(&self) -> bool {
        !self.contexts.is_empty()
    }

    fn set_host_guard(&mut self, guard: Option<std::sync::Arc<crate::hostguard::HostGuard>>) {
        self.host_guard = guard;
    }

    fn host_guard(&self) -> Option<std::sync::Arc<crate::hostguard::HostGuard>> {
        self.host_guard.clone()
    }

    fn take_host_refusals(&mut self) -> (Vec<crate::hostguard::HostRefusal>, usize) {
        self.host_guard
            .as_ref()
            .map_or_else(|| (Vec::new(), 0), |guard| guard.take())
    }

    fn set_challenge_solver(&mut self, solver: crate::SolverLaunch) {
        // The first one stands for the browser's life: a session's
        // commands each arm it again, and one browser keeps one ledger.
        if self.solver.is_none() {
            self.solver = Some(webprobe_solver::Solver::new(solver));
        }
    }

    fn take_solver_log(&mut self) -> Vec<String> {
        self.solver
            .as_mut()
            .map(webprobe_solver::Solver::take_log)
            .unwrap_or_default()
    }

    fn context_live(&self) -> bool {
        self.default_at().is_some()
    }

    fn open_page(&mut self) -> Result<(), PageError> {
        if self.session.is_none() {
            self.open_named_page(None)?;
        }
        Ok(())
    }

    fn open_named_page(&mut self, name: Option<&str>) -> Result<bool, PageError> {
        self.open_page_named(name)
    }

    fn close_page(&mut self) -> Result<(), PageError> {
        // A named page stays live for re-entry; its context closes it.
        if !self.page_is_anonymous() {
            return Ok(());
        }
        // The session's default page parks for the next segment's
        // re-entry instead of dying at this block's end.
        if self.sticky_default {
            self.park_current_into_context();
            return Ok(());
        }
        self.frames.clear();
        self.pointer = (0.0, 0.0);
        self.watch.clear();
        self.net = None;
        self.net_error = None;
        self.responses = None;
        if let Some(page) = self.session.as_ref() {
            self.await_files(&page.session_id);
        }
        // The HAR recorder is run-wide: a page closing never drops it.
        if let Some(session) = self.session.take() {
            self.close_left(&session)?;
        }
        Ok(())
    }

    fn close_named_page(&mut self, name: &str) -> Result<(), PageError> {
        self.close_named_page_impl(name)
    }

    fn whose_silence(&mut self, error: PageError) -> PageError {
        // Only the page itself closes a page in a browser of webprobe's
        // own; in a person's, they may have.
        if let PageError::Backend(Error::Protocol(why)) = &error {
            let any = |words: &[&str]| words.iter().any(|word| why.contains(word));
            if self.driver.owned().is_none()
                && any(&["No target with given id", "Session with given id not found"])
            {
                return PageError::PageGone("the page closed itself".into());
            }
            // Under a command unanswered, whoever's browser it is.
            if any(&[crate::transport::CLOSED]) {
                return PageError::PageGone("the page was closed".into());
            }
            if left_behind(&error) {
                return PageError::PageGone(
                    "the page left for another while the step worked on it: wait for what the \
                     last page shows before this step"
                        .into(),
                );
            }
        }
        let PageError::Backend(Error::CallDeadline(said)) = error else {
            return error;
        };
        let asked = self.driver.transport().call(
            "Browser.getVersion",
            json!({}),
            None,
            Duration::from_secs(2),
        );
        let Some(session) = self.session.clone().filter(|_| asked.is_ok()) else {
            return PageError::Backend(Error::CallDeadline(said));
        };
        if session.transport().crashed(&session.session_id) {
            return PageError::Backend(Error::BackendCrashed(format!(
                "the page's own process ended ({said})"
            )));
        }
        // A page that answers after all was only slow.
        let asked = self.here().unwrap_or(session);
        match asked.read("1") {
            Ok(_) => PageError::Busy(said),
            Err(_) => {
                // Only the page's own script is ended with it.
                self.unanswered = !self.is_abroad();
                PageError::Silent(said)
            }
        }
    }

    fn park_current(&mut self) {
        self.park_current_impl();
    }

    fn let_go(&mut self) {
        self.unanswered = true;
    }

    fn goto(&mut self, url: &str, until: LoadState, timeout: Duration) -> Result<(), PageError> {
        self.emptied = None;
        self.arriving = false;
        let gone = self.goto_impl(url, until, timeout);
        self.stop_cancelled(&gone);
        // Where full keeps the page it had, light may stand on an empty
        // one, or show the file: a later read must not take it for the
        // site's.
        if self.light()
            && let Err(PageError::NavigationFailed(why)) = &gone
        {
            let file = why.contains("the answer is a file");
            let at = self.page_url().unwrap_or_default();
            self.emptied = self
                .session
                .as_ref()
                .map(|page| (page.target_id.clone(), at, file));
        }
        gone
    }

    fn history(
        &mut self,
        which: History,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), PageError> {
        let gone = self.history_impl(which, until, timeout);
        self.stop_cancelled(&gone);
        gone
    }

    fn wait_load(&mut self, state: LoadState, timeout: Duration) -> Result<(), PageError> {
        // Listen before asking: the event may come between the two.
        let page = self.page_mut()?.clone();
        let loads = match state {
            LoadState::Load => page.subscribe("Page.loadEventFired"),
            LoadState::Domcontentloaded => page.subscribe("Page.domContentEventFired"),
            _ => return Err(PageError::WaitUnsupported("wait-until=commit".to_owned())),
        };
        let ready = self.on_page(|page| page.reread(|page| page.text("document.readyState")))?;
        if ready == "complete" || (state == LoadState::Domcontentloaded && ready != "loading") {
            return Ok(());
        }
        await_load(self.driver.transport(), &loads, timeout, "the load")
    }

    fn page_url(&mut self) -> Result<String, PageError> {
        self.on_page(|page| page.reread(|page| page.text("location.href")))
    }

    fn error_page(&mut self) -> Result<Option<String>, PageError> {
        // Light leaves an empty page where a full browser keeps the one it
        // had, so nothing missing there says anything.
        if let Some((target, at, attached)) = self.emptied.clone()
            && self
                .session
                .as_ref()
                .is_some_and(|page| page.target_id == target)
            && (self.shows_nothing()? || attached && self.page_url()? == at)
        {
            return Ok(Some(format!(
                "the light browser left the page for what {at} answered and has nothing to read: goto again, or use class full"
            )));
        }
        // Light's error page is a page of fixed markup at the address.
        let shown = if self.light() {
            "String(!!document.body&&document.body.innerHTML\
             .startsWith('<h1>Navigation failed</h1><p>Reason: '))"
        } else {
            "String(location.protocol==='chrome-error:')"
        };
        if self.on_page(|page| page.reread(|page| page.text(shown)))? != "true" {
            return Ok(None);
        }
        let at = if self.light() {
            self.page_url()?
        } else {
            let tree = self
                .page_mut()?
                .call("Page.getFrameTree", json!({}))
                .map_err(backend)?;
            tree.pointer("/frameTree/frame/unreachableUrl")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        // What the guard refused is its own finding; a route's abort
        // leaves the same error page as any other, not to be read.
        Ok((!self.guard_refused())
            .then(|| format!("this is the browser's own error page: {at} did not load")))
    }

    fn page_title(&mut self) -> Result<String, PageError> {
        self.on_page(|page| page.reread(|page| page.text("document.title")))
    }

    fn count(&mut self, locator: &str) -> Result<u64, PageError> {
        if self.is_ax(locator) {
            let (matched, _) = self.ax_soft(locator)?;
            return Ok(matched.len() as u64);
        }
        if self.is_dom(locator) {
            return self.dom_count(locator);
        }
        let (selector, ordinal) = self.selector(locator)?;
        let list = picked_list(&format!("D.querySelectorAll({selector})"), ordinal);
        let script = format!(
            "(function(){{const D={doc};const l={list};\
             return JSON.stringify({{n:l.length}});}})()",
            doc = self.doc_expr(),
        );
        let counted = self.read_json(&script)?;
        counted.get("n").and_then(Json::as_u64).ok_or_else(|| {
            PageError::Backend(Error::Protocol("the count answered no number".into()))
        })
    }

    fn read_element(&mut self, locator: &str, kind: ElementKind) -> Result<String, PageError> {
        let read = match kind {
            ElementKind::Text => TEXT_NORM,
            ElementKind::Value => {
                "(function(e){const v=P(e,'value');return v===undefined?null:String(v);})"
            }
            ElementKind::Natural => {
                "(function(e){const w=e.naturalWidth,h=e.naturalHeight;\
                 if(w===undefined||h===undefined)return null;\
                 return JSON.stringify({width:w,height:h});})"
            }
        };
        let script = format!(
            "const v=({read})(e);\
             return JSON.stringify(v===null?{{v:null}}:{{v:v}});",
        );
        let attached = self.driver.owned().is_some();
        let read = self.reread(|page| {
            if kind != ElementKind::Value {
                return page.act_checked(locator, &script);
            }
            if attached {
                let field = page.act_checked(locator, PASSWORD)?;
                if field.get("p").and_then(Json::as_bool) == Some(true) {
                    return Err(password_refused(locator));
                }
            }
            let read = page.act_checked(
                locator,
                &format!("if(C(e))return JSON.stringify({{c:1}});{script}"),
            )?;
            // The page's own property is the value of a custom element.
            if read.get("c").is_some() {
                if attached {
                    return Err(custom_refused(locator));
                }
                return page.act_in_page(locator, &script);
            }
            Ok(read)
        })?;
        match read.get("v") {
            Some(Json::String(value)) => Ok(value.clone()),
            Some(Json::Null) | None => Err(PageError::ValueAbsent(locator.to_owned())),
            Some(other) => Ok(other.to_string()),
        }
    }

    fn read_html(
        &mut self,
        locator: Option<&str>,
        options: HtmlOptions,
    ) -> Result<Vec<String>, PageError> {
        self.read_html_impl(locator, options)
    }

    fn arm_source(&mut self) -> Result<(), PageError> {
        self.arm_source_impl()
    }

    fn read_source(&mut self) -> Result<SourceBody, PageError> {
        self.read_source_impl()
    }

    fn take_download_info(&mut self) -> DownloadInfo {
        self.last_download.take().unwrap_or_default()
    }

    fn read_attr(&mut self, locator: &str, name: &str) -> Result<String, PageError> {
        let attribute = serde_json::to_string(name).map_err(|error| {
            PageError::Backend(Error::Protocol(format!("the attribute name: {error}")))
        })?;
        let script = format!(
            "const v=M(e,'getAttribute',{attribute});\
             return JSON.stringify(v===null?{{v:null}}:{{v:v}});",
        );
        // A page may write what was typed back into the markup.
        let kept = self.driver.owned().is_some() && name.eq_ignore_ascii_case("value");
        let read = self.reread(|page| {
            if kept {
                let field = page.act_checked(locator, PASSWORD)?;
                if field.get("p").and_then(Json::as_bool) == Some(true) {
                    return Err(password_refused(locator));
                }
                if field.get("c").is_some() {
                    return Err(custom_refused(locator));
                }
            }
            page.act_checked(locator, &script)
        })?;
        match read.get("v") {
            Some(Json::String(value)) => Ok(value.clone()),
            _ => Err(PageError::AttrAbsent(locator.to_owned(), name.to_owned())),
        }
    }

    fn read_list(
        &mut self,
        locator: &str,
        fields: &[ListField],
        limit: Option<u64>,
    ) -> Result<Vec<Vec<Option<String>>>, PageError> {
        // A `style` field reads computed style, so the list carries the
        // same capability the plain style read gates.
        if fields
            .iter()
            .any(|field| matches!(field.kind, FieldKind::Style))
        {
            self.gate(Capability::Layout)?;
        }
        // A field's `of` locator resolves inside each item, a scope
        // neither the page-wide accessibility tree nor the
        // webprobe-side text inventory can hold: both refuse by name.
        for field in fields {
            let Some(of) = &field.of else {
                continue;
            };
            if self.is_ax(of) {
                return Err(PageError::LocatorAxScope(
                    of.clone(),
                    "as a list field's `of` locator".to_owned(),
                ));
            }
            if self.is_dom(of) {
                return Err(PageError::LocatorDomScope(
                    of.clone(),
                    "as a list field's `of` locator".to_owned(),
                ));
            }
        }
        if self.is_dom(locator) {
            // Zero matches is the empty list, exactly as the floor's.
            let matched = self.dom_soft_objects(locator)?;
            let count = matched.len() as u64;
            let take = limit.map_or(matched.len(), |limit| (limit as usize).min(matched.len()));
            let cells = self.list_cells(fields)?;
            let mut rows = Vec::new();
            for object in &matched[..take] {
                let item = "const own=globalThis.__webprobeOwn=[];const item=e;const row=[];\
                            {cells}return JSON.stringify(row);";
                let read = self.object_body(object, count, &item.replace("{cells}", &cells))?;
                rows.extend(self.custom_values(vec![read])?);
            }
            return Ok(rows);
        }
        if self.is_ax(locator) {
            // Zero matches is the empty list, exactly as the floor's.
            let (matched, count) = self.ax_soft(locator)?;
            let take = limit.map_or(matched.len(), |limit| (limit as usize).min(matched.len()));
            let cells = self.list_cells(fields)?;
            let mut rows = Vec::new();
            for backend in &matched[..take] {
                let item = "const own=globalThis.__webprobeOwn=[];const item=e;const row=[];\
                            {cells}return JSON.stringify(row);";
                let read = self.ax_body(*backend, count, &item.replace("{cells}", &cells))?;
                rows.extend(self.custom_values(vec![read])?);
            }
            return Ok(rows);
        }
        let (_, root, ordinal) = self.parts(locator)?;
        let list = picked_list(&format!("D.querySelectorAll({root})"), ordinal);
        let cells = self.list_cells(fields)?;
        let limit = limit.map_or_else(|| "Infinity".to_owned(), |limit| limit.to_string());
        let script = format!(
            "(function(){{{OWN}const own=globalThis.__webprobeOwn=[];\
             const D={doc};const l={list};const out=[];\
             const n=Math.min(l.length,{limit});\
             for(let i=0;i<n;i++){{const item=l[i];const row=[];{cells}out.push(row);}}\
             return JSON.stringify(out);}})()",
            doc = self.doc_expr(),
        );
        let read = self.read_json(&script)?;
        let Some(rows) = read.as_array() else {
            return Err(PageError::Backend(Error::Protocol(
                "the list read answered no rows".into(),
            )));
        };
        self.custom_values(rows.clone())
    }

    fn read_style(
        &mut self,
        target: &str,
        props: &[String],
        pseudo: Option<&str>,
        all: bool,
    ) -> Result<Vec<Vec<(String, String)>>, PageError> {
        self.read_style(target, props, pseudo, all)
    }

    fn read_box(
        &mut self,
        target: &str,
        all: bool,
    ) -> Result<Vec<(f64, f64, f64, f64)>, PageError> {
        self.read_box(target, all)
    }

    fn read_page_box(
        &mut self,
        target: &str,
        all: bool,
        from_window: bool,
    ) -> Result<Vec<(f64, f64, f64, f64)>, PageError> {
        self.read_page_box(target, all, from_window)
    }

    fn runs_left(&mut self) -> bool {
        let read = self.on_page(|page| page.evaluate_json(
            "(()=>{const s=document.scrollingElement;return JSON.stringify(!!s&&\
             s.scrollWidth>s.clientWidth&&[s,document.body].some(e=>e&&getComputedStyle(e).direction==='rtl'));})()",
        ));
        read.ok().and_then(|left| left.as_bool()) == Some(true)
    }

    fn pixel_ratio(&mut self) -> f64 {
        let read =
            self.on_page(|page| page.evaluate_json("JSON.stringify(window.devicePixelRatio)"));
        read.ok().and_then(|ratio| ratio.as_f64()).unwrap_or(1.0)
    }

    fn read_overflow_x(&mut self, within: Option<&str>) -> Result<Overflow, PageError> {
        self.read_overflow_x(within)
    }

    fn hit_test(&mut self, x: f64, y: f64) -> Result<Vec<(String, String)>, PageError> {
        self.hit_test(x, y)
    }

    fn read_cls(&mut self, elide: &[String]) -> Result<f64, PageError> {
        self.read_cls(elide)
    }

    fn stability_arm(&mut self) -> Result<(), PageError> {
        self.stability_arm()
    }

    fn read_stability(&mut self, elide: &[String]) -> Result<Vec<StabilityJump>, PageError> {
        self.read_stability(elide)
    }

    fn run_axe(
        &mut self,
        bundle: &str,
        scope: Option<&str>,
        tags: &[String],
        timeout: Duration,
    ) -> Result<Vec<AxeViolation>, PageError> {
        self.run_axe(bundle, scope, tags, timeout)
    }

    fn keep_up(&mut self) -> Result<(), PageError> {
        self.keep_text_zoom()
    }

    fn documents(&self) -> u64 {
        self.session
            .as_ref()
            .map_or(0, |page| page.transport().documents(&page.session_id))
    }

    fn screenshot(&mut self, shot: &crate::geometry::Shot) -> Result<Vec<u8>, PageError> {
        self.screenshot(shot)
    }

    fn undrawn(&self) -> &[String] {
        &self.undrawn
    }

    fn freeze(&mut self, hold: bool) -> Result<(), PageError> {
        self.freeze(hold)
    }

    fn settle_window(&mut self) -> Result<(), PageError> {
        self.settle_window()
    }

    fn eval_script(&mut self, script: &str, timeout: Duration) -> Result<String, PageError> {
        self.eval_script(script, timeout)
    }

    fn add_init_script(&mut self, script: &str) -> Result<(), PageError> {
        self.add_init_script(script)
    }

    fn click(
        &mut self,
        target: &str,
        button: Button,
        count: u64,
        modifiers: &[String],
        wait: Duration,
    ) -> Result<String, PageError> {
        self.gate(Capability::InputElement)?;
        let coordinate = button != Button::Left || count > 1 || !modifiers.is_empty();
        if coordinate {
            // The coordinate forms hit-test at real geometry.
            self.gate(Capability::PointerCoordinate)?;
        }
        self.heard(Some(target))?;
        if self.light() && !coordinate {
            let until = Instant::now() + wait;
            let read = loop {
                let read = self.act_checked(target, CLICKED).unwrap_or_default();
                let Some(why) = barred(target, &read) else {
                    break read;
                };
                if Instant::now() >= until {
                    return Err(not_made(&why));
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            let said = self.click_node(target)?;
            let held = self.held_form(&read).unwrap_or_default();
            self.doubtful = !held.is_empty();
            Ok(format!("{said}{held}"))
        } else {
            let (x, y, mut over, read) = self.reached(target, wait)?;
            self.arrive(target, x, y)?;
            self.dispatch_click(x, y, button, count, modifiers)?;
            let missed = self.missed(target, button);
            let held = self.held_form(&read).unwrap_or_default();
            if over.is_empty() {
                over = missed;
            }
            self.doubtful = !over.is_empty() || !held.is_empty();
            Ok(format!(
                "{} click x{} at {x:.0},{y:.0}{over}{held}",
                match button {
                    Button::Left => "left",
                    Button::Middle => "middle",
                    _ => "right",
                },
                count
            ))
        }
    }

    fn watch_opening(&mut self) -> Result<(), PageError> {
        self.take_refused();
        if let Some(guard) = &self.host_guard {
            guard.begin_navigation();
        }
        let page = self.session()?.clone();
        self.opening = Some(page.transport().subscribe_all(OPENING_EVENTS));
        Ok(())
    }

    fn await_opening(&mut self, timeout: Duration) -> Result<bool, PageError> {
        let Some(events) = self.opening.take() else {
            return Ok(true);
        };
        let until = Instant::now() + timeout;
        let page = self.session()?.clone();
        let mut opening = Opening::default();
        // A form is sent, and a link followed, in a task of its own after
        // the action's: one more round behind it, and the browser has said
        // whether the page is being left. A page that is gone by then
        // answers with an error, which says the same.
        let round = || {
            let _ = page.evaluate_in_world(
                json!({ "expression": ROUND, "awaitPromise": true }),
                until
                    .saturating_duration_since(Instant::now())
                    .min(OPENING_ROUND),
            );
        };
        if self.is_abroad() {
            // What its own document sets off, the page hears of after.
            let _ = self.here()?.evaluate_in_world(
                json!({ "expression": ROUND, "awaitPromise": true }),
                OPENING_ROUND,
            );
        }
        round();
        loop {
            for event in events.try_iter() {
                opening.note(&event, &page);
            }
            if opening.settled && !opening.stands {
                // One navigation came to nothing: the action may have
                // started another behind it.
                round();
                for event in events.try_iter() {
                    opening.note(&event, &page);
                }
            }
            if opening.coming.is_none() || opening.settled {
                self.opened(opening)?;
                return Ok(true);
            }
            let left = until.saturating_duration_since(Instant::now());
            match page.transport().next(&events, left) {
                Ok(event) => opening.note(&event, &page),
                // The watch waits for what may be a file.
                Err(_) => {
                    self.opened(opening)?;
                    let came = self.awaits_file();
                    self.arriving = !came;
                    return Ok(came);
                }
            }
        }
    }

    fn fill(&mut self, target: &str, value: &str, wait: Duration) -> Result<String, PageError> {
        self.gate(Capability::InputElement)?;
        // A read that fails says nothing: what follows finds what is wrong.
        let kept = kept_for(wait, || {
            let at = self.act_checked(target, CLICKED).unwrap_or_default();
            let script = format!("{UNLOCK}{FIELD_STATE}");
            let field = self.act_checked(target, &script).unwrap_or_default();
            unsettable(target, &at, Some(&field))
        });
        let mut act: PageAct = Self::act_checked;
        let mut read = act(self, target, FIELD_STATE)?;
        // A custom element's `value` is its page's, and so is its setter.
        if read.get("c").and_then(Json::as_bool) == Some(true) {
            act = Self::act_in_page;
            read = act(self, target, FIELD_STATE)?;
        }
        fillable(target, &read)?;
        if let Some(why) = kept {
            return Err(not_set(&why));
        }
        if !holds_value(&read) {
            self.heard(Some(target))?;
            let said = crate::editable::fill(self, target, value)?;
            self.doubtful = said.is_some();
            return Ok(filled(target, said));
        }
        let quoted = quote(value)?;
        // The focus comes first, and what follows finds the field again: a
        // page may put another in its place then. One put there again is
        // one no value reaches.
        act(self, target, FOCUSED)?;
        let focused = act(self, target, FOCUSED)?;
        still_there(target, &focused)?;
        // Asked of what stands there now: it may be locked, or of another
        // type, only since it took the focus. A lock is waited out, as
        // before it.
        let _ = kept_for(wait, || {
            let field = act(self, target, FIELD_STATE).unwrap_or_default();
            unsettable(target, &Json::default(), Some(&field))
        });
        let read = act(self, target, FIELD_STATE)?;
        fillable(target, &read)?;
        if !holds_value(&read) {
            let said = crate::editable::fill(self, target, value)?;
            self.doubtful = said.is_some();
            return Ok(filled(target, said));
        }
        let asked = act(self, target, &FIELD_REFUSES.replace("VALUE", &quoted))?;
        not_refused(target, &asked)?;
        // Typing asks the page first, and a page that says no to a
        // character gets none of it from a person. Not for a secret: told
        // one character at a time, the page would spell it where nothing
        // knows it again.
        let cancelled = !self.driver.transport().holds_secret(value)
            && act(self, target, &TYPING_ASKED.replace("VALUE", &quoted))?
                .get("no")
                .and_then(Json::as_u64)
                == Some(1);
        if self.light() {
            if cancelled {
                return Err(PageError::NoEffect(format!(
                    "{target} takes none of it: the page cancels the input (beforeinput)"
                )));
            }
            let node = self.node_id(target)?;
            self.session()?
                .call("LP.fillNode", json!({ "nodeId": node, "text": value }))
                .map_err(|error| match error {
                    Error::Protocol(why) if why.contains("InvalidParam") => PageError::NoEffect(
                        format!("{target} is nothing the light class can fill; class full may"),
                    ),
                    other => backend(other),
                })?;
            // A field may take none of it, as one of a color does a name.
            let holds = act(self, target, FIELD_HOLDS)?;
            let same = holds
                .get("v")
                .and_then(Json::as_str)
                .is_some_and(|held| held.eq_ignore_ascii_case(value));
            if holds.get("t").is_some() && !same {
                not_refused(target, &holds)?;
            }
            let longer = longer(&read, value);
            self.doubtful = longer.is_some();
            Ok(format!("fillNode {target}{}", longer.unwrap_or_default()))
        } else {
            // The prototype's native setter, not a plain assignment:
            // React-style frameworks shadow `value` with a tracker and
            // drop an input whose value the tracker holds, so a plain
            // assignment is deduped before the framework sees it.
            let set = "M(e,'focus');window.__webprobeHeld=e.value;\
                 const p=Object.getOwnPropertyDescriptor(\
                 Object.getPrototypeOf(e),'value');\
                 if(p&&p.set)p.set.call(e,VALUE);else e.value=VALUE;";
            let told = "e.dispatchEvent(new Event('input',{bubbles:true}));\
                 e.dispatchEvent(new Event('change',{bubbles:true}));\
                 return JSON.stringify({v:VALUE});";
            // A custom element's setter may keep or drop what it is given.
            // Asked in a second read, a turn later, and before the page
            // hears of it and may empty the field itself.
            if read.get("c").and_then(Json::as_bool) == Some(true) {
                let set = format!("{set}return JSON.stringify({{v:1}});");
                act(self, target, &set.replace("VALUE", &quoted))?;
                let told = format!(
                    "const b=window.__webprobeHeld,h=e.value,\
                     N=s=>String(s).toLowerCase().replace(/[\\s()]/g,'')\
                     .replace(/(?<=[\\p{{L}}\\p{{N}}])[-\\/](?=[\\p{{L}}\\p{{N}}])/gu,'');\
                     if(VALUE!==''&&(h==null||(h===b&&Number(VALUE)!==b\
                     &&N(b)!==N(VALUE))))\
                     return JSON.stringify({{n:1}});{told}"
                );
                if act(self, target, &told.replace("VALUE", &quoted))?
                    .get("n")
                    .is_some()
                {
                    return Err(PageError::NoEffect(format!(
                        "{target} did not take the value"
                    )));
                }
            } else {
                act(
                    self,
                    target,
                    &format!("{set}{told}").replace("VALUE", &quoted),
                )?;
            }
            let longer = longer(&read, value);
            let why = cancelled.then_some("the page cancels typing it (beforeinput)");
            self.doubtful = why.is_some() || longer.is_some();
            Ok(match why {
                Some(why) => format!("filled {target}, {why}: a person could not"),
                None => format!("filled {target}{}", longer.unwrap_or_default()),
            })
        }
    }

    fn take_doubt(&mut self) -> bool {
        std::mem::take(&mut self.doubtful)
    }

    fn take_held(&mut self) -> Vec<String> {
        std::mem::take(&mut self.held)
    }

    fn take_refused(&mut self) -> Option<String> {
        let page = self.session.as_ref()?;
        page.transport().take_refused(&page.session_id)
    }

    fn press(&mut self, keys: &[String], on: Option<&str>) -> Result<String, PageError> {
        self.gate(Capability::Keyboard)?;
        self.heard(on)?;
        if let Some(on) = on {
            self.focus(on)?;
        }
        let page = self.here()?;
        if self.light() {
            self.types_on_light(keys)?;
        }
        for (at, chord) in (1_u64..).zip(keys) {
            let key = key_of(chord)?;
            let bits = modifier_bits(std::slice::from_ref(chord))?;
            self.focus_abroad()?;
            if self.driver.owned().is_some() && crate::interact::pastes(chord) {
                return Err(PageError::AttachRefused(format!(
                    "{chord} pastes what the person using the browser copied, which would reach \
                     the page and the run's records"
                )));
            }
            let mut down = json!({
                "type": "keyDown",
                "key": key.spelling,
                "modifiers": bits,
            });
            set_key_fields(&mut down, &key);
            let tabbed = self.light() && key.spelling == "Tab";
            if tabbed {
                self.evaluate_json(&format!(
                    "JSON.stringify({{v:!!(window.__webprobeTab=({}).activeElement)}})",
                    self.doc_expr()
                ))?;
            }
            // Control, Alt and Meta make a shortcut of a key: it types
            // nothing, as Shift alone still does.
            if let Some(text) = key.text.as_ref().filter(|_| bits & !SHIFT_BIT == 0) {
                down["text"] = json!(text);
            }
            let key_event = |first: bool, event: Json| {
                let answer = page
                    .call("Input.dispatchKeyEvent", event)
                    .map(drop)
                    .map_err(backend);
                crate::interact::sent(&page, first, answer)
            };
            let pressed = key_event(at == 1, down)?;
            let mut up = json!({
                "type": "keyUp",
                "key": key.spelling,
                "modifiers": bits,
            });
            set_key_fields(&mut up, &key);
            // A key the closed page never got was not pressed; one whose
            // press was taken was, however its release fared.
            let made = match pressed {
                Took::Gone => Some(at - 1),
                Took::Closed => Some(at),
                Took::Answered => (key_event(false, up)? != Took::Answered).then_some(at),
            };
            if let Some(made) = made {
                crate::interact::closed_at("key", made, keys.len() as u64)?;
                break;
            }
            if tabbed && self.tab_stuck()? {
                return Err(PageError::NoEffect(
                    "light's Tab cannot pass an element nobody can see: check the keyboard order \
                     on class full"
                        .to_owned(),
                ));
            }
        }
        Ok(format!("pressed {}", keys.join(" ")))
    }

    fn hover(&mut self, target: &str) -> Result<String, PageError> {
        self.gate(Capability::HoverElement)?;
        self.heard(Some(target))?;
        self.drawn(|page| page.hover_drawn(target))
    }

    fn focus(&mut self, target: &str) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        // A page may answer the focus by moving it on, so only a focus that
        // stayed where it was, elsewhere, says the element takes none.
        let focus = "const top=()=>{let a=P(e,'ownerDocument').activeElement;\
             while(a&&a.shadowRoot&&a.shadowRoot.activeElement)a=a.shadowRoot.activeElement;return a;};\
             const had=top();M(e,'focus');const now=top();\
             let up=now;while(up&&!M(e,'contains',up))up=up.getRootNode().host;\
             return JSON.stringify({kept:had===now&&!up?1:0});";
        let read = if self.is_custom(target)? {
            self.act_in_page(target, focus)?
        } else {
            self.act_checked(target, focus)?
        };
        if read.get("kept").and_then(Json::as_u64) == Some(1) {
            return Err(PageError::NoEffect(format!(
                "{target} took no focus: it is disabled, hidden or nothing a person can focus"
            )));
        }
        Ok(format!("focused {target}"))
    }

    fn blur(&mut self) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        self.evaluate_json(
            &"(function(){const a=(DOC).activeElement;\
              if(a&&a.blur)a.blur();return JSON.stringify({done:1});})()"
                .replacen("DOC", &self.doc_expr(), 1),
        )?;
        Ok("blurred the active element".to_owned())
    }

    fn check(&mut self, target: &str, uncheck: bool) -> Result<String, PageError> {
        self.gate(Capability::InputElement)?;
        self.heard(Some(target))?;
        let mut act: PageAct = Self::act_checked;
        let mut read = act(self, target, BOX_STATE)?;
        // No box the browser knows, and a custom element: whether that is
        // one, and checked, is its page's to say.
        if read.get("u").and_then(Json::as_bool) == Some(true) {
            act = Self::act_in_page;
            read = act(self, target, BOX_STATE)?;
        }
        // The desired state is `!uncheck`; only a box not in it is
        // clicked.
        if box_checked(target, &read)? != uncheck {
            return Ok(format!(
                "{target} already {}",
                if uncheck { "unchecked" } else { "checked" }
            ));
        }
        let over = if self.light() {
            self.click_node(target)?;
            String::new()
        } else {
            self.scroll_into_view(target)?;
            let (x, y) = self.center(target)?;
            let aside = act(self, target, BOX_ASIDE)?;
            if let Some(kind) = aside.get("o").and_then(Json::as_str) {
                return Err(PageError::NoEffect(format!(
                    "the middle of {target} is a {kind}, which would get the click: name the box itself"
                )));
            }
            // A box that changes all the same was checked: only a
            // failure says what got the click.
            let mut over = self.over(target)?;
            if matches!(over, Over::Shut(_)) {
                self.come(x, y)?;
                over = self.over(target)?;
            }
            let over = match over {
                Over::Around(said) => said,
                Over::Cover(why) => format!("; {why} there and got the click"),
                Over::Shut(why) => format!("; {why}"),
                Over::Clear => String::new(),
            };
            if over.is_empty() {
                self.arrive(target, x, y)?;
            }
            self.dispatch_click(x, y, Button::Left, 1, &[])?;
            over
        };
        box_took(target, &read, uncheck, &over, || {
            act(self, BOX_AFTER_ON, BOX_AFTER)
        })?;
        Ok(format!(
            "{} {target}",
            if uncheck { "unchecked" } else { "checked" }
        ))
    }

    fn tap(&mut self, target: &str, wait: Duration) -> Result<String, PageError> {
        self.gate(Capability::PointerCoordinate)?;
        self.heard(Some(target))?;
        self.drawn(|page| page.tap_drawn(target, wait))
    }

    fn scroll(&mut self, scroll: Scroll) -> Result<String, PageError> {
        if scroll.x.is_some() || scroll.y.is_some() {
            self.gate(Capability::ScrollCoordinate)?;
        } else {
            self.gate(Capability::Dom)?;
        }
        // A target with no offset and no end is scrolled into view, as
        // the engine backends do: the target is the thing to bring on
        // screen, not a scroller to move by nothing.
        if let Some(target) = &scroll.target
            && scroll.x.is_none()
            && scroll.y.is_none()
            && scroll.to.is_none()
        {
            self.scroll_into_view(target)?;
            self.next_frame()?;
            return Ok(format!("scrolled {target} into view"));
        }
        if let Some(target) = &scroll.target
            && (self.is_ax(target) || self.is_dom(target))
        {
            // The matched element scrolls itself; the floor's script
            // shape cannot name an element the selector never could.
            let (object, _) = self.single_object(target)?;
            let action = match (scroll.x, scroll.y, scroll.to) {
                (x, y, None) => {
                    format!("M(e,'scrollBy',{});", at_once(x, y))
                }
                (_, _, Some(to)) => match to {
                    ScrollTo::Top => {
                        "M(e,'scrollTo',{left:0,top:0,behavior:'instant'});".to_owned()
                    }
                    ScrollTo::Bottom => {
                        "M(e,'scrollTo',{left:0,top:P(e,'scrollHeight'),behavior:'instant'});"
                            .to_owned()
                    }
                },
            };
            self.object_body(
                &object,
                1,
                &format!("{action}return JSON.stringify({{done:1}});"),
            )?;
            self.next_frame()?;
            return Ok(format!("scrolled {target}"));
        }
        let (scope, on) = match &scroll.target {
            Some(target) => {
                // The scope falls back to the window when it names
                // nothing, so the match is proven before the script.
                self.single(target)?;
                (self.element_expr(target)?, format!(" {target}"))
            }
            None => ("null".to_owned(), String::new()),
        };
        let action = match (scroll.x, scroll.y, scroll.to) {
            (x, y, None) => {
                format!("S.scrollBy({});", at_once(x, y))
            }
            (_, _, Some(to)) => match to {
                ScrollTo::Top => "S.scrollTo({left:0,top:0,behavior:'instant'});".to_owned(),
                ScrollTo::Bottom => {
                    "S.scrollTo({left:0,top:(S===window?document.scrollingElement||document.documentElement:S).scrollHeight,behavior:'instant'});".to_owned()
                },
            },
        };
        let script = format!(
            "(function(){{const S={scope}||window;{action}\
             return JSON.stringify({{done:1}});}})()"
        );
        // Without a target it is the page's window that scrolls.
        match &scroll.target {
            Some(_) => self.evaluate_json(&script)?,
            None => self.on_page(|page| page.evaluate_json(&script))?,
        };
        self.next_frame()?;
        Ok(format!("scrolled{on}"))
    }

    fn select(
        &mut self,
        target: &str,
        option: &str,
        by: SelectBy,
        wait: Duration,
    ) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        let kept = kept_for(wait, || {
            let at = self.act_checked(target, CLICKED).unwrap_or_default();
            unsettable(target, &at, None)
        });
        const VALUE: &str = "o.value===WANT";
        const LABEL: &str = r#"o.textContent.replace(/\s+/g," ").trim()===WANT"#;
        let (matcher, other, otherwise) = match by {
            SelectBy::Value => (VALUE, LABEL, "label"),
            SelectBy::Label => (LABEL, VALUE, "value"),
        };
        let body = format!(
            "{NO_SELECT}let kept;for(const o of e.options){{if({matcher}){{\
             if(off(o)){{kept=off(o);continue;}}e.selectedIndex=o.index;\
             e.dispatchEvent(new Event('input',{{bubbles:true}}));\
             e.dispatchEvent(new Event('change',{{bubbles:true}}));\
             return JSON.stringify({{v:o.value}});}}}}\
             if(kept)return JSON.stringify({{p:kept}});\
             return JSON.stringify({{o:[...e.options].some(o=>{other})}});"
        );
        // Nothing is set in what a person could not use.
        let body = match &kept {
            Some(_) => format!("{NO_SELECT}return JSON.stringify({{v:1}});"),
            None => body.replace("WANT", &quote(option)?),
        };
        let read = self.act_checked(target, &body)?;
        selectable(target, &read)?;
        if let Some(why) = kept {
            return Err(not_set(&why));
        }
        if let Some(other) = read.get("o") {
            let hint = match other.as_bool() {
                Some(true) => format!("; one has that {otherwise}: by={otherwise}"),
                _ => String::new(),
            };
            return Err(PageError::LocatorZero(format!(
                "an option {option:?} of {target}{hint}"
            )));
        }
        selected(target, &read, option)
    }

    fn upload(&mut self, target: &str, files: &[std::path::PathBuf]) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        let read = self.act_eval(
            target,
            "return JSON.stringify({f:P(e,'type')==='file'&&P(e,'localName')==='input'?1:0,\
             v:P(e,'multiple')===true?1:0,w:P(e,'webkitdirectory')===true?1:0,\
             d:M(e,'matches',':disabled')?1:0});",
        )?;
        self.resolved(target, &read)?;
        let is = |key: &str| read.get(key).and_then(Json::as_u64) == Some(1);
        if !is("f") {
            return Err(PageError::NoEffect(format!("{target} is no file field")));
        }
        if files.len() > 1 && !is("v") {
            return Err(PageError::NoEffect(format!(
                "{target} takes one file, having no `multiple`, and the step gives {}",
                files.len()
            )));
        }
        if is("w") && !self.light() {
            return Err(PageError::NoEffect(format!(
                "{target} asks for a folder, and an `upload` gives files, which leave it empty"
            )));
        }
        // Read last: a read of the page's tree puts new ids on its nodes.
        let node = self.node_id(target)?;
        let paths: Vec<String> = files
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        self.here()?
            .call(
                "DOM.setFileInputFiles",
                json!({ "files": paths, "nodeId": node }),
            )
            .map_err(backend)?;
        self.doubtful = is("d");
        let off = if is("d") {
            "; it is disabled, and a person could not"
        } else {
            ""
        };
        Ok(format!("uploaded {} file(s) to {target}{off}", files.len()))
    }

    fn mouse_path(&mut self, target: &str, steps: u64) -> Result<String, PageError> {
        self.gate(Capability::PointerCoordinate)?;
        self.scroll_into_view(target)?;
        let (x, y) = self.center(target)?;
        let steps = steps.max(1);
        let (from_x, from_y) = self.pointer;
        for at in 1..=steps {
            let share = at as f64 / steps as f64;
            self.mouse(
                from_x + (x - from_x) * share,
                from_y + (y - from_y) * share,
                json!({ "type": "mouseMoved", "x": from_x + (x - from_x) * share, "y": from_y + (y - from_y) * share }),
            )?;
        }
        self.arrive(target, x, y)?;
        self.next_frame()?;
        Ok(format!(
            "moved to {target} at {x:.0},{y:.0} over {steps} step(s)"
        ))
    }

    fn wheel(&mut self, target: &str, dx: i64, dy: i64) -> Result<String, PageError> {
        self.gate(Capability::PointerCoordinate)?;
        self.scroll_into_view(target)?;
        let (x, y) = self.center(target)?;
        self.arrive(target, x, y)?;
        self.mouse(
            x,
            y,
            json!({
                "type": "mouseWheel",
                "x": x,
                "y": y,
                "deltaX": dx,
                "deltaY": dy,
            }),
        )?;
        self.next_frame()?;
        Ok(format!("wheeled {target} by {dx},{dy}"))
    }

    fn mutate(&mut self, targets: &[String], hide: bool) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        let action = if hide {
            "const s=P(e,'style');for(const [k,v] of [['transition','none'],\
                         ['visibility','hidden'],['opacity','0']])s.setProperty(k,v,'important');return JSON.stringify({done:1});"
        } else {
            "M(e,'remove');return JSON.stringify({done:1});"
        };
        for target in targets {
            self.act_checked(target, action)?;
        }
        Ok(format!(
            "{} {} element(s)",
            if hide { "hid" } else { "removed" },
            targets.len()
        ))
    }

    fn set_attr(&mut self, target: &str, name: &str, value: &str) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        let action = "e.setAttribute(NAME,VALUE);return JSON.stringify({done:1});";
        self.act_checked(
            target,
            &action
                .replace("NAME", &quote(name)?)
                .replace("VALUE", &quote(value)?),
        )?;
        Ok(format!("{name}={value} on {target}"))
    }

    fn remove_attr(&mut self, target: &str, name: &str) -> Result<String, PageError> {
        self.gate(Capability::Dom)?;
        let action = "M(e,'removeAttribute',NAME);return JSON.stringify({done:1});";
        self.act_checked(target, &action.replace("NAME", &quote(name)?))?;
        Ok(format!("{name} off {target}"))
    }

    fn focused(
        &mut self,
        target: Option<&str>,
        within: Option<&str>,
        none: bool,
    ) -> Result<bool, PageError> {
        self.gate(Capability::Dom)?;
        let held = match (target, within) {
            (Some(target), _) => self.focus_held_over(
                target,
                "return JSON.stringify({v:Focus(P(e,'ownerDocument')).includes(e)});",
            )?,
            (None, Some(within)) => self.focus_held_over(
                within,
                "return JSON.stringify({v:Focus(P(e,'ownerDocument')).some(a=>M(e,'contains',a))});",
            )?,
            (None, None) => self
                .evaluate_json(&format!(
                    "(function(){{const D={};return JSON.stringify({{v:D.activeElement!==D.body}});}})()",
                    self.doc_expr()
                ))?
                .get("v")
                .and_then(Json::as_bool)
                .unwrap_or(false),
        };
        Ok(if none { !held } else { held })
    }

    fn focus_name(&mut self) -> String {
        let name = "(function(){const D=DOC;let h=D.activeElement;\
             while(h&&h.shadowRoot&&h.shadowRoot.activeElement)h=h.shadowRoot.activeElement;\
             if(!h||h===D.body)return JSON.stringify({v:'no focus'});\
             return JSON.stringify({v:'the focus on '+h.localName+(h.id?'#'+h.id:h.classList.length?'.'+h.classList[0]:'')});})()";
        let read = self
            .evaluate_json(&name.replacen("DOC", &self.doc_expr(), 1))
            .ok();
        let said = read.as_ref().and_then(|read| read.get("v")?.as_str());
        said.unwrap_or("the focus elsewhere").to_owned()
    }

    fn enter_frame(&mut self, target: &str, timeout: Duration) -> Result<(), PageError> {
        self.enter(target, timeout)
    }

    fn await_arrival(&mut self, timeout: Duration) -> Result<(), PageError> {
        // A frame's own link is not waited for, but half of the document
        // it brings must not answer either.
        if !self.frames.is_empty() {
            let parsed = format!("String(({}).readyState!=='loading')", self.doc_expr());
            self.until_told(&parsed, timeout, "the arrival of the frame's document")?;
        }
        if !self.arriving {
            return Ok(());
        }
        let parsed = "String(document.readyState!=='loading')".to_owned();
        self.on_page(|page| {
            page.until_told(
                &parsed,
                timeout,
                "the arrival of the page the last action opened",
            )
        })?;
        self.arriving = false;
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
        self.wait_state(target, state, timeout)
    }

    fn wait_network_idle(
        &mut self,
        quiet_ms: u64,
        max_inflight: u64,
        timeout: Duration,
    ) -> Result<u64, PageError> {
        self.wait_network_idle(quiet_ms, max_inflight, timeout)
    }

    fn wait_animations(
        &mut self,
        within: Option<&str>,
        timeout: Duration,
    ) -> Result<u64, PageError> {
        self.wait_animations(within, timeout)
    }

    fn wait_fonts(&mut self, timeout: Duration) -> Result<u64, PageError> {
        self.wait_fonts(timeout)
    }

    fn drain_guard_events(&mut self) -> Vec<crate::waits::GuardEvent> {
        self.drain_guards()
    }

    fn take_request_urls(&mut self) -> Result<Vec<String>, PageError> {
        self.take_request_urls()
    }

    fn arm_har(&mut self) -> Result<(), PageError> {
        self.gate(Capability::NetworkEvents)?;
        let counts_headers = !self.light();
        let transport = self.driver.transport();
        self.har = Some(crate::har::HarWatch::new(
            transport.subscribe("Network.requestWillBeSent"),
            transport.subscribe("Network.responseReceived"),
            transport.subscribe("Network.loadingFinished"),
            transport.subscribe("Network.loadingFailed"),
            counts_headers,
        ));
        Ok(())
    }

    fn take_har(&mut self) -> Result<String, PageError> {
        match self.har.as_mut() {
            Some(har) => Ok(har.document()),
            None => Err(PageError::CapabilityRefused(
                Capability::NetworkEvents.spelling(),
            )),
        }
    }

    fn read_cookies(
        &mut self,
        name: Option<&str>,
        url: Option<&str>,
    ) -> Result<Vec<crate::context::CookieRecord>, PageError> {
        self.read_cookies_impl(name, url)
    }

    fn page_urls(&mut self) -> Result<Vec<String>, PageError> {
        self.page_urls_impl()
    }

    fn write_cookie(&mut self, cookie: &crate::context::CookieWrite) -> Result<(), PageError> {
        self.write_cookie_impl(cookie)
    }

    fn clear_cookies(&mut self, name: Option<&str>) -> Result<(), PageError> {
        self.clear_cookies_impl(name)
    }

    fn profile_jar(&mut self) -> Result<Vec<crate::context::CookieRecord>, PageError> {
        self.profile_jar_impl()
    }

    fn read_storage(
        &mut self,
        area: webprobe_kdl::types::StorageArea,
    ) -> Result<Vec<(String, String)>, PageError> {
        self.read_storage_impl(area)
    }

    fn read_console(&mut self) -> Result<Vec<(String, String)>, PageError> {
        self.gate(Capability::ConsoleEvents)?;
        self.drain_console();
        Ok(self.console_lines.clone())
    }

    fn set_extra_headers(&mut self, headers: &[(String, String)]) -> Result<(), PageError> {
        self.set_extra_headers_impl(headers)
    }

    fn add_route(&mut self, rule: crate::context::RouteRule) -> Result<(), PageError> {
        self.add_route_impl(rule)
    }

    fn set_viewport(
        &mut self,
        width: u64,
        height: u64,
        dpr: Option<String>,
    ) -> Result<(), PageError> {
        self.set_viewport_impl(width, height, dpr)
    }

    fn emulate(
        &mut self,
        color_scheme: Option<&str>,
        reduced_motion: Option<&str>,
        media: Option<&str>,
        touch: Option<bool>,
        javascript: Option<bool>,
        locale: Option<&str>,
        timezone: Option<&str>,
        text_zoom: Option<u64>,
    ) -> Result<String, PageError> {
        self.emulate_impl(
            color_scheme,
            reduced_motion,
            media,
            touch,
            javascript,
            locale,
            timezone,
            text_zoom,
            false,
        )
    }

    fn arm_response(&mut self) -> Result<(), PageError> {
        self.arm_response_impl()
    }

    fn take_response(
        &mut self,
        pattern: &str,
        method: Option<&str>,
        timeout: Duration,
    ) -> Result<crate::context::ResponseRecord, PageError> {
        self.take_response_impl(pattern, method, timeout)
    }

    fn arm_requests(&mut self) -> Result<(), PageError> {
        self.arm_requests_impl()
    }

    fn watch_requests(
        &mut self,
        pattern: &str,
        method: Option<&str>,
        kind: Option<&str>,
        window: Duration,
    ) -> Result<Option<crate::context::RequestRecord>, PageError> {
        self.watch_requests_impl(pattern, method, kind, window)
    }

    fn arm_download(&mut self, dir: std::path::PathBuf) -> Result<(), PageError> {
        self.arm_download_impl(dir)
    }

    fn keep_files(&mut self, dir: std::path::PathBuf) {
        self.keep_files_impl(dir);
    }

    fn limit_step(&mut self, bound: Option<Duration>, written: bool) {
        self.limited = written;
        self.driver.transport().limit(bound, written);
    }

    fn disarm(&mut self, armed: Armed) {
        match armed {
            Armed::Response => self.responses = None,
            Armed::Requests => self.end_request_watch(),
            Armed::Download => self.leave_download(),
        }
    }

    fn unheard(&self) -> crate::context::Unheard {
        self.unheard
    }

    fn hear_external(&mut self) {
        self.hear_external_impl();
    }

    fn hear_requests(&mut self) {
        self.hear_requests_impl();
    }

    fn settle_files(&mut self) -> (Vec<crate::files::SavedFile>, Option<PageError>) {
        self.settle_files_impl()
    }

    fn take_download(
        &mut self,
        timeout: Duration,
        firm: bool,
    ) -> Result<std::path::PathBuf, PageError> {
        self.take_download_impl(timeout, firm)
    }

    fn arm_popup(&mut self) -> Result<(), PageError> {
        self.arm_popup_impl()
    }

    fn bind_popup(&mut self, name: &str, timeout: Duration) -> Result<String, PageError> {
        self.bind_popup_impl(name, timeout)
    }

    fn resume_opener(&mut self) -> Result<(), PageError> {
        self.resume_opener_impl()
    }

    fn close_popup(&mut self) -> Result<(), PageError> {
        self.close_popup_impl()
    }
}

/// The error of a navigation `guard` refused to `origin`.
fn refused_by(guard: &crate::hostguard::HostGuard, origin: String) -> PageError {
    if guard.keeps_hosts() {
        return PageError::HostRefused(origin);
    }
    PageError::AttachRefused(format!(
        "the page was sent on to {origin}, the attached browser's debugging port, which closes \
         and lists its tabs; no page of the run goes there"
    ))
}

/// A call deadline inside a step's own bound is the step timing out.
pub(crate) fn deadline(error: Error, what: &str, timeout: Duration) -> PageError {
    match error {
        Error::CallDeadline(_) => PageError::TimedOut(what.to_owned(), timeout.as_millis() as u64),
        other => PageError::Backend(other),
    }
}

/// The event that says a page has come to `state`.
fn reached_by(state: LoadState) -> &'static str {
    match state {
        LoadState::Load => "Page.loadEventFired",
        LoadState::Domcontentloaded => "Page.domContentEventFired",
        LoadState::Commit => "Page.frameNavigated",
    }
}

/// Await one load event, naming the state it waited for.
pub(crate) fn await_load(
    transport: &crate::transport::Transport,
    loads: &std::sync::mpsc::Receiver<crate::transport::Event>,
    timeout: Duration,
    what: &str,
) -> Result<(), PageError> {
    transport
        .next(loads, timeout)
        .map(|_| ())
        .map_err(|_| PageError::TimedOut(what.to_owned(), timeout.as_millis() as u64))
}
