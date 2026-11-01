//! The page surface of the driver: one trait the interpreter runs
//! steps over, and its CDP implementation on one attached target. The
//! locator floor is `css=` and `testid=`; other kinds refuse by name
//! instead of resolving something weaker.

use std::time::Duration;

use serde_json::{Value as Json, json};
use webprobe_kdl::types::{FieldKind, LoadState};
use webprobe_plan::{ElementKind, History, Locator, parse_locator};

use crate::Error;
use crate::launch::Driver;
use crate::session::Session;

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
    #[error("the element that {0:?} matched has no attribute {1:?}")]
    AttrAbsent(String, String),
    #[error("the {0:?} field of one item of {1:?} matched nothing")]
    FieldAbsent(String, String),
    #[error("the element that {0:?} matched has no value")]
    ValueAbsent(String),
    #[error("the navigation failed: {0}")]
    NavigationFailed(String),
    #[error("{0} did not happen within {1} ms")]
    TimedOut(String, u64),
    #[error("the {0} locator kind is outside the css=/testid= floor")]
    LocatorUnsupported(String),
    #[error("the {0} wait form has no verified event yet")]
    WaitUnsupported(String),
    #[error(transparent)]
    Backend(#[from] Error),
}

/// One `field` of a list read, as the driver extracts it.
#[derive(Clone, Debug)]
pub struct ListField {
    pub name: String,
    pub kind: FieldKind,
    pub of: Option<String>,
    pub attr_name: Option<String>,
}

/// The page operations the interpreter's steps need. One trait, one
/// attached target behind it; implementations never degrade a refusal.
pub trait BrowserDriver {
    /// Attach the page's target. Called before the page's first
    /// browser-touching step, so a page whose steps never reach a
    /// driver call never attaches.
    fn open_page(&mut self) -> Result<(), PageError>;
    /// Close the page's target; a page block ends here.
    fn close_page(&mut self) -> Result<(), PageError>;

    fn goto(&mut self, url: &str, until: LoadState, timeout: Duration) -> Result<(), PageError>;
    fn history(
        &mut self,
        which: History,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), PageError>;
    fn wait_load(&mut self, state: LoadState, timeout: Duration) -> Result<(), PageError>;
    fn page_url(&mut self) -> Result<String, PageError>;
    fn page_title(&mut self) -> Result<String, PageError>;
    fn count(&mut self, locator: &str) -> Result<u64, PageError>;
    fn read_element(&mut self, locator: &str, kind: ElementKind) -> Result<String, PageError>;
    fn read_attr(&mut self, locator: &str, name: &str) -> Result<String, PageError>;
    /// One row of field values per matched element, fields in the order
    /// given; `None` in a cell is an absent field the caller names.
    fn read_list(
        &mut self,
        locator: &str,
        fields: &[ListField],
        limit: Option<u64>,
    ) -> Result<Vec<Vec<Option<String>>>, PageError>;
}

/// The CDP page: one target attached per page block, `about:blank`
/// until a navigation names somewhere else.
pub struct CdpPage {
    driver: Driver,
    session: Option<Session>,
}

impl CdpPage {
    pub fn new(driver: Driver) -> Self {
        Self {
            driver,
            session: None,
        }
    }

    /// Hand the browser back for the whole-scope teardown.
    pub fn into_driver(mut self) -> Driver {
        self.session = None;
        self.driver
    }

    fn page(&mut self) -> Result<&Session, PageError> {
        self.session
            .as_ref()
            .ok_or_else(|| PageError::Backend(Error::Protocol("the page was never opened".into())))
    }

    /// One evaluate whose expression returns a JSON string; decoded.
    fn read_json(&mut self, script: &str) -> Result<Json, PageError> {
        let answer = self.page()?.evaluate(script)?;
        let text = answer.as_str().ok_or_else(|| {
            PageError::Backend(Error::Protocol("the page read answered no string".into()))
        })?;
        serde_json::from_str(text)
            .map_err(|error| PageError::Backend(Error::Protocol(format!("the page read: {error}"))))
    }

    fn text(&mut self, script: &str) -> Result<String, PageError> {
        let answer = self.page()?.evaluate(script)?;
        answer.as_str().map(str::to_owned).ok_or_else(|| {
            PageError::Backend(Error::Protocol("the page read answered no string".into()))
        })
    }
}

impl BrowserDriver for CdpPage {
    fn open_page(&mut self) -> Result<(), PageError> {
        if self.session.is_none() {
            self.session = Some(self.driver.attach("about:blank")?);
        }
        Ok(())
    }

    fn close_page(&mut self) -> Result<(), PageError> {
        if let Some(session) = self.session.take() {
            self.driver.close_target(&session)?;
        }
        Ok(())
    }

    fn goto(&mut self, url: &str, until: LoadState, timeout: Duration) -> Result<(), PageError> {
        let page = self.page()?.clone();
        let loads = page.subscribe("Page.loadEventFired");
        // The step's own deadline governs the navigation: a browser
        // that answers nothing past it is a timed-out step, not a
        // crashed backend.
        let answered = page
            .call_within("Page.navigate", json!({ "url": url }), timeout)
            .map_err(|error| deadline(error, "the navigation", timeout))?;
        if let Some(reason) = answered.get("errorText").and_then(Json::as_str) {
            if !reason.is_empty() {
                return Err(PageError::NavigationFailed(reason.to_owned()));
            }
        }
        await_load(&loads, until, timeout, url)
    }

    fn history(
        &mut self,
        which: History,
        until: LoadState,
        timeout: Duration,
    ) -> Result<(), PageError> {
        let page = self.page()?.clone();
        let loads = page.subscribe("Page.loadEventFired");
        match which {
            History::Reload => {
                page.call("Page.reload", json!({}))?;
            }
            History::Back | History::Forward => {
                let history = page.call("Page.getNavigationHistory", json!({}))?;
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
                page.call("Page.navigateToHistoryEntry", json!({ "entryId": id }))?;
            }
        }
        await_load(&loads, until, timeout, "the history navigation")
    }

    fn wait_load(&mut self, state: LoadState, timeout: Duration) -> Result<(), PageError> {
        let ready = self.text("document.readyState")?;
        let done = match state {
            LoadState::Load => ready == "complete",
            LoadState::Domcontentloaded => ready != "loading",
            _ => return Err(PageError::WaitUnsupported("wait-until=commit".to_owned())),
        };
        if done {
            return Ok(());
        }
        let page = self.page()?.clone();
        let loads = match state {
            LoadState::Load => page.subscribe("Page.loadEventFired"),
            LoadState::Domcontentloaded => page.subscribe("Page.domContentEventFired"),
            _ => return Err(PageError::WaitUnsupported("wait-until=commit".to_owned())),
        };
        await_load(&loads, state, timeout, "the load")
    }

    fn page_url(&mut self) -> Result<String, PageError> {
        self.text("location.href")
    }

    fn page_title(&mut self) -> Result<String, PageError> {
        self.text("document.title")
    }

    fn count(&mut self, locator: &str) -> Result<u64, PageError> {
        let (selector, _) = selector(locator)?;
        let script = format!(
            "(function(){{const l=document.querySelectorAll({selector});\
             return JSON.stringify({{n:l.length}});}})()"
        );
        let counted = self.read_json(&script)?;
        counted.get("n").and_then(Json::as_u64).ok_or_else(|| {
            PageError::Backend(Error::Protocol("the count answered no number".into()))
        })
    }

    fn read_element(&mut self, locator: &str, kind: ElementKind) -> Result<String, PageError> {
        let (selector, ordinal) = selector(locator)?;
        let at = ordinal.unwrap_or(1);
        let read = match kind {
            ElementKind::Text => {
                "(function(e){const t=e.textContent;return t===null?null:t.replace(/\\s+/g,\" \").trim();})"
            }
            ElementKind::Html => "(function(e){return e.innerHTML;})",
            ElementKind::Value => "(function(e){return e.value===undefined?null:String(e.value);})",
        };
        let script = format!(
            "(function(){{const l=document.querySelectorAll({selector});const n=l.length;\
             if(n===0)return JSON.stringify({{z:1,n:n}});\
             if({ordinal_is_none}&&n>1)return JSON.stringify({{a:1,n:n}});\
             if(n<{at})return JSON.stringify({{z:1,n:n}});\
             const v=({read})(l[{index}]);\
             return JSON.stringify(v===null?{{v:null,n:n}}:{{v:v,n:n}});}})()",
            ordinal_is_none = if ordinal.is_none() { "true" } else { "false" },
            index = at - 1,
        );
        let read = self.read_json(&script)?;
        if read.get("z").is_some() {
            return Err(PageError::LocatorZero(locator.to_owned()));
        }
        if read.get("a").is_some() {
            return Err(PageError::LocatorAmbiguous(
                locator.to_owned(),
                count_from(&read),
            ));
        }
        match read.get("v") {
            Some(Json::String(value)) => Ok(value.clone()),
            Some(Json::Null) | None => Err(PageError::ValueAbsent(locator.to_owned())),
            Some(other) => Ok(other.to_string()),
        }
    }

    fn read_attr(&mut self, locator: &str, name: &str) -> Result<String, PageError> {
        let (selector, ordinal) = selector(locator)?;
        let at = ordinal.unwrap_or(1);
        let script = format!(
            "(function(){{const l=document.querySelectorAll({selector});const n=l.length;\
             if(n===0)return JSON.stringify({{z:1,n:n}});\
             if({ordinal_is_none}&&n>1)return JSON.stringify({{a:1,n:n}});\
             if(n<{at})return JSON.stringify({{z:1,n:n}});\
             const v=l[{index}].getAttribute({attribute});\
             return JSON.stringify(v===null?{{v:null,n:n}}:{{v:v,n:n}});}})()",
            ordinal_is_none = if ordinal.is_none() { "true" } else { "false" },
            index = at - 1,
            attribute = serde_json::to_string(name).map_err(|error| {
                PageError::Backend(Error::Protocol(format!("the attribute name: {error}")))
            })?,
        );
        let read = self.read_json(&script)?;
        if read.get("z").is_some() {
            return Err(PageError::LocatorZero(locator.to_owned()));
        }
        if read.get("a").is_some() {
            return Err(PageError::LocatorAmbiguous(
                locator.to_owned(),
                count_from(&read),
            ));
        }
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
        let (root, _) = selector(locator)?;
        let mut cells = String::new();
        for field in fields {
            let scope = match &field.of {
                Some(of) => {
                    let (inner, _) = selector(of)?;
                    format!("e=>e.querySelector({inner})")
                }
                None => "e=>e".to_owned(),
            };
            let extract = match field.kind {
                FieldKind::Text => {
                    "(function(e){const t=e.textContent;return t===null?null:t.replace(/\\s+/g,\" \").trim();})".to_owned()
                }
                FieldKind::Html => "(function(e){return e.innerHTML;})".to_owned(),
                FieldKind::Value => {
                    "(function(e){return e.value===undefined?null:String(e.value);})".to_owned()
                }
                FieldKind::Attr => {
                    let name = serde_json::to_string(
                        field.attr_name.as_deref().unwrap_or_default(),
                    )
                    .map_err(|error| {
                        PageError::Backend(Error::Protocol(format!("the attribute name: {error}")))
                    })?;
                    format!("(function(e){{return e.getAttribute({name});}})")
                }
                FieldKind::Style => {
                    return Err(PageError::Backend(Error::Protocol(
                        "a style list field reached the driver".into(),
                    )))
                }
            };
            cells.push_str(&format!(
                "row.push((function(e){{const s=({scope})(e);\
                 return s===null?null:({extract})(s);}})(item));"
            ));
        }
        let limit = limit.map_or_else(|| "Infinity".to_owned(), |limit| limit.to_string());
        let script = format!(
            "(function(){{const l=document.querySelectorAll({root});const out=[];\
             const n=Math.min(l.length,{limit});\
             for(let i=0;i<n;i++){{const item=l[i];const row=[];{cells}out.push(row);}}\
             return JSON.stringify(out);}})()"
        );
        let read = self.read_json(&script)?;
        let Some(rows) = read.as_array() else {
            return Err(PageError::Backend(Error::Protocol(
                "the list read answered no rows".into(),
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
                                Json::Number(number) => Some(number.to_string()),
                                Json::Bool(flag) => Some(flag.to_string()),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .collect())
    }
}

/// The CSS selector and ordinal a floor locator names.
fn selector(locator: &str) -> Result<(String, Option<u64>), PageError> {
    let kind = locator.split('=').next().unwrap_or_default();
    match parse_locator(locator) {
        Ok(Locator::Css { selector, ordinal }) => {
            let selector = serde_json::to_string(&selector).map_err(|error| {
                PageError::Backend(Error::Protocol(format!("the selector: {error}")))
            })?;
            Ok((selector, ordinal))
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
            let selector = serde_json::to_string(&raw).map_err(|error| {
                PageError::Backend(Error::Protocol(format!("the test id: {error}")))
            })?;
            Ok((selector, ordinal))
        }
        Ok(_) => Err(PageError::LocatorUnsupported(kind.to_owned())),
        Err(_) => Err(PageError::LocatorUnsupported(kind.to_owned())),
    }
}

/// A call deadline inside a step's own bound is the step timing out.
fn deadline(error: Error, what: &str, timeout: Duration) -> PageError {
    match error {
        Error::CallDeadline(_) => PageError::TimedOut(what.to_owned(), timeout.as_millis() as u64),
        other => PageError::Backend(other),
    }
}

/// Await one load event, naming the state it waited for.
fn await_load(
    loads: &std::sync::mpsc::Receiver<crate::transport::Event>,
    state: LoadState,
    timeout: Duration,
    what: &str,
) -> Result<(), PageError> {
    match state {
        LoadState::Load => {}
        LoadState::Domcontentloaded | LoadState::Commit => {
            return Err(PageError::WaitUnsupported(format!(
                "wait-until={}",
                match state {
                    LoadState::Domcontentloaded => "domcontentloaded",
                    _ => "commit",
                }
            )));
        }
    }
    loads
        .recv_timeout(timeout)
        .map(|_| ())
        .map_err(|_| PageError::TimedOut(what.to_owned(), timeout.as_millis() as u64))
}

fn count_from(read: &Json) -> usize {
    read.get("n").and_then(Json::as_u64).unwrap_or_default() as usize
}
