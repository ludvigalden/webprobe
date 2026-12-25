//! The DOM-kinded locators: `text=`/`text~=` over the document's
//! whitespace-normalised textContent — one definition with the `text`
//! read — and the `focused` kinds over `document.activeElement` with
//! containment, never a window read.

use serde_json::{Value as Json, json};
use webprobe_plan::{Locator, Match};

use crate::Error;
use crate::ax::{kind_of, name_matches};
use crate::page::{CdpPage, PageError, picked_of};

/// A parsed `text=` or `focused` target. A `focused within` keeps its
/// inner locator's own spelling; the recursion resolves it.
#[derive(Clone, Debug)]
enum DomLocator {
    Text { text: Match, ordinal: Option<u64> },
    Focused,
    FocusedWithin { inner: String },
}

impl CdpPage {
    /// Whether the target is a `text=` or `focused` locator. A
    /// malformed or other kind answers false: the floor raises those
    /// by name.
    pub(crate) fn is_dom(&self, target: &str) -> bool {
        matches!(
            webprobe_plan::parse_locator(target),
            Ok(Locator::Text { .. } | Locator::Focused | Locator::FocusedWithin(_))
        )
    }

    fn dom_of(&self, target: &str) -> Result<DomLocator, PageError> {
        match webprobe_plan::parse_locator(target) {
            Ok(Locator::Text { text, ordinal }) => Ok(DomLocator::Text { text, ordinal }),
            Ok(Locator::Focused) => Ok(DomLocator::Focused),
            Ok(Locator::FocusedWithin(_)) => Ok(DomLocator::FocusedWithin {
                inner: target
                    .strip_prefix("focused within ")
                    .unwrap_or_default()
                    .to_owned(),
            }),
            Ok(other) => Err(PageError::LocatorUnsupported(kind_of(&other).to_owned())),
            Err(_) => Err(PageError::LocatorUnparseable(target.to_owned())),
        }
    }

    /// The document's every element's normalised text, in document
    /// order — the one list every `text=` match is an index of. Script
    /// and style bodies never answer: the read definition's own
    /// exclusion, so a locator cannot land on code. Nor does the head:
    /// a title spelled as the heading is no second place on the page.
    fn text_inventory(&mut self) -> Result<Vec<Option<String>>, PageError> {
        // One walk of the document, each element's text a stretch of the
        // whole: a deep page is read once, not once an element.
        let script = format!(
            "(function(){{const D={doc},N=Node.prototype,E=Element.prototype,V=Document.prototype,G=Reflect.get;\
             const root=G(V,'documentElement',D),head=G(V,'head',D),out=[],open=[];\
             let t='',mute=false,skip=false,n=root;\
             const shut=()=>{{const [i,from,m,k]=open.pop();\
             if(!skip)out[i]=[from,t.length];mute=m;skip=k;}};\
             while(n){{const y=G(N,'nodeType',n);let d=null;\
             if(y===3){{if(!mute)t+=n.data;}}\
             else if(y===1){{const g=G(E,'tagName',n).toUpperCase(),code=g==='SCRIPT'||g==='STYLE';\
             open.push([out.length,t.length,mute,skip]);out.push(null);\
             if(code)mute=true;if(code||n===head)skip=true;\
             d=G(N,'firstChild',n);if(!d)shut();}}\
             while(!d&&n){{if(n===root){{n=null;break;}}\
             d=G(N,'nextSibling',n);if(!d){{n=G(N,'parentNode',n);shut();}}}}\
             n=d;}}\
             return JSON.stringify(out.map(x=>x&&t.slice(x[0],x[1]).replace(/\\s+/g,\" \").trim()));}})()",
            doc = self.doc_expr(),
        );
        let texts = self.read_json(&script)?;
        texts
            .as_array()
            .map(|all| {
                all.iter()
                    .map(|text| text.as_str().map(str::to_owned))
                    .collect()
            })
            .ok_or_else(|| {
                PageError::Backend(Error::Protocol(
                    "the text inventory answered no list".into(),
                ))
            })
    }

    /// The indices whose text answers the matcher, in document order.
    /// An element matches on its own subtree's text, so an ancestor
    /// of a matching leaf matches too — the ambiguity the ordinal
    /// resolves, never a silent pick.
    fn text_indices(&mut self, want: &Match) -> Result<Vec<usize>, PageError> {
        let mut matched = Vec::new();
        for (at, text) in self.text_inventory()?.into_iter().enumerate() {
            if let Some(text) = text
                && name_matches(want, &text)?
            {
                matched.push(at);
            }
        }
        Ok(matched)
    }

    /// The JS expression naming the element at one index of the
    /// document's element list.
    fn element_at(&self, index: usize) -> String {
        format!(
            "(function(){{return {doc}.querySelectorAll('*')[{index}];}})()",
            doc = self.doc_expr()
        )
    }

    /// The JS expression naming the document's active element, or null
    /// when nothing holds focus: a read of the document, never of the
    /// window, so an `in-frame` block answers its own frame's focus.
    fn active_expr(&self) -> String {
        format!(
            "(function(){{const D={doc};let a=D.activeElement;\
             while(a&&a.shadowRoot&&a.shadowRoot.activeElement)a=a.shadowRoot.activeElement;\
             return (a&&a!==D.body)?a:null;}})()",
            doc = self.doc_expr()
        )
    }

    /// The objectId one element expression names, or none when it
    /// answered null — no element there.
    pub(crate) fn object_of(&mut self, expression: &str) -> Result<Option<String>, PageError> {
        let page = self.session()?;
        let out = page
            .evaluate_in_world(
                json!({ "expression": expression, "returnByValue": false }),
                page.patience(),
            )
            .map_err(PageError::Backend)?;
        thrown(&out, "the element expression", page.transport())?;
        Ok(out
            .pointer("/result/objectId")
            .and_then(Json::as_str)
            .map(str::to_owned))
    }

    /// The active element of one container's subtree, as its object:
    /// `focused within` is containment of the resolved container,
    /// never a scope the container's own resolution would lose.
    fn contained_active(&mut self, container: &str) -> Result<Option<String>, PageError> {
        let doc = self.doc_expr();
        let out = self
            .session()?
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "functionDeclaration": format!(
                        "function(){{let a={doc}.activeElement,held=false;\
                         while(a){{held=held||Node.prototype.contains.call(this,a);\
                         const r=a.shadowRoot;if(!r||!r.activeElement)break;a=r.activeElement;}}\
                         return held?a:null;}}"
                    ),
                    "objectId": container,
                    "arguments": [],
                    "returnByValue": false,
                }),
            )
            .map_err(PageError::Backend)?;
        thrown(&out, "the containment read", self.session()?.transport())?;
        Ok(out
            .pointer("/result/objectId")
            .and_then(Json::as_str)
            .map(str::to_owned))
    }

    /// The one match of a dom-kinded target under the decision-6
    /// verdicts: zero and several name themselves, an ordinal out of
    /// range names the true count.
    pub(crate) fn dom_single_object(&mut self, target: &str) -> Result<(String, u64), PageError> {
        match self.dom_of(target)? {
            DomLocator::Text { text, ordinal } => {
                let matched = self.text_indices(&text)?;
                let count = matched.len() as u64;
                let pick = match ordinal {
                    None => match matched.as_slice() {
                        [one] => *one,
                        [] => return Err(PageError::LocatorZero(target.to_owned())),
                        _ => {
                            return Err(PageError::LocatorAmbiguous(
                                target.to_owned(),
                                matched.len(),
                            ));
                        }
                    },
                    Some(at) => match matched.get(at as usize - 1) {
                        Some(&index) => index,
                        None => {
                            return Err(PageError::LocatorOrdinalRange(
                                target.to_owned(),
                                at,
                                matched.len(),
                            ));
                        }
                    },
                };
                let object = self.picked(pick)?;
                Ok((object, count))
            }
            DomLocator::Focused => match self.object_of(&self.active_expr())? {
                Some(object) => Ok((object, 1)),
                None => Err(PageError::LocatorZero(target.to_owned())),
            },
            DomLocator::FocusedWithin { inner } => {
                let (container, _) = self.single_object(&inner)?;
                match self.contained_active(&container)? {
                    Some(object) => Ok((object, 1)),
                    None => Err(PageError::LocatorZero(target.to_owned())),
                }
            }
        }
    }

    /// Every match of a dom-kinded target: several is normal, zero the
    /// empty list. Ordinals belong to the single verbs; the
    /// all-matching reads see every match.
    pub(crate) fn dom_soft_objects(&mut self, target: &str) -> Result<Vec<String>, PageError> {
        match self.dom_of(target)? {
            DomLocator::Text { text, ordinal } => {
                let mut objects = Vec::new();
                for index in picked_of(self.text_indices(&text)?, ordinal) {
                    objects.push(self.picked(index)?);
                }
                Ok(objects)
            }
            DomLocator::Focused => Ok(self.object_of(&self.active_expr())?.into_iter().collect()),
            DomLocator::FocusedWithin { inner } => Ok(match self.soft_container(&inner, true)? {
                Some(container) => self.contained_active(&container)?.into_iter().collect(),
                None => Vec::new(),
            }),
        }
    }

    /// The count of a dom-kinded target: zero is a value.
    pub(crate) fn dom_count(&mut self, target: &str) -> Result<u64, PageError> {
        match self.dom_of(target)? {
            DomLocator::Text { text, ordinal } => {
                Ok(picked_of(self.text_indices(&text)?, ordinal).len() as u64)
            }
            DomLocator::Focused => Ok(u64::from(self.object_of(&self.active_expr())?.is_some())),
            DomLocator::FocusedWithin { inner } => Ok(match self.soft_container(&inner, true)? {
                Some(container) => u64::from(self.contained_active(&container)?.is_some()),
                None => 0,
            }),
        }
    }

    /// The pick a wait polls through: zero is the observation `None`,
    /// a several match the error the bound never waits out.
    pub(crate) fn dom_soft_pick(
        &mut self,
        target: &str,
    ) -> Result<Option<(String, u64)>, PageError> {
        self.dom_pick(target, true)
    }

    /// The pick an assertion reads: zero and several matches hold
    /// nothing — an observation, never the error a wait raises.
    pub(crate) fn dom_assert_pick(
        &mut self,
        target: &str,
    ) -> Result<Option<(String, u64)>, PageError> {
        self.dom_pick(target, false)
    }

    /// The picked match of a dom target: zero answers `None`; a
    /// several match is the error a wait raises at once when `strict`
    /// holds, else the nothing an assertion reads. An outrun ordinal
    /// is the observation `None`.
    fn dom_pick(&mut self, target: &str, strict: bool) -> Result<Option<(String, u64)>, PageError> {
        match self.dom_of(target)? {
            DomLocator::Text { text, ordinal } => {
                let matched = self.text_indices(&text)?;
                if ordinal.is_none() && matched.len() > 1 {
                    if strict {
                        return Err(PageError::LocatorAmbiguous(
                            target.to_owned(),
                            matched.len(),
                        ));
                    }
                    return Ok(None);
                }
                let count = matched.len() as u64;
                match matched.get(ordinal.unwrap_or(1) as usize - 1) {
                    Some(&index) => Ok(Some((self.picked(index)?, count))),
                    None => Ok(None),
                }
            }
            DomLocator::Focused => Ok(self.object_of(&self.active_expr())?.map(|o| (o, 1))),
            DomLocator::FocusedWithin { inner } => {
                Ok(match self.soft_container(&inner, strict)? {
                    Some(container) => self.contained_active(&container)?.map(|o| (o, 1)),
                    None => None,
                })
            }
        }
    }

    /// The objectId of the element one text index names. The verdicts
    /// already fired over the inventory; no object here means the page
    /// moved under the read, named as the backend fault it is.
    fn picked(&mut self, index: usize) -> Result<String, PageError> {
        self.object_of(&self.element_at(index))?.ok_or_else(|| {
            PageError::Backend(Error::Protocol(
                "the matched element resolved to no object".into(),
            ))
        })
    }

    /// The one match of a `focused within` container, any locator
    /// kind: zero and an outrun ordinal answer none, a several match
    /// follows `strict` as the pick does.
    fn soft_container(&mut self, inner: &str, strict: bool) -> Result<Option<String>, PageError> {
        if self.is_ax(inner) {
            let (matched, ordinal) = self.ax_backends(inner)?;
            if ordinal.is_none() && matched.len() > 1 {
                if strict {
                    return Err(PageError::LocatorAmbiguous(inner.to_owned(), matched.len()));
                }
                return Ok(None);
            }
            return match matched.get(ordinal.unwrap_or(1) as usize - 1) {
                Some(&backend) => Ok(Some(self.ax_object(backend)?)),
                None => Ok(None),
            };
        }
        if self.is_dom(inner) {
            return Ok(self.dom_pick(inner, strict)?.map(|(object, _)| object));
        }
        let (_, quoted, ordinal) = self.parts(inner)?;
        let script = format!(
            "(function(){{const D={doc};const l=D.querySelectorAll({quoted});const n=l.length;\
             if(!{plain}&&n>1)return JSON.stringify({{a:1,n:n}});\
             if(n<{at})return JSON.stringify({{z:1}});\
             return JSON.stringify({{v:1}});}})()",
            doc = self.doc_expr(),
            plain = ordinal.is_some(),
            at = ordinal.unwrap_or(1),
        );
        let read = self.read_json(&script)?;
        if read.get("a").is_some() {
            if strict {
                return Err(PageError::LocatorAmbiguous(
                    inner.to_owned(),
                    read.get("n").and_then(Json::as_u64).unwrap_or_default() as usize,
                ));
            }
            return Ok(None);
        }
        if read.get("z").is_some() {
            return Ok(None);
        }
        self.object_of(&self.element_expr(inner)?)
    }
}

/// The exception a call answered, as the protocol fault it names.
fn thrown(out: &Json, what: &str, t: &crate::transport::Transport) -> Result<(), PageError> {
    crate::session::threw(out, t).map_or(Ok(()), |threw| {
        Err(PageError::PageThrew(format!("{threw} ({what})")))
    })
}
