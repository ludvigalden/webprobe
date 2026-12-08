//! The markup reads: the rendered document or an element's markup
//! (optionally with its open shadow roots), and the main document as
//! the network delivered it.

use std::sync::mpsc::Receiver;

use serde_json::{Value as Json, json};

use webprobe_plan::Capability;

use crate::Error;
use crate::page::{CdpPage, HtmlOptions, PageError, SourceBody};
use crate::transport::Event;

/// The prefix of a source failure the browser connection caused: the
/// only `source-unavailable` cause a retry can cure.
pub const SOURCE_CALL_FAILED: &str = "the body request to the browser failed";

/// How many document responses the watch keeps per frame, newest last,
/// keyed by (frame, loader).
const KEEP_PER_FRAME: usize = 4;

/// How many frames the watch keeps replies for. Past it the frame
/// touched longest ago goes whole; a frame's latest reply is never
/// evicted while its frame is kept.
const KEEP_FRAMES: usize = 64;

/// One main-resource response a navigation received.
struct Reply {
    frame_id: String,
    loader_id: String,
    request_id: String,
    /// The `Content-Type` header, verbatim, when the response had one.
    content_type: Option<String>,
}

/// The document responses of the browser, armed before the navigations
/// a `source=#true` read may follow.
pub(crate) struct SourceWatch {
    inbox: Receiver<Event>,
    replies: Vec<Reply>,
}

impl SourceWatch {
    pub(crate) fn new(inbox: Receiver<Event>) -> Self {
        Self {
            inbox,
            replies: Vec::new(),
        }
    }

    /// Fold every buffered `responseReceived` of a document into the
    /// replies, newest last, within the per-frame and frame bounds.
    pub(crate) fn pump(&mut self) {
        while let Ok(event) = self.inbox.try_recv() {
            if event.params.get("type").and_then(Json::as_str) != Some("Document") {
                continue;
            }
            let text = |key: &str| {
                event
                    .params
                    .get(key)
                    .and_then(Json::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            let content_type = event
                .params
                .pointer("/response/headers")
                .and_then(Json::as_object)
                .and_then(|headers| {
                    headers
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                        .and_then(|(_, value)| value.as_str())
                })
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            let frame_id = text("frameId");
            let loader_id = text("loaderId");
            // One reply per (frame, loader): a newer navigation of the
            // frame never evicts the loader that is still committed.
            self.replies
                .retain(|reply| !(reply.frame_id == frame_id && reply.loader_id == loader_id));
            self.replies.push(Reply {
                frame_id: frame_id.clone(),
                loader_id,
                request_id: text("requestId"),
                content_type,
            });
            self.trim(&frame_id);
        }
    }

    /// Bound the replies after one for `frame_id` arrived: the newest
    /// few of that frame stay, and past the frame cap the frame whose
    /// latest reply is oldest goes whole (never `frame_id`, the newest).
    fn trim(&mut self, frame_id: &str) {
        let mut seen = 0;
        let mut index = self.replies.len();
        while index > 0 {
            index -= 1;
            if self.replies[index].frame_id == frame_id {
                seen += 1;
                if seen > KEEP_PER_FRAME {
                    self.replies.remove(index);
                }
            }
        }
        let mut frames: Vec<&str> = Vec::new();
        for reply in self.replies.iter().rev() {
            if !frames.contains(&reply.frame_id.as_str()) {
                frames.push(&reply.frame_id);
            }
        }
        if frames.len() > KEEP_FRAMES {
            let keep: Vec<String> = frames[..KEEP_FRAMES]
                .iter()
                .map(|f| (*f).to_owned())
                .collect();
            self.replies.retain(|reply| keep.contains(&reply.frame_id));
        }
    }

    fn find(&self, frame_id: &str, loader_id: &str) -> Option<&Reply> {
        self.replies
            .iter()
            .rev()
            .find(|reply| reply.frame_id == frame_id && reply.loader_id == loader_id)
    }
}

/// The page-side function every markup read shares. `walk(root)` lists
/// the open shadow roots under `root`, `serialize(e, inner, shadow)`
/// answers `e`'s markup, and `document(D, shadow)` the document with
/// its doctype first.
const MARKUP: &str = "\
const walk=(root)=>{const out=[];const visit=(node)=>{\
if(node.shadowRoot){out.push(node.shadowRoot);visit(node.shadowRoot);}\
for(const child of node.children||[])visit(child);};visit(root);return out;};\
const serialize=(e,inner,shadow)=>{\
if(!shadow)return inner?e.innerHTML:e.outerHTML;\
const roots=walk(e);const opts={serializableShadowRoots:true,shadowRoots:roots};\
const body=e.getHTML(opts);\
if(inner)return body;\
const shallow=e.cloneNode(false).outerHTML;const close='</'+e.localName+'>';\
return shallow.endsWith(close)?shallow.slice(0,shallow.length-close.length)+body+close:shallow;};\
const documentOf=(D,shadow)=>{\
const dt=D.doctype?new XMLSerializer().serializeToString(D.doctype):'';\
return dt+serialize(D.documentElement,false,shadow);};";

impl CdpPage {
    /// `html`: the rendered document (no locator), one element's markup,
    /// or every match's, in document order. `all` over zero matches is
    /// the empty list; any other form over zero or several is the
    /// locator's own error.
    pub(crate) fn read_html_impl(
        &mut self,
        locator: Option<&str>,
        options: HtmlOptions,
    ) -> Result<Vec<String>, PageError> {
        self.gate(Capability::Dom)?;
        if options.shadow {
            self.gate(Capability::ShadowSerialize)?;
        }
        let shadow = options.shadow;
        let inner = options.inner;
        let Some(locator) = locator else {
            let script = format!(
                "(function(){{{MARKUP}const D={doc};\
                 return JSON.stringify({{v:documentOf(D,{shadow})}});}})()",
                doc = self.doc_expr(),
            );
            let read = self.evaluate_json(&script)?;
            return Ok(vec![string_of(&read)?]);
        };
        if !options.all {
            let body =
                format!("{MARKUP}return JSON.stringify({{v:serialize(e,{inner},{shadow})}});");
            let read = self.act_eval(locator, &body)?;
            self.resolved(locator, &read)?;
            return Ok(vec![string_of(&read)?]);
        }
        let body = format!("{MARKUP}return JSON.stringify({{v:serialize(e,{inner},{shadow})}});");
        if self.is_dom(locator) {
            let matched = self.dom_soft_objects(locator)?;
            let count = matched.len() as u64;
            let mut parts = Vec::new();
            for object in &matched {
                parts.push(string_of(&self.object_body(object, count, &body)?)?);
            }
            return Ok(parts);
        }
        if self.is_ax(locator) {
            let (matched, count) = self.ax_soft(locator)?;
            let mut parts = Vec::new();
            for backend in &matched {
                parts.push(string_of(&self.ax_body(*backend, count, &body)?)?);
            }
            return Ok(parts);
        }
        let (_, selector, ordinal) = self.parts(locator)?;
        let pick = match ordinal {
            Some(at) => format!("const m=l[{}];const list=m?[m]:[];", at - 1),
            None => "const list=Array.from(l);".to_owned(),
        };
        let script = format!(
            "(function(){{{MARKUP}const D={doc};const l=D.querySelectorAll({selector});{pick}\
             return JSON.stringify({{v:list.map((e)=>serialize(e,{inner},{shadow}))}});}})()",
            doc = self.doc_expr(),
        );
        let read = self.evaluate_json(&script)?;
        read.get("v")
            .and_then(Json::as_array)
            .map(|list| {
                list.iter()
                    .map(|item| item.as_str().unwrap_or_default().to_owned())
                    .collect()
            })
            .ok_or_else(|| {
                PageError::Backend(Error::Protocol("the html read answered no list".into()))
            })
    }

    /// Fold the responses received since the last navigation into the
    /// watch, so its inbox never holds more than one load's burst.
    pub(crate) fn pump_source(&mut self) {
        if let Some(watch) = self.source.as_mut() {
            watch.pump();
        }
    }

    /// Subscribe to the document responses of the browser, so a later
    /// `source=#true` read finds its `Content-Type`. Idempotent.
    pub(crate) fn arm_source_impl(&mut self) -> Result<(), PageError> {
        self.gate(Capability::SourceBody)?;
        if self.source.is_none() {
            // Only document responses are queued at all, so the inbox
            // stays small however many requests a page makes.
            let inbox = self.driver.transport().subscribe_matching(
                "Network.responseReceived",
                "type",
                "Document",
            );
            self.source = Some(SourceWatch::new(inbox));
        }
        Ok(())
    }

    /// The main document's response body as received, with its media
    /// type: `Network.getResponseBody` for the main frame's navigation
    /// request, found by the frame's loader.
    pub(crate) fn read_source_impl(&mut self) -> Result<SourceBody, PageError> {
        self.gate(Capability::SourceBody)?;
        let session = self.session()?.clone();
        let tree = session
            .call("Page.getFrameTree", json!({}))
            .map_err(PageError::Backend)?;
        let frame = tree.pointer("/frameTree/frame");
        let text = |key: &str| {
            frame
                .and_then(|frame| frame.get(key))
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let (frame_id, loader_id) = (text("id"), text("loaderId"));
        let Some(watch) = self.source.as_mut() else {
            return Err(PageError::SourceUnavailable(
                "the source watch was not armed before the navigation".to_owned(),
            ));
        };
        watch.pump();
        let Some(reply) = watch.find(&frame_id, &loader_id) else {
            return Err(PageError::SourceUnavailable(
                "no response of the current document was observed".to_owned(),
            ));
        };
        let request_id = reply.request_id.clone();
        let content_type = reply.content_type.clone();
        let answer = session
            .call(
                "Network.getResponseBody",
                json!({ "requestId": request_id }),
            )
            .map_err(|error| {
                PageError::SourceUnavailable(format!("{SOURCE_CALL_FAILED}: {error}"))
            })?;
        let Some(body) = answer.get("body").and_then(Json::as_str) else {
            return Err(PageError::SourceUnavailable(
                "the browser answered no body for the document".to_owned(),
            ));
        };
        let bytes = if answer.get("base64Encoded").and_then(Json::as_bool) == Some(true) {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(body.as_bytes())
                .map_err(|error| {
                    PageError::SourceUnavailable(format!("the body was not base64: {error}"))
                })?
        } else {
            body.as_bytes().to_vec()
        };
        Ok(SourceBody {
            bytes,
            content_type,
        })
    }
}

fn string_of(read: &Json) -> Result<String, PageError> {
    read.get("v")
        .and_then(Json::as_str)
        .map(str::to_owned)
        .ok_or_else(|| PageError::Backend(Error::Protocol("the html read answered no text".into())))
}
