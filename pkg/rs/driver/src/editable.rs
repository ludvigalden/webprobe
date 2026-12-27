//! `fill` of an editable element (`contenteditable`, or a document in
//! design mode): the text goes in as a person's input does, over the
//! selected content, and is then read back. One procedure for light and the
//! browsers of full, so that they report the same.

use std::time::{Duration, Instant};

use serde_json::Value as Json;

use crate::interact::quote;
use crate::page::PageError;

/// How long an editor is given to draw what it took: many render on a
/// later turn than the input's.
const DRAWN: Duration = Duration::from_secs(1);

/// The pause between two looks.
const LOOK: Duration = Duration::from_millis(50);

/// How often the content is selected anew: an editor may put its own caret
/// back a moment after it takes the focus.
const SELECTIONS: usize = 5;

/// What a browser surface lends the procedure.
pub(crate) trait Editor {
    /// Run a body over the one element `target` matches.
    fn over(&mut self, target: &str, body: &str) -> Result<Json, PageError>;
    /// Run a script of its own, which answers a JSON string.
    fn ask(&mut self, script: &str) -> Result<Json, PageError>;
    /// Put `text` in the place of the selection, as typed input.
    fn put(&mut self, text: &str) -> Result<(), PageError>;
    /// Begin a new line as Shift+Enter does, where the browser makes none
    /// of a line end in a text. Enter alone sends many a message box.
    fn new_line(&mut self) -> Result<(), PageError>;
    /// Whether the browser makes a line of each line end in a text.
    fn puts_lines(&self) -> bool;
    /// What the editor holds now, for the run to know it as it knows what
    /// was given.
    fn holds(&mut self, text: String);
    /// Take the selection away, as the Delete key does.
    fn erase(&mut self) -> Result<(), PageError>;
}

/// `Host(e)`: the element that takes the focus for `e`, the outermost
/// editable one around it. `Held(h)`: whether the focus is in it.
/// `Text(e,all)`: its text, with (`all`) or without the parts no one can
/// edit, such as an editor's placeholder or a mention. A picture is its
/// `alt`, as the emoji an editor draws are.
const PARTS: &str = "\
     const Host=e=>{const d=P(e,'ownerDocument');if(d.designMode==='on')return P(d,'body')||e;\
     let h=e;for(let p=P(h,'parentElement');p&&P(p,'isContentEditable');p=P(p,'parentElement'))h=p;return h;};\
     const Held=h=>{const d=P(h,'ownerDocument');if(!d.hasFocus())return false;\
     if(d.designMode==='on')return true;const at=Focus(d);\
     return at.includes(h)||at.length>0&&M(h,'contains',at.at(-1))&&P(at.at(-1),'isContentEditable');};\
     const Text=(e,all)=>{let t='';for(let c=P(e,'firstChild');c;c=P(c,'nextSibling')){\
     if(c.nodeType===3)t+=c.data;\
     else if(c.nodeType===1&&/^img$/i.test(P(c,'tagName')))t+=P(c,'alt')||'';\
     else if(c.nodeType===1&&!/^(script|style)$/i.test(P(c,'tagName'))\
     &&(all||P(c,'isContentEditable')))t+=Text(c,all);}return t;};\
     const Lines=e=>{let t='';const w=P(e,'ownerDocument').defaultView;\
     const walk=n=>{const s=w.getComputedStyle(n),pre=/^(pre|break-spaces)/.test(s.whiteSpace);\
     for(let c=P(n,'firstChild');c;c=P(c,'nextSibling')){\
     if(c.nodeType===3)t+=pre?c.data:c.data.replace(/\\n/g,' ');\
     else if(c.nodeType===1){const g=P(c,'tagName').toLowerCase();if(g==='br'){t+='\\n';continue;}\
     if(/^(script|style)$/.test(g))continue;\
     const line=!/^(inline|contents|none)/.test(w.getComputedStyle(c).display);\
     if(line)t+='\\n';walk(c);if(line)t+='\\n';}}};walk(e);\
     return t;};";

/// Focus the editor.
const FOCUS: &str = "\
     const h=Host(e),d=P(e,'ownerDocument');\
     if(d.designMode==='on')d.defaultView.focus();\
     else (globalThis.HTMLElement&&h instanceof HTMLElement?HTMLElement.prototype.focus:P(h,'focus')).call(h);\
     return JSON.stringify({v:1});";

/// Keep the element and what it holds, and select that. `f` where the
/// focus is elsewhere.
const SELECT: &str = "\
     const h=Host(e);if(!Held(h))return JSON.stringify({f:1});\
     const k={e:e,old:Text(e,false),all:Text(e,true),\
     parts:[...M(e,'querySelectorAll','*')].filter(p=>P(p,'isContentEditable')===false\
     &&P(P(p,'parentElement'),'isContentEditable')&&P(p,'textContent').trim())};\
     Object.defineProperty(globalThis,'wpEditor',{value:k,configurable:true});\
     const r=M(e,'getRootNode'),s=r.getSelection?r.getSelection():P(e,'ownerDocument').getSelection();\
     s.selectAllChildren(e);\
     return JSON.stringify({v:1});";

/// Whether the element is still there, its editor holds the focus and what
/// it holds is selected; `n` where it holds nothing.
const SELECTED: &str = "\
     const k=Object.hasOwn(globalThis,'wpEditor')&&globalThis.wpEditor;\
     if(!k||k.e!==e)return JSON.stringify({g:1});\
     if(!Held(Host(e)))return JSON.stringify({f:1});\
     const r=M(e,'getRootNode'),s=r.getSelection?r.getSelection():P(e,'ownerDocument').getSelection();\
     const none=!Text(e,true).replace(/[\\s\\u200b\\ufeff]/g,'')&&!M(e,'querySelector',\
     'img,picture,video,audio,canvas,svg,math,object,embed,iframe,input,select,textarea,button,hr');\
     return JSON.stringify({v:1,n:none||undefined,s:none||!s.isCollapsed});";

/// What the element holds after the input, against `VALUE`: `v` where that
/// is there, `w` where it is there rewritten, `k` where what it held before
/// is there too, `b` where some other text is, `p` where a part no one can
/// edit stayed, `l` where the lines of the text run together.
/// Where nothing of the element changed, only the text it held already is
/// there: a refusal leaves a text that may well contain `VALUE`.
///
/// White space, letter case and the signs a rich editor sets in place of
/// the ones typed (quotes, dashes, dots) are no difference. A text the
/// editor rewrote is told by its letters and digits, with the signs that
/// belong to a number. `t` is what the element holds, as its text nodes
/// and as its lines have it.
const HELD: &str = "\
     const bare=s=>s.normalize('NFKC').replace(/[\\s\\u200b-\\u200d\\u2060\\ufeff]/g,'')\
     .replace(/[\\u201c-\\u201f\\u00ab\\u00bb]/g,'\"').replace(/[\\u2018-\\u201b]/g,\"'\")\
     .replace(/[-\\u2010-\\u2015\\u2212]+/g,'-').toLowerCase();\
     const words=s=>bare(s).replace(/(?![-+.,]\\d)[^\\p{L}\\p{N}]/gu,'');\
     const own=Text(e,false),all=Text(e,true),want=bare(VALUE),had=bare(k.old);\
     const p=k.parts.some(x=>M(e,'contains',x))||undefined;\
     const t=[own,Lines(e)];\
     const count=s=>s.split('\\n').filter(x=>bare(x)!=='').length;\
     const l=VALUE.includes('\\n')&&count(Lines(e))<count(VALUE)||undefined;\
     if(VALUE==='')return JSON.stringify({v:bare(own)===''||undefined,p:p});\
     if(own===k.old&&all===k.all&&bare(own)!==want)return JSON.stringify({});\
     const at=[own,all].map(bare).find(t=>t.includes(want));\
     if(at===undefined){const w=words(VALUE);\
     return JSON.stringify({w:w!==''&&bare(own)!==had&&words(all).includes(w)||undefined,p:p,l:l,t:t});}\
     const rest=bare(own).replace(want,()=>'');\
     return JSON.stringify({v:want!==''||own!==k.old||undefined,p:p,l:l,t:t,\
     b:own!==all&&at===bare(all)?undefined:rest!==''||undefined,\
     k:had!==''&&(rest===had||had.length>2&&rest.includes(had))||undefined});";

/// [`HELD`] over the element the fill was of.
fn held(value: &str) -> Result<String, PageError> {
    let look = HELD.replace("VALUE", &quote(value)?);
    // A block of its own: the script around it has names too.
    // Of what a page that broke the browser's own functions throws, nothing
    // is said: it may quote the text.
    Ok(format!(
        "{{{PARTS}try{{{look}}}catch{{return JSON.stringify({{}})}}}}"
    ))
}

fn told(read: &Json, key: &str) -> bool {
    read.get(key)
        .is_some_and(|told| told.as_bool() == Some(true) || told.as_u64() == Some(1))
}

fn none(target: &str, why: &str) -> PageError {
    PageError::NoEffect(format!("{target} {why}"))
}

/// Fill the editable element `target` with `value`, and answer what is to be
/// said of it: nothing, or a clause for a fill that is not all a reader of
/// the document would take it for.
pub(crate) fn fill(
    page: &mut impl Editor,
    target: &str,
    value: &str,
) -> Result<Option<&'static str>, PageError> {
    // One kind of line end: the browsers make a paragraph of each.
    let value = value.replace("\r\n", "\n").replace('\r', "\n");
    let own = |body: &str| format!("{PARTS}{body}");
    page.over(target, &own(FOCUS))?;
    let mut tried = 0;
    let nothing = loop {
        tried += 1;
        // Found anew each time: the page may put another element in its
        // place as it takes the focus.
        let read = page.over(target, &own(SELECT))?;
        if told(&read, "f") {
            if tried == SELECTIONS {
                return Err(none(
                    target,
                    "took none of it: the focus is not in it, so a person's typing would not reach it",
                ));
            }
            std::thread::sleep(LOOK);
            page.over(target, &own(FOCUS))?;
            continue;
        }
        // The browser tells the page of a selection on a later turn, and an
        // editor that keeps its own copy of it replaces what that says.
        std::thread::sleep(LOOK);
        let read = page.over(target, &own(SELECTED))?;
        if told(&read, "s") {
            break told(&read, "n");
        }
        if tried == SELECTIONS {
            return Err(none(
                target,
                if told(&read, "v") {
                    "took none of it: what it holds cannot be selected, so the text would go beside it"
                } else {
                    "took none of it: the page moves the focus, or replaces the element, as it is filled"
                },
            ));
        }
    };
    if value.is_empty() {
        if !nothing {
            page.erase()?;
        }
    } else if page.puts_lines() {
        page.put(&value)?;
    } else {
        for (at, line) in value.split('\n').enumerate() {
            if at > 0 {
                page.new_line()?;
            }
            if !line.is_empty() {
                page.put(line)?;
            }
        }
    }
    let look = held(&value)?;
    // The element kept is read, not the locator's: that may name it by the
    // text it had.
    let kept = format!(
        "(()=>{{const k=Object.hasOwn(globalThis,'wpEditor')&&globalThis.wpEditor;\
         if(!k||!k.e.isConnected)return JSON.stringify({{g:1}});const e=k.e;{}{look}}})()",
        crate::page::OWN
    );
    let anew = format!(
        "const k=Object.hasOwn(globalThis,'wpEditor')?globalThis.wpEditor:{{old:'',all:'',parts:[]}};{look}"
    );
    let until = Instant::now() + DRAWN;
    let read = loop {
        let mut read = page.ask(&kept)?;
        if told(&read, "g") {
            // The editor drew itself anew.
            read = match page.over(target, &anew) {
                Err(PageError::LocatorZero(_)) => Json::default(),
                read => read?,
            };
        }
        if (told(&read, "v") && !told(&read, "k")) || Instant::now() >= until {
            break read;
        }
        std::thread::sleep(LOOK);
    };
    // On an engine whose page shares its globals, it is not left there.
    page.ask("(()=>{delete globalThis.wpEditor;return '{}'})()")?;
    let texts = read.get("t").and_then(Json::as_array);
    for text in texts.into_iter().flatten().filter_map(Json::as_str) {
        page.holds(text.to_owned());
    }
    if told(&read, "k") {
        return Err(none(
            target,
            "still holds what it held, beside the text: its page does not let it be replaced",
        ));
    }
    if !told(&read, "v") && !told(&read, "w") {
        return Err(none(
            target,
            if value.is_empty() {
                "is not empty: its page kept what it held, or wrote something else"
            } else {
                "does not hold the text: its page dropped it, or wrote something else"
            },
        ));
    }
    Ok(if told(&read, "p") {
        Some("which still holds a part that cannot be edited")
    } else if told(&read, "b") {
        Some("which holds other text beside it")
    } else if told(&read, "l") {
        Some("which runs the lines of the text together")
    } else if !told(&read, "v") {
        Some("which holds the text rewritten")
    } else {
        None
    })
}
