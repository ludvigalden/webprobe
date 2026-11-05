//! The layout-API tripwire an `eval` runs under on light: a layout
//! read inside the bracket throws a marked error, and the step
//! refuses rather than answer faux numbers.

/// The marker a tripped read throws, and the caller recognizes.
const MARKER: &str = "__webprobeLayoutRead__";

/// The wrapper expression for one `eval` script, already JSON-quoted.
/// The script runs through `eval` unchanged inside the bracket, its
/// completion value is the bracket's, and the patch is restored whether
/// the script returned or threw.
pub(crate) fn wrap(quoted: &str) -> String {
    let mut out = String::with_capacity(quoted.len() + 1024);
    out.push_str(
        "(function(){const M='__webprobeLayoutRead__';\
         const T=function(a){throw new Error(M+':'+a);};\
         const R=[];\
         function W(o,k){\
         try{const d=Object.getOwnPropertyDescriptor(o,k);if(!d)return;\
         Object.defineProperty(o,k,{configurable:true,get:function(){T(k);}});\
         R.push([o,k,d]);}catch(e){}}\
         W(window,'getComputedStyle');\
         W(Element.prototype,'getBoundingClientRect');\
         W(Element.prototype,'getClientRects');\
         W(Element.prototype,'offsetWidth');\
         W(Element.prototype,'offsetHeight');\
         W(Element.prototype,'clientWidth');\
         W(Element.prototype,'clientHeight');\
         W(Element.prototype,'scrollWidth');\
         W(Element.prototype,'scrollHeight');\
         try{return eval(",
    );
    out.push_str(quoted);
    out.push_str(
        ");}finally{\
         for(let i=0;i<R.length;i++){\
         try{Object.defineProperty(R[i][0],R[i][1],R[i][2]);}catch(e){}}}})()",
    );
    out
}

/// The API a tripped exception names, when the text carries the marker.
pub(crate) fn tripped(text: &str) -> Option<String> {
    let at = text.find(MARKER)?;
    let after = text[at + MARKER.len()..].trim_start_matches(':');
    let api = after.split_whitespace().next().unwrap_or_default();
    if api.is_empty() {
        None
    } else {
        Some(api.to_owned())
    }
}
