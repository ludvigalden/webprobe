//! The axe audit: one injection of the axe-core bundle the node
//! toolchain resolved, one structured answer. The script is
//! webprobe's own; the class table refuses the step under light.

use std::time::Duration;

use serde_json::json;
use webprobe_plan::Capability;

use crate::Error;
use crate::page::{AXE_ROWS_CAP, AxeViolation, CdpPage, PageError};

impl CdpPage {
    /// `axe`: evaluate the bundle, run axe over the page or the one
    /// element the scope locator names, and answer the violated rules
    /// of the audited tags — one record per violated rule on each
    /// node, capped, with the cap's overflow refused rather than
    /// silently truncated.
    pub(crate) fn run_axe(
        &mut self,
        bundle: &str,
        scope: Option<&str>,
        tags: &[String],
        timeout: Duration,
    ) -> Result<Vec<AxeViolation>, PageError> {
        self.gate(Capability::Layout)?;
        if let Some(target) = scope {
            self.single(target)?;
        }
        // Inside `in-frame` the audit runs in the frame, on its document:
        // axe-core knows no element of another one.
        let frame = self.frame_id()?;
        let frames = std::mem::take(&mut self.frames);
        let context = scope.map_or(Ok("document".to_owned()), |target| {
            self.element_expr(target)
        });
        self.frames = frames;
        let context = context?;
        let tags = serde_json::to_string(tags).map_err(|error| {
            PageError::Backend(Error::Protocol(format!("the audit tags: {error}")))
        })?;
        // The projection keeps the answer compact — the raw axe result
        // carries megabytes of passes the read never names.
        let expression = format!(
            "(async function(){{{bundle}\
             const t={tags};\
             const r=await axe.run({context},\
             t.length?{{runOnly:{{type:'tag',values:t}}}}:{{}});\
             const rows=[];let over=0;\
             for(const v of r.violations){{\
             for(const n of v.nodes){{\
             if(rows.length>={cap}){{over=1;break;}}\
             rows.push([v.id,n.impact===undefined?'':n.impact,\
             v.help===undefined?'':v.help,v.helpUrl===undefined?'':v.helpUrl,\
             n.target&&n.target.length?n.target.join(' > '):'',\
             n.html===undefined?'':n.html]);}}\
             if(over)break;}}\
             return JSON.stringify({{v:rows,o:over}});}})()",
            bundle = bundle,
            tags = tags,
            context = context,
            cap = AXE_ROWS_CAP,
        );
        let params = json!({
            "expression": expression,
            "returnByValue": true,
            "awaitPromise": true,
        });
        let page = self.page_mut()?.clone();
        let answer = page
            .evaluate_in(frame.as_deref(), params, timeout)
            .map_err(|error| deadline(error, "the audit", timeout))?;
        if let Some(details) = answer.get("exceptionDetails") {
            let text = details
                .get("exception")
                .and_then(|exception| exception.get("description"))
                .or_else(|| details.get("text"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("an unnamed exception");
            // The stack below names lines of the bundle, no reader's.
            let text = text.split("\n    at ").next().unwrap_or(text);
            return Err(PageError::EvalFailed(text.to_owned()));
        }
        let text = answer
            .pointer("/result/value")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                PageError::Backend(Error::Protocol("the audit answered no result".into()))
            })?;
        let read: serde_json::Value = serde_json::from_str(text).map_err(|error| {
            PageError::Backend(Error::Protocol(format!("the audit answer: {error}")))
        })?;
        if read.get("o").and_then(serde_json::Value::as_i64) == Some(1) {
            return Err(PageError::AxeTruncated(AXE_ROWS_CAP));
        }
        let rows = read
            .get("v")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                PageError::Backend(Error::Protocol("the audit answered no rows".into()))
            })?;
        Ok(rows
            .iter()
            .map(|row| {
                let field = |at: usize, row: &serde_json::Value| {
                    row.get(at)
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                AxeViolation {
                    rule: field(0, row),
                    impact: field(1, row),
                    help: field(2, row),
                    url: field(3, row),
                    target: field(4, row),
                    html: field(5, row),
                }
            })
            .collect())
    }
}

/// A call deadline inside a step's own bound is the step timing out.
fn deadline(error: Error, what: &str, timeout: Duration) -> PageError {
    match error {
        Error::CallDeadline(_) => PageError::TimedOut(what.to_owned(), timeout.as_millis() as u64),
        other => PageError::Backend(other),
    }
}
