//! The session callback transport: a client that claimed a provider
//! name serves it over the session wire. This module holds the seam
//! and the answer's decoding; the channel halves are the session's.

use crate::Outcome;
use crate::wire;

/// What a session does with one provider call: emit it to the client
/// and produce the outcome the answer (or its absence) decides.
pub trait Channel {
    /// Emit one `provider_call` for `id` and block until the client's
    /// answer or the deadline. `Ok(None)` is the wire breaking; the
    /// answer is decoded here.
    fn ask(
        &mut self,
        id: &str,
        provider: &str,
        op: &str,
        input: &[(String, serde_json::Value)],
        deadline_ms: u64,
    ) -> Result<Option<serde_json::Value>, String>;
}

/// The classification of one `provide` answer, in the failure table's
/// terms. A malformed answer is an unreachable provider (the channel
/// desynchronised or the client cannot speak the wire), never a value
/// and never a default.
pub fn outcome_of(id: &str, answer: serde_json::Value) -> Outcome {
    match wire::parse_provide(&answer) {
        Ok(answer) if answer.id == id => {
            if answer.ok {
                Outcome::Value(
                    answer.value.unwrap_or(serde_json::Value::Null),
                    answer.secret,
                )
            } else {
                let (code, message) = answer.error.unwrap_or_default();
                Outcome::Failed { code, message }
            }
        }
        Ok(answer) => Outcome::Unreachable(format!(
            "the client answered call {id} under the id {}",
            answer.id
        )),
        Err(why) => Outcome::Unreachable(format!("the client's answer broke the wire: {why}")),
    }
}
