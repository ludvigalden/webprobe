//! The provider protocol (D8): consumer-owned code answering a
//! question a document cannot answer from the page or the host
//! files. One wire format ([`wire`]); a caller wires a transport. The
//! manifest also declares the command sources of secrets a document's
//! `secret` steps name, and [`secret`] resolves one reference through
//! one of them or through the `op` CLI, binding an answer only when it
//! is whole. [`orphans`] is what a step ends of what its program left
//! behind.

pub mod callback;
pub mod manifest;
pub mod orphans;
pub mod secret;
pub mod subprocess;
pub mod wire;

/// One provider call, as the transports receive it.
pub struct Call<'a> {
    /// The provider's declared name.
    pub provider: &'a str,
    /// The operation the document asked for.
    pub op: &'a str,
    /// The call's inputs, interpolated, in document order.
    pub input: Vec<(String, serde_json::Value)>,
    /// The step's own deadline in milliseconds, already the effective
    /// one the caller computed; a transport may lower it further.
    pub timeout_ms: u64,
    /// The run (or session) id, for the wire frame.
    pub run: &'a str,
    /// The step's record path, for the wire frame.
    pub step: &'a str,
}

/// How one call ended, in the ratified failure table's terms.
#[derive(Debug)]
pub enum Outcome {
    /// `ok:true`: the value, and whether the answer marks it secret.
    /// The transport has already folded its own secret rules (a
    /// manifest's `secret-ops`) into the flag.
    Value(serde_json::Value, bool),
    /// `ok:false`, well-formed: the provider's own error. An execution
    /// error, never infrastructure.
    Failed { code: String, message: String },
    /// The op is not among the declared ones. An execution error.
    OpUnknown { op: String, ops: Vec<String> },
    /// The provider cannot be reached or broke the protocol. An
    /// infrastructure failure.
    Unreachable(String),
    /// The call's deadline passed. An infrastructure failure.
    Timeout(String),
}

/// How the interpreter reaches a provider: one blocking call per
/// `provider` step. Implementations are the manifest subprocess host
/// and the session's callback-over-manifest chain.
pub trait Host {
    /// Serve one call, blocking up to its deadline. The outcome carries
    /// the failure table's classification; the caller records the step.
    fn call(&mut self, call: Call<'_>) -> Outcome;

    /// Which transport serves this provider name: `"subprocess"` or
    /// `"callback"`, recorded as the step's `provider_via`.
    fn via(&self, provider: &str) -> &'static str;
}
