//! Generated from the vendored protocol subset; maintained as source.

pub mod accessibility;
pub mod backend;
pub mod browser;
pub mod css;
pub mod dom;
pub mod emulation;
pub mod fetch;
pub mod input;
pub mod log;
pub mod lp;
pub mod network;
pub mod page;
pub mod runtime;
pub mod security;
pub mod service_worker;
pub mod storage;
pub mod target;

/// A protocol command: its method name, the parameters it is sent with
/// (`Self`), and what it returns. A struct's `Default` is a construction
/// base for `..Default::default()` only: it names no valid command, and
/// required fields are still the caller's to set.
pub trait Command: serde::Serialize {
    const METHOD: &'static str;
    type Returns: serde::de::DeserializeOwned;
}

/// A protocol event and its method name.
pub trait Event: serde::de::DeserializeOwned {
    const METHOD: &'static str;
}
