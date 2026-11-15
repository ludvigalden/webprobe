//! The `Log` domain. Generated from the vendored protocol subset; maintained as source.

use super::{Command, Event};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisableParams {}

impl Command for DisableParams {
    const METHOD: &'static str = "Log.disable";
    type Returns = DisableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisableReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableParams {}

impl Command for EnableParams {
    const METHOD: &'static str = "Log.enable";
    type Returns = EnableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EntryAdded {
    #[serde(rename = "entry")]
    pub entry: LogEntry,
}

impl Event for EntryAdded {
    const METHOD: &'static str = "Log.entryAdded";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LogEntry {
    #[serde(rename = "source")]
    pub source: LogEntrySource,
    #[serde(rename = "level")]
    pub level: LogEntryLevel,
    #[serde(rename = "text")]
    pub text: String,
    #[serde(rename = "category", default, skip_serializing_if = "Option::is_none")]
    pub category: Option<LogEntryCategory>,
    #[serde(rename = "timestamp")]
    pub timestamp: super::runtime::Timestamp,
    #[serde(rename = "url", default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(
        rename = "lineNumber",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub line_number: Option<i64>,
    #[serde(
        rename = "stackTrace",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub stack_trace: Option<super::runtime::StackTrace>,
    #[serde(
        rename = "networkRequestId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub network_request_id: Option<super::network::RequestId>,
    #[serde(rename = "workerId", default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    #[serde(rename = "args", default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<super::runtime::RemoteObject>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum LogEntryCategory {
    #[default]
    #[serde(rename = "cors")]
    Cors,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum LogEntryLevel {
    #[default]
    #[serde(rename = "verbose")]
    Verbose,
    #[serde(rename = "info")]
    Info,
    #[serde(rename = "warning")]
    Warning,
    #[serde(rename = "error")]
    Error,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum LogEntrySource {
    #[default]
    #[serde(rename = "xml")]
    Xml,
    #[serde(rename = "javascript")]
    Javascript,
    #[serde(rename = "network")]
    Network,
    #[serde(rename = "storage")]
    Storage,
    #[serde(rename = "appcache")]
    Appcache,
    #[serde(rename = "rendering")]
    Rendering,
    #[serde(rename = "security")]
    Security,
    #[serde(rename = "deprecation")]
    Deprecation,
    #[serde(rename = "worker")]
    Worker,
    #[serde(rename = "violation")]
    Violation,
    #[serde(rename = "intervention")]
    Intervention,
    #[serde(rename = "recommendation")]
    Recommendation,
    #[serde(rename = "other")]
    Other,
}
