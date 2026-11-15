//! The `Browser` domain. Generated from the vendored protocol subset; maintained as source.

use super::{Command, Event};
use serde::{Deserialize, Serialize};

pub type BrowserContextId = String;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CloseParams {}

impl Command for CloseParams {
    const METHOD: &'static str = "Browser.close";
    type Returns = CloseReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CloseReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DownloadProgress {
    #[serde(rename = "guid")]
    pub guid: String,
    #[serde(rename = "totalBytes")]
    pub total_bytes: f64,
    #[serde(rename = "receivedBytes")]
    pub received_bytes: f64,
    #[serde(rename = "state")]
    pub state: DownloadProgressState,
    #[serde(rename = "filePath", default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
}

impl Event for DownloadProgress {
    const METHOD: &'static str = "Browser.downloadProgress";
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DownloadProgressState {
    #[default]
    #[serde(rename = "inProgress")]
    InProgress,
    #[serde(rename = "completed")]
    Completed,
    #[serde(rename = "canceled")]
    Canceled,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DownloadWillBegin {
    #[serde(rename = "frameId")]
    pub frame_id: super::page::FrameId,
    #[serde(rename = "guid")]
    pub guid: String,
    #[serde(rename = "url")]
    pub url: String,
    #[serde(rename = "suggestedFilename")]
    pub suggested_filename: String,
}

impl Event for DownloadWillBegin {
    const METHOD: &'static str = "Browser.downloadWillBegin";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetVersionParams {}

impl Command for GetVersionParams {
    const METHOD: &'static str = "Browser.getVersion";
    type Returns = GetVersionReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetVersionReturns {
    #[serde(rename = "protocolVersion")]
    pub protocol_version: String,
    #[serde(rename = "product")]
    pub product: String,
    #[serde(rename = "revision")]
    pub revision: String,
    #[serde(rename = "userAgent")]
    pub user_agent: String,
    #[serde(rename = "jsVersion")]
    pub js_version: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetDownloadBehaviorParams {
    #[serde(rename = "behavior")]
    pub behavior: SetDownloadBehaviorParamsBehavior,
    #[serde(
        rename = "browserContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub browser_context_id: Option<BrowserContextId>,
    #[serde(
        rename = "downloadPath",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub download_path: Option<String>,
    #[serde(
        rename = "eventsEnabled",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub events_enabled: Option<bool>,
}

impl Command for SetDownloadBehaviorParams {
    const METHOD: &'static str = "Browser.setDownloadBehavior";
    type Returns = SetDownloadBehaviorReturns;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SetDownloadBehaviorParamsBehavior {
    #[default]
    #[serde(rename = "deny")]
    Deny,
    #[serde(rename = "allow")]
    Allow,
    #[serde(rename = "allowAndName")]
    AllowAndName,
    #[serde(rename = "default")]
    Default,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetDownloadBehaviorReturns {}
