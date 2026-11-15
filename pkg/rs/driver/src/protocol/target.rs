//! The `Target` domain. Generated from the vendored protocol subset; maintained as source.

use super::{Command, Event};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AttachToTargetParams {
    #[serde(rename = "targetId")]
    pub target_id: TargetId,
    #[serde(rename = "flatten", default, skip_serializing_if = "Option::is_none")]
    pub flatten: Option<bool>,
}

impl Command for AttachToTargetParams {
    const METHOD: &'static str = "Target.attachToTarget";
    type Returns = AttachToTargetReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AttachToTargetReturns {
    #[serde(rename = "sessionId")]
    pub session_id: SessionId,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AttachedToTarget {
    #[serde(rename = "sessionId")]
    pub session_id: SessionId,
    #[serde(rename = "targetInfo")]
    pub target_info: TargetInfo,
    #[serde(rename = "waitingForDebugger")]
    pub waiting_for_debugger: bool,
}

impl Event for AttachedToTarget {
    const METHOD: &'static str = "Target.attachedToTarget";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CloseTargetParams {
    #[serde(rename = "targetId")]
    pub target_id: TargetId,
}

impl Command for CloseTargetParams {
    const METHOD: &'static str = "Target.closeTarget";
    type Returns = CloseTargetReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CloseTargetReturns {
    #[serde(rename = "success")]
    pub success: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CreateBrowserContextParams {
    #[serde(
        rename = "disposeOnDetach",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub dispose_on_detach: Option<bool>,
    #[serde(
        rename = "proxyServer",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub proxy_server: Option<String>,
    #[serde(
        rename = "proxyBypassList",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub proxy_bypass_list: Option<String>,
    #[serde(
        rename = "originsWithUniversalNetworkAccess",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub origins_with_universal_network_access: Option<Vec<String>>,
}

impl Command for CreateBrowserContextParams {
    const METHOD: &'static str = "Target.createBrowserContext";
    type Returns = CreateBrowserContextReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CreateBrowserContextReturns {
    #[serde(rename = "browserContextId")]
    pub browser_context_id: super::browser::BrowserContextId,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CreateTargetParams {
    #[serde(rename = "url")]
    pub url: String,
    #[serde(rename = "left", default, skip_serializing_if = "Option::is_none")]
    pub left: Option<i64>,
    #[serde(rename = "top", default, skip_serializing_if = "Option::is_none")]
    pub top: Option<i64>,
    #[serde(rename = "width", default, skip_serializing_if = "Option::is_none")]
    pub width: Option<i64>,
    #[serde(rename = "height", default, skip_serializing_if = "Option::is_none")]
    pub height: Option<i64>,
    #[serde(
        rename = "windowState",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub window_state: Option<WindowState>,
    #[serde(
        rename = "browserContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub browser_context_id: Option<super::browser::BrowserContextId>,
    #[serde(
        rename = "enableBeginFrameControl",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub enable_begin_frame_control: Option<bool>,
    #[serde(rename = "newWindow", default, skip_serializing_if = "Option::is_none")]
    pub new_window: Option<bool>,
    #[serde(
        rename = "background",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub background: Option<bool>,
    #[serde(rename = "forTab", default, skip_serializing_if = "Option::is_none")]
    pub for_tab: Option<bool>,
    #[serde(rename = "hidden", default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    #[serde(rename = "focus", default, skip_serializing_if = "Option::is_none")]
    pub focus: Option<bool>,
}

impl Command for CreateTargetParams {
    const METHOD: &'static str = "Target.createTarget";
    type Returns = CreateTargetReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CreateTargetReturns {
    #[serde(rename = "targetId")]
    pub target_id: TargetId,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DetachedFromTarget {
    #[serde(rename = "sessionId")]
    pub session_id: SessionId,
    #[serde(rename = "targetId", default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<TargetId>,
}

impl Event for DetachedFromTarget {
    const METHOD: &'static str = "Target.detachedFromTarget";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisposeBrowserContextParams {
    #[serde(rename = "browserContextId")]
    pub browser_context_id: super::browser::BrowserContextId,
}

impl Command for DisposeBrowserContextParams {
    const METHOD: &'static str = "Target.disposeBrowserContext";
    type Returns = DisposeBrowserContextReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisposeBrowserContextReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FilterEntry {
    #[serde(rename = "exclude", default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<bool>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetTargetsParams {
    #[serde(rename = "filter", default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<TargetFilter>,
}

impl Command for GetTargetsParams {
    const METHOD: &'static str = "Target.getTargets";
    type Returns = GetTargetsReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetTargetsReturns {
    #[serde(rename = "targetInfos")]
    pub target_infos: Vec<TargetInfo>,
}

pub type SessionId = String;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetAutoAttachParams {
    #[serde(rename = "autoAttach")]
    pub auto_attach: bool,
    #[serde(rename = "waitForDebuggerOnStart")]
    pub wait_for_debugger_on_start: bool,
    #[serde(rename = "flatten", default, skip_serializing_if = "Option::is_none")]
    pub flatten: Option<bool>,
    #[serde(rename = "filter", default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<TargetFilter>,
}

impl Command for SetAutoAttachParams {
    const METHOD: &'static str = "Target.setAutoAttach";
    type Returns = SetAutoAttachReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetAutoAttachReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetDiscoverTargetsParams {
    #[serde(rename = "discover")]
    pub discover: bool,
    #[serde(rename = "filter", default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<TargetFilter>,
}

impl Command for SetDiscoverTargetsParams {
    const METHOD: &'static str = "Target.setDiscoverTargets";
    type Returns = SetDiscoverTargetsReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetDiscoverTargetsReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TargetCreated {
    #[serde(rename = "targetInfo")]
    pub target_info: TargetInfo,
}

impl Event for TargetCreated {
    const METHOD: &'static str = "Target.targetCreated";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TargetDestroyed {
    #[serde(rename = "targetId")]
    pub target_id: TargetId,
}

impl Event for TargetDestroyed {
    const METHOD: &'static str = "Target.targetDestroyed";
}

pub type TargetFilter = Vec<FilterEntry>;

pub type TargetId = String;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TargetInfo {
    #[serde(rename = "targetId")]
    pub target_id: TargetId,
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(rename = "title")]
    pub title: String,
    #[serde(rename = "url")]
    pub url: String,
    #[serde(rename = "attached")]
    pub attached: bool,
    #[serde(rename = "parentId", default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<TargetId>,
    #[serde(rename = "openerId", default, skip_serializing_if = "Option::is_none")]
    pub opener_id: Option<TargetId>,
    #[serde(rename = "canAccessOpener")]
    pub can_access_opener: bool,
    #[serde(
        rename = "openerFrameId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub opener_frame_id: Option<super::page::FrameId>,
    #[serde(
        rename = "parentFrameId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_frame_id: Option<super::page::FrameId>,
    #[serde(
        rename = "browserContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub browser_context_id: Option<super::browser::BrowserContextId>,
    #[serde(rename = "subtype", default, skip_serializing_if = "Option::is_none")]
    pub subtype: Option<String>,
    #[serde(
        rename = "embedderData",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub embedder_data: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TargetInfoChanged {
    #[serde(rename = "targetInfo")]
    pub target_info: TargetInfo,
}

impl Event for TargetInfoChanged {
    const METHOD: &'static str = "Target.targetInfoChanged";
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum WindowState {
    #[default]
    #[serde(rename = "normal")]
    Normal,
    #[serde(rename = "minimized")]
    Minimized,
    #[serde(rename = "maximized")]
    Maximized,
    #[serde(rename = "fullscreen")]
    Fullscreen,
}
