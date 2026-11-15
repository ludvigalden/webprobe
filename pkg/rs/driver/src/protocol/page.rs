//! The `Page` domain. Generated from the vendored protocol subset; maintained as source.

use super::{Command, Event};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AdFrameExplanation {
    #[default]
    #[serde(rename = "ParentIsAd")]
    ParentIsAd,
    #[serde(rename = "CreatedByAdScript")]
    CreatedByAdScript,
    #[serde(rename = "MatchedBlockingRule")]
    MatchedBlockingRule,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AdFrameStatus {
    #[serde(rename = "adFrameType")]
    pub ad_frame_type: AdFrameType,
    #[serde(
        rename = "explanations",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub explanations: Option<Vec<AdFrameExplanation>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AdFrameType {
    #[default]
    #[serde(rename = "none")]
    None,
    #[serde(rename = "child")]
    Child,
    #[serde(rename = "root")]
    Root,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AddScriptToEvaluateOnNewDocumentParams {
    #[serde(rename = "source")]
    pub source: String,
    #[serde(rename = "worldName", default, skip_serializing_if = "Option::is_none")]
    pub world_name: Option<String>,
    #[serde(
        rename = "includeCommandLineAPI",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub include_command_line_api: Option<bool>,
    #[serde(
        rename = "runImmediately",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub run_immediately: Option<bool>,
}

impl Command for AddScriptToEvaluateOnNewDocumentParams {
    const METHOD: &'static str = "Page.addScriptToEvaluateOnNewDocument";
    type Returns = AddScriptToEvaluateOnNewDocumentReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AddScriptToEvaluateOnNewDocumentReturns {
    #[serde(rename = "identifier")]
    pub identifier: ScriptIdentifier,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CaptureScreenshotParams {
    #[serde(rename = "format", default, skip_serializing_if = "Option::is_none")]
    pub format: Option<CaptureScreenshotParamsFormat>,
    #[serde(rename = "quality", default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<i64>,
    #[serde(rename = "clip", default, skip_serializing_if = "Option::is_none")]
    pub clip: Option<Viewport>,
    #[serde(
        rename = "fromSurface",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub from_surface: Option<bool>,
    #[serde(
        rename = "captureBeyondViewport",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub capture_beyond_viewport: Option<bool>,
    #[serde(
        rename = "optimizeForSpeed",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub optimize_for_speed: Option<bool>,
}

impl Command for CaptureScreenshotParams {
    const METHOD: &'static str = "Page.captureScreenshot";
    type Returns = CaptureScreenshotReturns;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CaptureScreenshotParamsFormat {
    #[default]
    #[serde(rename = "jpeg")]
    Jpeg,
    #[serde(rename = "png")]
    Png,
    #[serde(rename = "webp")]
    Webp,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CaptureScreenshotReturns {
    #[serde(rename = "data")]
    pub data: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CloseParams {}

impl Command for CloseParams {
    const METHOD: &'static str = "Page.close";
    type Returns = CloseReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CloseReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CreateIsolatedWorldParams {
    #[serde(rename = "frameId")]
    pub frame_id: FrameId,
    #[serde(rename = "worldName", default, skip_serializing_if = "Option::is_none")]
    pub world_name: Option<String>,
    #[serde(
        rename = "grantUniveralAccess",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub grant_univeral_access: Option<bool>,
    #[serde(
        rename = "contentSecurityPolicy",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub content_security_policy: Option<String>,
}

impl Command for CreateIsolatedWorldParams {
    const METHOD: &'static str = "Page.createIsolatedWorld";
    type Returns = CreateIsolatedWorldReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CreateIsolatedWorldReturns {
    #[serde(rename = "executionContextId")]
    pub execution_context_id: super::runtime::ExecutionContextId,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CrossOriginIsolatedContextType {
    #[default]
    #[serde(rename = "Isolated")]
    Isolated,
    #[serde(rename = "NotIsolated")]
    NotIsolated,
    #[serde(rename = "NotIsolatedFeatureDisabled")]
    NotIsolatedFeatureDisabled,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DialogType {
    #[default]
    #[serde(rename = "alert")]
    Alert,
    #[serde(rename = "confirm")]
    Confirm,
    #[serde(rename = "prompt")]
    Prompt,
    #[serde(rename = "beforeunload")]
    Beforeunload,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DomContentEventFired {
    #[serde(rename = "timestamp")]
    pub timestamp: super::network::MonotonicTime,
}

impl Event for DomContentEventFired {
    const METHOD: &'static str = "Page.domContentEventFired";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableParams {
    #[serde(
        rename = "enableFileChooserOpenedEvent",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub enable_file_chooser_opened_event: Option<bool>,
}

impl Command for EnableParams {
    const METHOD: &'static str = "Page.enable";
    type Returns = EnableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Frame {
    #[serde(rename = "id")]
    pub id: FrameId,
    #[serde(rename = "parentId", default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<FrameId>,
    #[serde(rename = "loaderId")]
    pub loader_id: super::network::LoaderId,
    #[serde(rename = "name", default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "url")]
    pub url: String,
    #[serde(
        rename = "urlFragment",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub url_fragment: Option<String>,
    #[serde(rename = "domainAndRegistry")]
    pub domain_and_registry: String,
    #[serde(rename = "securityOrigin")]
    pub security_origin: String,
    #[serde(
        rename = "securityOriginDetails",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub security_origin_details: Option<SecurityOriginDetails>,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
    #[serde(
        rename = "unreachableUrl",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub unreachable_url: Option<String>,
    #[serde(
        rename = "adFrameStatus",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ad_frame_status: Option<AdFrameStatus>,
    #[serde(rename = "secureContextType")]
    pub secure_context_type: SecureContextType,
    #[serde(rename = "crossOriginIsolatedContextType")]
    pub cross_origin_isolated_context_type: CrossOriginIsolatedContextType,
    #[serde(rename = "gatedAPIFeatures")]
    pub gated_api_features: Vec<GatedApiFeatures>,
}

pub type FrameId = String;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FrameNavigated {
    #[serde(rename = "frame")]
    pub frame: Frame,
    #[serde(rename = "type")]
    pub r#type: NavigationType,
}

impl Event for FrameNavigated {
    const METHOD: &'static str = "Page.frameNavigated";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FrameStartedLoading {
    #[serde(rename = "frameId")]
    pub frame_id: FrameId,
}

impl Event for FrameStartedLoading {
    const METHOD: &'static str = "Page.frameStartedLoading";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FrameStoppedLoading {
    #[serde(rename = "frameId")]
    pub frame_id: FrameId,
}

impl Event for FrameStoppedLoading {
    const METHOD: &'static str = "Page.frameStoppedLoading";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FrameTree {
    #[serde(rename = "frame")]
    pub frame: Frame,
    #[serde(
        rename = "childFrames",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub child_frames: Option<Vec<FrameTree>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum GatedApiFeatures {
    #[default]
    #[serde(rename = "SharedArrayBuffers")]
    SharedArrayBuffers,
    #[serde(rename = "SharedArrayBuffersTransferAllowed")]
    SharedArrayBuffersTransferAllowed,
    #[serde(rename = "PerformanceMeasureMemory")]
    PerformanceMeasureMemory,
    #[serde(rename = "PerformanceProfile")]
    PerformanceProfile,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetFrameTreeParams {}

impl Command for GetFrameTreeParams {
    const METHOD: &'static str = "Page.getFrameTree";
    type Returns = GetFrameTreeReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetFrameTreeReturns {
    #[serde(rename = "frameTree")]
    pub frame_tree: FrameTree,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetLayoutMetricsParams {}

impl Command for GetLayoutMetricsParams {
    const METHOD: &'static str = "Page.getLayoutMetrics";
    type Returns = GetLayoutMetricsReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetLayoutMetricsReturns {
    #[serde(rename = "layoutViewport")]
    pub layout_viewport: LayoutViewport,
    #[serde(rename = "visualViewport")]
    pub visual_viewport: VisualViewport,
    #[serde(rename = "contentSize")]
    pub content_size: super::dom::Rect,
    #[serde(rename = "cssLayoutViewport")]
    pub css_layout_viewport: LayoutViewport,
    #[serde(rename = "cssVisualViewport")]
    pub css_visual_viewport: VisualViewport,
    #[serde(rename = "cssContentSize")]
    pub css_content_size: super::dom::Rect,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetNavigationHistoryParams {}

impl Command for GetNavigationHistoryParams {
    const METHOD: &'static str = "Page.getNavigationHistory";
    type Returns = GetNavigationHistoryReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetNavigationHistoryReturns {
    #[serde(rename = "currentIndex")]
    pub current_index: i64,
    #[serde(rename = "entries")]
    pub entries: Vec<NavigationEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HandleJavaScriptDialogParams {
    #[serde(rename = "accept")]
    pub accept: bool,
    #[serde(
        rename = "promptText",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub prompt_text: Option<String>,
}

impl Command for HandleJavaScriptDialogParams {
    const METHOD: &'static str = "Page.handleJavaScriptDialog";
    type Returns = HandleJavaScriptDialogReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HandleJavaScriptDialogReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct JavascriptDialogOpening {
    #[serde(rename = "url")]
    pub url: String,
    #[serde(rename = "frameId")]
    pub frame_id: FrameId,
    #[serde(rename = "message")]
    pub message: String,
    #[serde(rename = "type")]
    pub r#type: DialogType,
    #[serde(rename = "hasBrowserHandler")]
    pub has_browser_handler: bool,
    #[serde(
        rename = "defaultPrompt",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub default_prompt: Option<String>,
}

impl Event for JavascriptDialogOpening {
    const METHOD: &'static str = "Page.javascriptDialogOpening";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LayoutViewport {
    #[serde(rename = "pageX")]
    pub page_x: i64,
    #[serde(rename = "pageY")]
    pub page_y: i64,
    #[serde(rename = "clientWidth")]
    pub client_width: i64,
    #[serde(rename = "clientHeight")]
    pub client_height: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LifecycleEvent {
    #[serde(rename = "frameId")]
    pub frame_id: FrameId,
    #[serde(rename = "loaderId")]
    pub loader_id: super::network::LoaderId,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "timestamp")]
    pub timestamp: super::network::MonotonicTime,
}

impl Event for LifecycleEvent {
    const METHOD: &'static str = "Page.lifecycleEvent";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LoadEventFired {
    #[serde(rename = "timestamp")]
    pub timestamp: super::network::MonotonicTime,
}

impl Event for LoadEventFired {
    const METHOD: &'static str = "Page.loadEventFired";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NavigateParams {
    #[serde(rename = "url")]
    pub url: String,
    #[serde(rename = "referrer", default, skip_serializing_if = "Option::is_none")]
    pub referrer: Option<String>,
    #[serde(
        rename = "transitionType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub transition_type: Option<TransitionType>,
    #[serde(rename = "frameId", default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<FrameId>,
    #[serde(
        rename = "referrerPolicy",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub referrer_policy: Option<ReferrerPolicy>,
}

impl Command for NavigateParams {
    const METHOD: &'static str = "Page.navigate";
    type Returns = NavigateReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NavigateReturns {
    #[serde(rename = "frameId")]
    pub frame_id: FrameId,
    #[serde(rename = "loaderId", default, skip_serializing_if = "Option::is_none")]
    pub loader_id: Option<super::network::LoaderId>,
    #[serde(rename = "errorText", default, skip_serializing_if = "Option::is_none")]
    pub error_text: Option<String>,
    #[serde(
        rename = "isDownload",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub is_download: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NavigateToHistoryEntryParams {
    #[serde(rename = "entryId")]
    pub entry_id: i64,
}

impl Command for NavigateToHistoryEntryParams {
    const METHOD: &'static str = "Page.navigateToHistoryEntry";
    type Returns = NavigateToHistoryEntryReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NavigateToHistoryEntryReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NavigatedWithinDocument {
    #[serde(rename = "frameId")]
    pub frame_id: FrameId,
    #[serde(rename = "url")]
    pub url: String,
    #[serde(rename = "navigationType")]
    pub navigation_type: NavigatedWithinDocumentNavigationType,
}

impl Event for NavigatedWithinDocument {
    const METHOD: &'static str = "Page.navigatedWithinDocument";
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum NavigatedWithinDocumentNavigationType {
    #[default]
    #[serde(rename = "fragment")]
    Fragment,
    #[serde(rename = "historyApi")]
    HistoryApi,
    #[serde(rename = "other")]
    Other,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NavigationEntry {
    #[serde(rename = "id")]
    pub id: i64,
    #[serde(rename = "url")]
    pub url: String,
    #[serde(rename = "userTypedURL")]
    pub user_typed_url: String,
    #[serde(rename = "title")]
    pub title: String,
    #[serde(rename = "transitionType")]
    pub transition_type: TransitionType,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum NavigationType {
    #[default]
    #[serde(rename = "Navigation")]
    Navigation,
    #[serde(rename = "BackForwardCacheRestore")]
    BackForwardCacheRestore,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ReferrerPolicy {
    #[default]
    #[serde(rename = "noReferrer")]
    NoReferrer,
    #[serde(rename = "noReferrerWhenDowngrade")]
    NoReferrerWhenDowngrade,
    #[serde(rename = "origin")]
    Origin,
    #[serde(rename = "originWhenCrossOrigin")]
    OriginWhenCrossOrigin,
    #[serde(rename = "sameOrigin")]
    SameOrigin,
    #[serde(rename = "strictOrigin")]
    StrictOrigin,
    #[serde(rename = "strictOriginWhenCrossOrigin")]
    StrictOriginWhenCrossOrigin,
    #[serde(rename = "unsafeUrl")]
    UnsafeUrl,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ReloadParams {
    #[serde(
        rename = "ignoreCache",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ignore_cache: Option<bool>,
    #[serde(
        rename = "scriptToEvaluateOnLoad",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub script_to_evaluate_on_load: Option<String>,
    #[serde(rename = "loaderId", default, skip_serializing_if = "Option::is_none")]
    pub loader_id: Option<super::network::LoaderId>,
}

impl Command for ReloadParams {
    const METHOD: &'static str = "Page.reload";
    type Returns = ReloadReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ReloadReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RemoveScriptToEvaluateOnNewDocumentParams {
    #[serde(rename = "identifier")]
    pub identifier: ScriptIdentifier,
}

impl Command for RemoveScriptToEvaluateOnNewDocumentParams {
    const METHOD: &'static str = "Page.removeScriptToEvaluateOnNewDocument";
    type Returns = RemoveScriptToEvaluateOnNewDocumentReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RemoveScriptToEvaluateOnNewDocumentReturns {}

pub type ScriptIdentifier = String;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SecureContextType {
    #[default]
    #[serde(rename = "Secure")]
    Secure,
    #[serde(rename = "SecureLocalhost")]
    SecureLocalhost,
    #[serde(rename = "InsecureScheme")]
    InsecureScheme,
    #[serde(rename = "InsecureAncestor")]
    InsecureAncestor,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SecurityOriginDetails {
    #[serde(rename = "isLocalhost")]
    pub is_localhost: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetLifecycleEventsEnabledParams {
    #[serde(rename = "enabled")]
    pub enabled: bool,
}

impl Command for SetLifecycleEventsEnabledParams {
    const METHOD: &'static str = "Page.setLifecycleEventsEnabled";
    type Returns = SetLifecycleEventsEnabledReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetLifecycleEventsEnabledReturns {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TransitionType {
    #[default]
    #[serde(rename = "link")]
    Link,
    #[serde(rename = "typed")]
    Typed,
    #[serde(rename = "address_bar")]
    AddressBar,
    #[serde(rename = "auto_bookmark")]
    AutoBookmark,
    #[serde(rename = "auto_subframe")]
    AutoSubframe,
    #[serde(rename = "manual_subframe")]
    ManualSubframe,
    #[serde(rename = "generated")]
    Generated,
    #[serde(rename = "auto_toplevel")]
    AutoToplevel,
    #[serde(rename = "form_submit")]
    FormSubmit,
    #[serde(rename = "reload")]
    Reload,
    #[serde(rename = "keyword")]
    Keyword,
    #[serde(rename = "keyword_generated")]
    KeywordGenerated,
    #[serde(rename = "other")]
    Other,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Viewport {
    #[serde(rename = "x")]
    pub x: f64,
    #[serde(rename = "y")]
    pub y: f64,
    #[serde(rename = "width")]
    pub width: f64,
    #[serde(rename = "height")]
    pub height: f64,
    #[serde(rename = "scale")]
    pub scale: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VisualViewport {
    #[serde(rename = "offsetX")]
    pub offset_x: f64,
    #[serde(rename = "offsetY")]
    pub offset_y: f64,
    #[serde(rename = "pageX")]
    pub page_x: f64,
    #[serde(rename = "pageY")]
    pub page_y: f64,
    #[serde(rename = "clientWidth")]
    pub client_width: f64,
    #[serde(rename = "clientHeight")]
    pub client_height: f64,
    #[serde(rename = "scale")]
    pub scale: f64,
    #[serde(rename = "zoom", default, skip_serializing_if = "Option::is_none")]
    pub zoom: Option<f64>,
}
