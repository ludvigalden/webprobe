//! The `Network` domain. Generated from the vendored protocol subset; maintained as source.

use super::{Command, Event};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AdAncestry {
    #[serde(rename = "ancestryChain")]
    pub ancestry_chain: Vec<AdScriptIdentifier>,
    #[serde(
        rename = "rootScriptFilterlistRule",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub root_script_filterlist_rule: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AdProvenance {
    #[serde(
        rename = "filterlistRule",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub filterlist_rule: Option<String>,
    #[serde(
        rename = "adScriptAncestry",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ad_script_ancestry: Option<AdAncestry>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AdScriptIdentifier {
    #[serde(rename = "scriptId")]
    pub script_id: super::runtime::ScriptId,
    #[serde(rename = "debuggerId")]
    pub debugger_id: super::runtime::UniqueDebuggerId,
    #[serde(rename = "name")]
    pub name: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AlternateProtocolUsage {
    #[default]
    #[serde(rename = "alternativeJobWonWithoutRace")]
    AlternativeJobWonWithoutRace,
    #[serde(rename = "alternativeJobWonRace")]
    AlternativeJobWonRace,
    #[serde(rename = "mainJobWonRace")]
    MainJobWonRace,
    #[serde(rename = "mappingMissing")]
    MappingMissing,
    #[serde(rename = "broken")]
    Broken,
    #[serde(rename = "dnsAlpnH3JobWonWithoutRace")]
    DnsAlpnH3JobWonWithoutRace,
    #[serde(rename = "dnsAlpnH3JobWonRace")]
    DnsAlpnH3JobWonRace,
    #[serde(rename = "unspecifiedReason")]
    UnspecifiedReason,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum BlockedReason {
    #[default]
    #[serde(rename = "other")]
    Other,
    #[serde(rename = "csp")]
    Csp,
    #[serde(rename = "mixed-content")]
    MixedContent,
    #[serde(rename = "origin")]
    Origin,
    #[serde(rename = "inspector")]
    Inspector,
    #[serde(rename = "integrity")]
    Integrity,
    #[serde(rename = "subresource-filter")]
    SubresourceFilter,
    #[serde(rename = "content-type")]
    ContentType,
    #[serde(rename = "coep-frame-resource-needs-coep-header")]
    CoepFrameResourceNeedsCoepHeader,
    #[serde(rename = "coop-sandboxed-iframe-cannot-navigate-to-coop-page")]
    CoopSandboxedIframeCannotNavigateToCoopPage,
    #[serde(rename = "corp-not-same-origin")]
    CorpNotSameOrigin,
    #[serde(rename = "corp-not-same-origin-after-defaulted-to-same-origin-by-coep")]
    CorpNotSameOriginAfterDefaultedToSameOriginByCoep,
    #[serde(rename = "corp-not-same-origin-after-defaulted-to-same-origin-by-dip")]
    CorpNotSameOriginAfterDefaultedToSameOriginByDip,
    #[serde(rename = "corp-not-same-origin-after-defaulted-to-same-origin-by-coep-and-dip")]
    CorpNotSameOriginAfterDefaultedToSameOriginByCoepAndDip,
    #[serde(rename = "corp-not-same-site")]
    CorpNotSameSite,
    #[serde(rename = "sri-message-signature-mismatch")]
    SriMessageSignatureMismatch,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CertificateTransparencyCompliance {
    #[default]
    #[serde(rename = "unknown")]
    Unknown,
    #[serde(rename = "not-compliant")]
    NotCompliant,
    #[serde(rename = "compliant")]
    Compliant,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClearBrowserCookiesParams {}

impl Command for ClearBrowserCookiesParams {
    const METHOD: &'static str = "Network.clearBrowserCookies";
    type Returns = ClearBrowserCookiesReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClearBrowserCookiesReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Cookie {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "value")]
    pub value: String,
    #[serde(rename = "domain")]
    pub domain: String,
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "expires")]
    pub expires: f64,
    #[serde(rename = "size")]
    pub size: i64,
    #[serde(rename = "httpOnly")]
    pub http_only: bool,
    #[serde(rename = "secure")]
    pub secure: bool,
    #[serde(rename = "session")]
    pub session: bool,
    #[serde(rename = "sameSite", default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<CookieSameSite>,
    #[serde(rename = "priority")]
    pub priority: CookiePriority,
    #[serde(rename = "sourceScheme")]
    pub source_scheme: CookieSourceScheme,
    #[serde(rename = "sourcePort")]
    pub source_port: i64,
    #[serde(
        rename = "partitionKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub partition_key: Option<CookiePartitionKey>,
    #[serde(
        rename = "partitionKeyOpaque",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub partition_key_opaque: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CookieParam {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "value")]
    pub value: String,
    #[serde(rename = "url", default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(rename = "domain", default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(rename = "path", default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "secure", default, skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    #[serde(rename = "httpOnly", default, skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
    #[serde(rename = "sameSite", default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<CookieSameSite>,
    #[serde(rename = "expires", default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<TimeSinceEpoch>,
    #[serde(rename = "priority", default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<CookiePriority>,
    #[serde(
        rename = "sourceScheme",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub source_scheme: Option<CookieSourceScheme>,
    #[serde(
        rename = "sourcePort",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub source_port: Option<i64>,
    #[serde(
        rename = "partitionKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub partition_key: Option<CookiePartitionKey>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CookiePartitionKey {
    #[serde(rename = "topLevelSite")]
    pub top_level_site: String,
    #[serde(rename = "hasCrossSiteAncestor")]
    pub has_cross_site_ancestor: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CookiePriority {
    #[default]
    #[serde(rename = "Low")]
    Low,
    #[serde(rename = "Medium")]
    Medium,
    #[serde(rename = "High")]
    High,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CookieSameSite {
    #[default]
    #[serde(rename = "Strict")]
    Strict,
    #[serde(rename = "Lax")]
    Lax,
    #[serde(rename = "None")]
    None,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CookieSourceScheme {
    #[default]
    #[serde(rename = "Unset")]
    Unset,
    #[serde(rename = "NonSecure")]
    NonSecure,
    #[serde(rename = "Secure")]
    Secure,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CorsError {
    #[default]
    #[serde(rename = "DisallowedByMode")]
    DisallowedByMode,
    #[serde(rename = "InvalidResponse")]
    InvalidResponse,
    #[serde(rename = "WildcardOriginNotAllowed")]
    WildcardOriginNotAllowed,
    #[serde(rename = "MissingAllowOriginHeader")]
    MissingAllowOriginHeader,
    #[serde(rename = "MultipleAllowOriginValues")]
    MultipleAllowOriginValues,
    #[serde(rename = "InvalidAllowOriginValue")]
    InvalidAllowOriginValue,
    #[serde(rename = "AllowOriginMismatch")]
    AllowOriginMismatch,
    #[serde(rename = "InvalidAllowCredentials")]
    InvalidAllowCredentials,
    #[serde(rename = "CorsDisabledScheme")]
    CorsDisabledScheme,
    #[serde(rename = "PreflightInvalidStatus")]
    PreflightInvalidStatus,
    #[serde(rename = "PreflightDisallowedRedirect")]
    PreflightDisallowedRedirect,
    #[serde(rename = "PreflightWildcardOriginNotAllowed")]
    PreflightWildcardOriginNotAllowed,
    #[serde(rename = "PreflightMissingAllowOriginHeader")]
    PreflightMissingAllowOriginHeader,
    #[serde(rename = "PreflightMultipleAllowOriginValues")]
    PreflightMultipleAllowOriginValues,
    #[serde(rename = "PreflightInvalidAllowOriginValue")]
    PreflightInvalidAllowOriginValue,
    #[serde(rename = "PreflightAllowOriginMismatch")]
    PreflightAllowOriginMismatch,
    #[serde(rename = "PreflightInvalidAllowCredentials")]
    PreflightInvalidAllowCredentials,
    #[serde(rename = "PreflightMissingAllowExternal")]
    PreflightMissingAllowExternal,
    #[serde(rename = "PreflightInvalidAllowExternal")]
    PreflightInvalidAllowExternal,
    #[serde(rename = "InvalidAllowMethodsPreflightResponse")]
    InvalidAllowMethodsPreflightResponse,
    #[serde(rename = "InvalidAllowHeadersPreflightResponse")]
    InvalidAllowHeadersPreflightResponse,
    #[serde(rename = "MethodDisallowedByPreflightResponse")]
    MethodDisallowedByPreflightResponse,
    #[serde(rename = "HeaderDisallowedByPreflightResponse")]
    HeaderDisallowedByPreflightResponse,
    #[serde(rename = "RedirectContainsCredentials")]
    RedirectContainsCredentials,
    #[serde(rename = "InsecureLocalNetwork")]
    InsecureLocalNetwork,
    #[serde(rename = "InvalidLocalNetworkAccess")]
    InvalidLocalNetworkAccess,
    #[serde(rename = "NoCorsRedirectModeNotFollow")]
    NoCorsRedirectModeNotFollow,
    #[serde(rename = "LocalNetworkAccessPermissionDenied")]
    LocalNetworkAccessPermissionDenied,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CorsErrorStatus {
    #[serde(rename = "corsError")]
    pub cors_error: CorsError,
    #[serde(rename = "failedParameter")]
    pub failed_parameter: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DeleteCookiesParams {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "url", default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(rename = "domain", default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(rename = "path", default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(
        rename = "partitionKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub partition_key: Option<CookiePartitionKey>,
}

impl Command for DeleteCookiesParams {
    const METHOD: &'static str = "Network.deleteCookies";
    type Returns = DeleteCookiesReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DeleteCookiesReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisableParams {}

impl Command for DisableParams {
    const METHOD: &'static str = "Network.disable";
    type Returns = DisableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisableReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableParams {
    #[serde(
        rename = "maxTotalBufferSize",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub max_total_buffer_size: Option<i64>,
    #[serde(
        rename = "maxResourceBufferSize",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub max_resource_buffer_size: Option<i64>,
    #[serde(
        rename = "maxPostDataSize",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub max_post_data_size: Option<i64>,
    #[serde(
        rename = "reportDirectSocketTraffic",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub report_direct_socket_traffic: Option<bool>,
    #[serde(
        rename = "enableDurableMessages",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub enable_durable_messages: Option<bool>,
}

impl Command for EnableParams {
    const METHOD: &'static str = "Network.enable";
    type Returns = EnableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableReturns {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ErrorReason {
    #[default]
    #[serde(rename = "Failed")]
    Failed,
    #[serde(rename = "Aborted")]
    Aborted,
    #[serde(rename = "TimedOut")]
    TimedOut,
    #[serde(rename = "AccessDenied")]
    AccessDenied,
    #[serde(rename = "ConnectionClosed")]
    ConnectionClosed,
    #[serde(rename = "ConnectionReset")]
    ConnectionReset,
    #[serde(rename = "ConnectionRefused")]
    ConnectionRefused,
    #[serde(rename = "ConnectionAborted")]
    ConnectionAborted,
    #[serde(rename = "ConnectionFailed")]
    ConnectionFailed,
    #[serde(rename = "NameNotResolved")]
    NameNotResolved,
    #[serde(rename = "InternetDisconnected")]
    InternetDisconnected,
    #[serde(rename = "AddressUnreachable")]
    AddressUnreachable,
    #[serde(rename = "BlockedByClient")]
    BlockedByClient,
    #[serde(rename = "BlockedByResponse")]
    BlockedByResponse,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetCookiesParams {
    #[serde(rename = "urls", default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<Vec<String>>,
}

impl Command for GetCookiesParams {
    const METHOD: &'static str = "Network.getCookies";
    type Returns = GetCookiesReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetCookiesReturns {
    #[serde(rename = "cookies")]
    pub cookies: Vec<Cookie>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetResponseBodyParams {
    #[serde(rename = "requestId")]
    pub request_id: RequestId,
}

impl Command for GetResponseBodyParams {
    const METHOD: &'static str = "Network.getResponseBody";
    type Returns = GetResponseBodyReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetResponseBodyReturns {
    #[serde(rename = "body")]
    pub body: String,
    #[serde(rename = "base64Encoded")]
    pub base64_encoded: bool,
}

pub type Headers = serde_json::Value;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Initiator {
    #[serde(rename = "type")]
    pub r#type: InitiatorType,
    #[serde(rename = "stack", default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<super::runtime::StackTrace>,
    #[serde(rename = "url", default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(
        rename = "lineNumber",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub line_number: Option<f64>,
    #[serde(
        rename = "columnNumber",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub column_number: Option<f64>,
    #[serde(rename = "requestId", default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum InitiatorType {
    #[default]
    #[serde(rename = "parser")]
    Parser,
    #[serde(rename = "script")]
    Script,
    #[serde(rename = "preload")]
    Preload,
    #[serde(rename = "SignedExchange")]
    SignedExchange,
    #[serde(rename = "preflight")]
    Preflight,
    #[serde(rename = "FedCM")]
    FedCm,
    #[serde(rename = "other")]
    Other,
}

pub type LoaderId = String;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LoadingFailed {
    #[serde(rename = "requestId")]
    pub request_id: RequestId,
    #[serde(rename = "timestamp")]
    pub timestamp: MonotonicTime,
    #[serde(rename = "type")]
    pub r#type: ResourceType,
    #[serde(rename = "errorText")]
    pub error_text: String,
    #[serde(rename = "canceled", default, skip_serializing_if = "Option::is_none")]
    pub canceled: Option<bool>,
    #[serde(
        rename = "blockedReason",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub blocked_reason: Option<BlockedReason>,
    #[serde(
        rename = "corsErrorStatus",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub cors_error_status: Option<CorsErrorStatus>,
}

impl Event for LoadingFailed {
    const METHOD: &'static str = "Network.loadingFailed";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LoadingFinished {
    #[serde(rename = "requestId")]
    pub request_id: RequestId,
    #[serde(rename = "timestamp")]
    pub timestamp: MonotonicTime,
    #[serde(rename = "encodedDataLength")]
    pub encoded_data_length: f64,
}

impl Event for LoadingFinished {
    const METHOD: &'static str = "Network.loadingFinished";
}

pub type MonotonicTime = f64;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PostDataEntry {
    #[serde(rename = "bytes", default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RenderBlockingBehavior {
    #[default]
    #[serde(rename = "Blocking")]
    Blocking,
    #[serde(rename = "InBodyParserBlocking")]
    InBodyParserBlocking,
    #[serde(rename = "NonBlocking")]
    NonBlocking,
    #[serde(rename = "NonBlockingDynamic")]
    NonBlockingDynamic,
    #[serde(rename = "PotentiallyBlocking")]
    PotentiallyBlocking,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Request {
    #[serde(rename = "url")]
    pub url: String,
    #[serde(
        rename = "urlFragment",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub url_fragment: Option<String>,
    #[serde(rename = "method")]
    pub method: String,
    #[serde(rename = "headers")]
    pub headers: Headers,
    #[serde(rename = "postData", default, skip_serializing_if = "Option::is_none")]
    pub post_data: Option<String>,
    #[serde(
        rename = "hasPostData",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub has_post_data: Option<bool>,
    #[serde(
        rename = "postDataEntries",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub post_data_entries: Option<Vec<PostDataEntry>>,
    #[serde(
        rename = "mixedContentType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub mixed_content_type: Option<super::security::MixedContentType>,
    #[serde(rename = "initialPriority")]
    pub initial_priority: ResourcePriority,
    #[serde(rename = "referrerPolicy")]
    pub referrer_policy: RequestReferrerPolicy,
    #[serde(
        rename = "isLinkPreload",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub is_link_preload: Option<bool>,
    #[serde(
        rename = "trustTokenParams",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub trust_token_params: Option<TrustTokenParams>,
    #[serde(
        rename = "isSameSite",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub is_same_site: Option<bool>,
    #[serde(
        rename = "isAdRelated",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub is_ad_related: Option<bool>,
}

pub type RequestId = String;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RequestReferrerPolicy {
    #[default]
    #[serde(rename = "unsafe-url")]
    UnsafeUrl,
    #[serde(rename = "no-referrer-when-downgrade")]
    NoReferrerWhenDowngrade,
    #[serde(rename = "no-referrer")]
    NoReferrer,
    #[serde(rename = "origin")]
    Origin,
    #[serde(rename = "origin-when-cross-origin")]
    OriginWhenCrossOrigin,
    #[serde(rename = "same-origin")]
    SameOrigin,
    #[serde(rename = "strict-origin")]
    StrictOrigin,
    #[serde(rename = "strict-origin-when-cross-origin")]
    StrictOriginWhenCrossOrigin,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RequestWillBeSent {
    #[serde(rename = "requestId")]
    pub request_id: RequestId,
    #[serde(rename = "loaderId")]
    pub loader_id: LoaderId,
    #[serde(rename = "documentURL")]
    pub document_url: String,
    #[serde(rename = "request")]
    pub request: Request,
    #[serde(rename = "timestamp")]
    pub timestamp: MonotonicTime,
    #[serde(rename = "wallTime")]
    pub wall_time: TimeSinceEpoch,
    #[serde(rename = "initiator")]
    pub initiator: Initiator,
    #[serde(rename = "redirectHasExtraInfo")]
    pub redirect_has_extra_info: bool,
    #[serde(
        rename = "redirectResponse",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub redirect_response: Option<Response>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<ResourceType>,
    #[serde(rename = "frameId", default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<super::page::FrameId>,
    #[serde(
        rename = "hasUserGesture",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub has_user_gesture: Option<bool>,
    #[serde(
        rename = "renderBlockingBehavior",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub render_blocking_behavior: Option<RenderBlockingBehavior>,
}

impl Event for RequestWillBeSent {
    const METHOD: &'static str = "Network.requestWillBeSent";
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ResourcePriority {
    #[default]
    #[serde(rename = "VeryLow")]
    VeryLow,
    #[serde(rename = "Low")]
    Low,
    #[serde(rename = "Medium")]
    Medium,
    #[serde(rename = "High")]
    High,
    #[serde(rename = "VeryHigh")]
    VeryHigh,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ResourceTiming {
    #[serde(rename = "requestTime")]
    pub request_time: f64,
    #[serde(rename = "proxyStart")]
    pub proxy_start: f64,
    #[serde(rename = "proxyEnd")]
    pub proxy_end: f64,
    #[serde(rename = "dnsStart")]
    pub dns_start: f64,
    #[serde(rename = "dnsEnd")]
    pub dns_end: f64,
    #[serde(rename = "connectStart")]
    pub connect_start: f64,
    #[serde(rename = "connectEnd")]
    pub connect_end: f64,
    #[serde(rename = "sslStart")]
    pub ssl_start: f64,
    #[serde(rename = "sslEnd")]
    pub ssl_end: f64,
    #[serde(rename = "workerStart")]
    pub worker_start: f64,
    #[serde(rename = "workerReady")]
    pub worker_ready: f64,
    #[serde(rename = "workerFetchStart")]
    pub worker_fetch_start: f64,
    #[serde(rename = "workerRespondWithSettled")]
    pub worker_respond_with_settled: f64,
    #[serde(
        rename = "workerRouterEvaluationStart",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub worker_router_evaluation_start: Option<f64>,
    #[serde(
        rename = "workerCacheLookupStart",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub worker_cache_lookup_start: Option<f64>,
    #[serde(rename = "sendStart")]
    pub send_start: f64,
    #[serde(rename = "sendEnd")]
    pub send_end: f64,
    #[serde(rename = "pushStart")]
    pub push_start: f64,
    #[serde(rename = "pushEnd")]
    pub push_end: f64,
    #[serde(rename = "receiveHeadersStart")]
    pub receive_headers_start: f64,
    #[serde(rename = "receiveHeadersEnd")]
    pub receive_headers_end: f64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ResourceType {
    #[default]
    #[serde(rename = "Document")]
    Document,
    #[serde(rename = "Stylesheet")]
    Stylesheet,
    #[serde(rename = "Image")]
    Image,
    #[serde(rename = "Media")]
    Media,
    #[serde(rename = "Font")]
    Font,
    #[serde(rename = "Script")]
    Script,
    #[serde(rename = "TextTrack")]
    TextTrack,
    #[serde(rename = "XHR")]
    Xhr,
    #[serde(rename = "Fetch")]
    Fetch,
    #[serde(rename = "Prefetch")]
    Prefetch,
    #[serde(rename = "EventSource")]
    EventSource,
    #[serde(rename = "WebSocket")]
    WebSocket,
    #[serde(rename = "Manifest")]
    Manifest,
    #[serde(rename = "SignedExchange")]
    SignedExchange,
    #[serde(rename = "Ping")]
    Ping,
    #[serde(rename = "CSPViolationReport")]
    CspViolationReport,
    #[serde(rename = "Preflight")]
    Preflight,
    #[serde(rename = "FedCM")]
    FedCm,
    #[serde(rename = "Other")]
    Other,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Response {
    #[serde(rename = "url")]
    pub url: String,
    #[serde(rename = "status")]
    pub status: i64,
    #[serde(rename = "statusText")]
    pub status_text: String,
    #[serde(rename = "headers")]
    pub headers: Headers,
    #[serde(
        rename = "headersText",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub headers_text: Option<String>,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
    #[serde(rename = "charset")]
    pub charset: String,
    #[serde(
        rename = "requestHeaders",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub request_headers: Option<Headers>,
    #[serde(
        rename = "requestHeadersText",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub request_headers_text: Option<String>,
    #[serde(rename = "connectionReused")]
    pub connection_reused: bool,
    #[serde(rename = "connectionId")]
    pub connection_id: f64,
    #[serde(
        rename = "remoteIPAddress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub remote_ip_address: Option<String>,
    #[serde(
        rename = "remotePort",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub remote_port: Option<i64>,
    #[serde(
        rename = "fromDiskCache",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub from_disk_cache: Option<bool>,
    #[serde(
        rename = "fromServiceWorker",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub from_service_worker: Option<bool>,
    #[serde(
        rename = "fromPrefetchCache",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub from_prefetch_cache: Option<bool>,
    #[serde(
        rename = "fromEarlyHints",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub from_early_hints: Option<bool>,
    #[serde(
        rename = "serviceWorkerRouterInfo",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub service_worker_router_info: Option<ServiceWorkerRouterInfo>,
    #[serde(rename = "encodedDataLength")]
    pub encoded_data_length: f64,
    #[serde(rename = "timing", default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<ResourceTiming>,
    #[serde(
        rename = "serviceWorkerResponseSource",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub service_worker_response_source: Option<ServiceWorkerResponseSource>,
    #[serde(
        rename = "responseTime",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub response_time: Option<TimeSinceEpoch>,
    #[serde(
        rename = "cacheStorageCacheName",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub cache_storage_cache_name: Option<String>,
    #[serde(rename = "protocol", default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(
        rename = "alternateProtocolUsage",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub alternate_protocol_usage: Option<AlternateProtocolUsage>,
    #[serde(rename = "securityState")]
    pub security_state: super::security::SecurityState,
    #[serde(
        rename = "securityDetails",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub security_details: Option<SecurityDetails>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ResponseReceived {
    #[serde(rename = "requestId")]
    pub request_id: RequestId,
    #[serde(rename = "loaderId")]
    pub loader_id: LoaderId,
    #[serde(rename = "timestamp")]
    pub timestamp: MonotonicTime,
    #[serde(rename = "type")]
    pub r#type: ResourceType,
    #[serde(rename = "response")]
    pub response: Response,
    #[serde(rename = "hasExtraInfo")]
    pub has_extra_info: bool,
    #[serde(rename = "frameId", default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<super::page::FrameId>,
}

impl Event for ResponseReceived {
    const METHOD: &'static str = "Network.responseReceived";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SecurityDetails {
    #[serde(rename = "protocol")]
    pub protocol: String,
    #[serde(rename = "keyExchange")]
    pub key_exchange: String,
    #[serde(
        rename = "keyExchangeGroup",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub key_exchange_group: Option<String>,
    #[serde(rename = "cipher")]
    pub cipher: String,
    #[serde(rename = "mac", default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(rename = "certificateId")]
    pub certificate_id: super::security::CertificateId,
    #[serde(rename = "subjectName")]
    pub subject_name: String,
    #[serde(rename = "sanList")]
    pub san_list: Vec<String>,
    #[serde(rename = "issuer")]
    pub issuer: String,
    #[serde(rename = "validFrom")]
    pub valid_from: TimeSinceEpoch,
    #[serde(rename = "validTo")]
    pub valid_to: TimeSinceEpoch,
    #[serde(rename = "signedCertificateTimestampList")]
    pub signed_certificate_timestamp_list: Vec<SignedCertificateTimestamp>,
    #[serde(rename = "certificateTransparencyCompliance")]
    pub certificate_transparency_compliance: CertificateTransparencyCompliance,
    #[serde(
        rename = "serverSignatureAlgorithm",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub server_signature_algorithm: Option<i64>,
    #[serde(rename = "encryptedClientHello")]
    pub encrypted_client_hello: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ServiceWorkerResponseSource {
    #[default]
    #[serde(rename = "cache-storage")]
    CacheStorage,
    #[serde(rename = "http-cache")]
    HttpCache,
    #[serde(rename = "fallback-code")]
    FallbackCode,
    #[serde(rename = "network")]
    Network,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceWorkerRouterInfo {
    #[serde(
        rename = "ruleIdMatched",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub rule_id_matched: Option<i64>,
    #[serde(
        rename = "matchedSourceType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub matched_source_type: Option<ServiceWorkerRouterSource>,
    #[serde(
        rename = "actualSourceType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub actual_source_type: Option<ServiceWorkerRouterSource>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ServiceWorkerRouterSource {
    #[default]
    #[serde(rename = "network")]
    Network,
    #[serde(rename = "cache")]
    Cache,
    #[serde(rename = "fetch-event")]
    FetchEvent,
    #[serde(rename = "race-network-and-fetch-handler")]
    RaceNetworkAndFetchHandler,
    #[serde(rename = "race-network-and-cache")]
    RaceNetworkAndCache,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetBypassServiceWorkerParams {
    #[serde(rename = "bypass")]
    pub bypass: bool,
}

impl Command for SetBypassServiceWorkerParams {
    const METHOD: &'static str = "Network.setBypassServiceWorker";
    type Returns = SetBypassServiceWorkerReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetBypassServiceWorkerReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetCacheDisabledParams {
    #[serde(rename = "cacheDisabled")]
    pub cache_disabled: bool,
}

impl Command for SetCacheDisabledParams {
    const METHOD: &'static str = "Network.setCacheDisabled";
    type Returns = SetCacheDisabledReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetCacheDisabledReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetCookieParams {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "value")]
    pub value: String,
    #[serde(rename = "url", default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(rename = "domain", default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(rename = "path", default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "secure", default, skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    #[serde(rename = "httpOnly", default, skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
    #[serde(rename = "sameSite", default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<CookieSameSite>,
    #[serde(rename = "expires", default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<TimeSinceEpoch>,
    #[serde(rename = "priority", default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<CookiePriority>,
    #[serde(
        rename = "sourceScheme",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub source_scheme: Option<CookieSourceScheme>,
    #[serde(
        rename = "sourcePort",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub source_port: Option<i64>,
    #[serde(
        rename = "partitionKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub partition_key: Option<CookiePartitionKey>,
}

impl Command for SetCookieParams {
    const METHOD: &'static str = "Network.setCookie";
    type Returns = SetCookieReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetCookieReturns {
    #[serde(rename = "success")]
    pub success: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetCookiesParams {
    #[serde(rename = "cookies")]
    pub cookies: Vec<CookieParam>,
}

impl Command for SetCookiesParams {
    const METHOD: &'static str = "Network.setCookies";
    type Returns = SetCookiesReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetCookiesReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetExtraHttpHeadersParams {
    #[serde(rename = "headers")]
    pub headers: Headers,
}

impl Command for SetExtraHttpHeadersParams {
    const METHOD: &'static str = "Network.setExtraHTTPHeaders";
    type Returns = SetExtraHttpHeadersReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetExtraHttpHeadersReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SignedCertificateTimestamp {
    #[serde(rename = "status")]
    pub status: String,
    #[serde(rename = "origin")]
    pub origin: String,
    #[serde(rename = "logDescription")]
    pub log_description: String,
    #[serde(rename = "logId")]
    pub log_id: String,
    #[serde(rename = "timestamp")]
    pub timestamp: f64,
    #[serde(rename = "hashAlgorithm")]
    pub hash_algorithm: String,
    #[serde(rename = "signatureAlgorithm")]
    pub signature_algorithm: String,
    #[serde(rename = "signatureData")]
    pub signature_data: String,
}

pub type TimeSinceEpoch = f64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TrustTokenOperationType {
    #[default]
    #[serde(rename = "Issuance")]
    Issuance,
    #[serde(rename = "Redemption")]
    Redemption,
    #[serde(rename = "Signing")]
    Signing,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TrustTokenParams {
    #[serde(rename = "operation")]
    pub operation: TrustTokenOperationType,
    #[serde(rename = "refreshPolicy")]
    pub refresh_policy: TrustTokenParamsRefreshPolicy,
    #[serde(rename = "issuers", default, skip_serializing_if = "Option::is_none")]
    pub issuers: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TrustTokenParamsRefreshPolicy {
    #[default]
    #[serde(rename = "UseCached")]
    UseCached,
    #[serde(rename = "Refresh")]
    Refresh,
}
