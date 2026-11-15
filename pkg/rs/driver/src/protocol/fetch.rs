//! The `Fetch` domain. Generated from the vendored protocol subset; maintained as source.

use super::{Command, Event};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ContinueRequestParams {
    #[serde(rename = "requestId")]
    pub request_id: RequestId,
    #[serde(rename = "url", default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(rename = "method", default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(rename = "postData", default, skip_serializing_if = "Option::is_none")]
    pub post_data: Option<String>,
    #[serde(rename = "headers", default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<HeaderEntry>>,
    #[serde(
        rename = "interceptResponse",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub intercept_response: Option<bool>,
}

impl Command for ContinueRequestParams {
    const METHOD: &'static str = "Fetch.continueRequest";
    type Returns = ContinueRequestReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ContinueRequestReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisableParams {}

impl Command for DisableParams {
    const METHOD: &'static str = "Fetch.disable";
    type Returns = DisableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisableReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableParams {
    #[serde(rename = "patterns", default, skip_serializing_if = "Option::is_none")]
    pub patterns: Option<Vec<RequestPattern>>,
    #[serde(
        rename = "handleAuthRequests",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub handle_auth_requests: Option<bool>,
}

impl Command for EnableParams {
    const METHOD: &'static str = "Fetch.enable";
    type Returns = EnableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FailRequestParams {
    #[serde(rename = "requestId")]
    pub request_id: RequestId,
    #[serde(rename = "errorReason")]
    pub error_reason: super::network::ErrorReason,
}

impl Command for FailRequestParams {
    const METHOD: &'static str = "Fetch.failRequest";
    type Returns = FailRequestReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FailRequestReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FulfillRequestParams {
    #[serde(rename = "requestId")]
    pub request_id: RequestId,
    #[serde(rename = "responseCode")]
    pub response_code: i64,
    #[serde(
        rename = "responseHeaders",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub response_headers: Option<Vec<HeaderEntry>>,
    #[serde(
        rename = "binaryResponseHeaders",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub binary_response_headers: Option<String>,
    #[serde(rename = "body", default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(
        rename = "responsePhrase",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub response_phrase: Option<String>,
}

impl Command for FulfillRequestParams {
    const METHOD: &'static str = "Fetch.fulfillRequest";
    type Returns = FulfillRequestReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FulfillRequestReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HeaderEntry {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "value")]
    pub value: String,
}

pub type RequestId = String;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RequestPattern {
    #[serde(
        rename = "urlPattern",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub url_pattern: Option<String>,
    #[serde(
        rename = "resourceType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub resource_type: Option<super::network::ResourceType>,
    #[serde(
        rename = "requestStage",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub request_stage: Option<RequestStage>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RequestPaused {
    #[serde(rename = "requestId")]
    pub request_id: RequestId,
    #[serde(rename = "request")]
    pub request: super::network::Request,
    #[serde(rename = "frameId")]
    pub frame_id: super::page::FrameId,
    #[serde(rename = "resourceType")]
    pub resource_type: super::network::ResourceType,
    #[serde(
        rename = "responseErrorReason",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub response_error_reason: Option<super::network::ErrorReason>,
    #[serde(
        rename = "responseStatusCode",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub response_status_code: Option<i64>,
    #[serde(
        rename = "responseStatusText",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub response_status_text: Option<String>,
    #[serde(
        rename = "responseHeaders",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub response_headers: Option<Vec<HeaderEntry>>,
    #[serde(rename = "networkId", default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<super::network::RequestId>,
    #[serde(
        rename = "redirectedRequestId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub redirected_request_id: Option<RequestId>,
}

impl Event for RequestPaused {
    const METHOD: &'static str = "Fetch.requestPaused";
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RequestStage {
    #[default]
    #[serde(rename = "Request")]
    Request,
    #[serde(rename = "Response")]
    Response,
}
