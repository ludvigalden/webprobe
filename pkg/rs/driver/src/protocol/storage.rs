//! The `Storage` domain. Generated from the vendored protocol subset; maintained as source.

use super::Command;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClearCookiesParams {
    #[serde(
        rename = "browserContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub browser_context_id: Option<super::browser::BrowserContextId>,
}

impl Command for ClearCookiesParams {
    const METHOD: &'static str = "Storage.clearCookies";
    type Returns = ClearCookiesReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClearCookiesReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetCookiesParams {
    #[serde(
        rename = "browserContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub browser_context_id: Option<super::browser::BrowserContextId>,
}

impl Command for GetCookiesParams {
    const METHOD: &'static str = "Storage.getCookies";
    type Returns = GetCookiesReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetCookiesReturns {
    #[serde(rename = "cookies")]
    pub cookies: Vec<super::network::Cookie>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetCookiesParams {
    #[serde(rename = "cookies")]
    pub cookies: Vec<super::network::CookieParam>,
    #[serde(
        rename = "browserContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub browser_context_id: Option<super::browser::BrowserContextId>,
}

impl Command for SetCookiesParams {
    const METHOD: &'static str = "Storage.setCookies";
    type Returns = SetCookiesReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetCookiesReturns {}
