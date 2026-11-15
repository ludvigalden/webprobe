//! The `CSS` domain. Generated from the vendored protocol subset; maintained as source.

use super::Command;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CreateStyleSheetParams {
    #[serde(rename = "frameId")]
    pub frame_id: super::page::FrameId,
    #[serde(rename = "force", default, skip_serializing_if = "Option::is_none")]
    pub force: Option<bool>,
}

impl Command for CreateStyleSheetParams {
    const METHOD: &'static str = "CSS.createStyleSheet";
    type Returns = CreateStyleSheetReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CreateStyleSheetReturns {
    #[serde(rename = "styleSheetId")]
    pub style_sheet_id: super::dom::StyleSheetId,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableParams {}

impl Command for EnableParams {
    const METHOD: &'static str = "CSS.enable";
    type Returns = EnableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetStyleSheetTextParams {
    #[serde(rename = "styleSheetId")]
    pub style_sheet_id: super::dom::StyleSheetId,
    #[serde(rename = "text")]
    pub text: String,
}

impl Command for SetStyleSheetTextParams {
    const METHOD: &'static str = "CSS.setStyleSheetText";
    type Returns = SetStyleSheetTextReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetStyleSheetTextReturns {
    #[serde(
        rename = "sourceMapURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub source_map_url: Option<String>,
}
