//! The `LP` domain. Generated from the vendored protocol subset; maintained as source.

use super::Command;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClickNodeParams {
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<super::dom::NodeId>,
    #[serde(
        rename = "backendNodeId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backend_node_id: Option<super::dom::BackendNodeId>,
}

impl Command for ClickNodeParams {
    const METHOD: &'static str = "LP.clickNode";
    type Returns = ClickNodeReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClickNodeReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FillNodeParams {
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<super::dom::NodeId>,
    #[serde(
        rename = "backendNodeId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backend_node_id: Option<super::dom::BackendNodeId>,
    #[serde(rename = "text")]
    pub text: String,
}

impl Command for FillNodeParams {
    const METHOD: &'static str = "LP.fillNode";
    type Returns = FillNodeReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FillNodeReturns {}
