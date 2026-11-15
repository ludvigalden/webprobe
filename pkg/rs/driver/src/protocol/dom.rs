//! The `DOM` domain. Generated from the vendored protocol subset; maintained as source.

use super::{Command, Event};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BackendNode {
    #[serde(rename = "nodeType")]
    pub node_type: i64,
    #[serde(rename = "nodeName")]
    pub node_name: String,
    #[serde(rename = "backendNodeId")]
    pub backend_node_id: BackendNodeId,
}

pub type BackendNodeId = i64;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BoxModel {
    #[serde(rename = "content")]
    pub content: Quad,
    #[serde(rename = "padding")]
    pub padding: Quad,
    #[serde(rename = "border")]
    pub border: Quad,
    #[serde(rename = "margin")]
    pub margin: Quad,
    #[serde(rename = "width")]
    pub width: i64,
    #[serde(rename = "height")]
    pub height: i64,
    #[serde(
        rename = "shapeOutside",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub shape_outside: Option<ShapeOutsideInfo>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CompatibilityMode {
    #[default]
    #[serde(rename = "QuirksMode")]
    QuirksMode,
    #[serde(rename = "LimitedQuirksMode")]
    LimitedQuirksMode,
    #[serde(rename = "NoQuirksMode")]
    NoQuirksMode,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DescribeNodeParams {
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(
        rename = "backendNodeId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backend_node_id: Option<BackendNodeId>,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<super::runtime::RemoteObjectId>,
    #[serde(rename = "depth", default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<i64>,
    #[serde(rename = "pierce", default, skip_serializing_if = "Option::is_none")]
    pub pierce: Option<bool>,
}

impl Command for DescribeNodeParams {
    const METHOD: &'static str = "DOM.describeNode";
    type Returns = DescribeNodeReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DescribeNodeReturns {
    #[serde(rename = "node")]
    pub node: Node,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DocumentUpdated {}

impl Event for DocumentUpdated {
    const METHOD: &'static str = "DOM.documentUpdated";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableParams {
    #[serde(
        rename = "includeWhitespace",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub include_whitespace: Option<EnableParamsIncludeWhitespace>,
}

impl Command for EnableParams {
    const METHOD: &'static str = "DOM.enable";
    type Returns = EnableReturns;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum EnableParamsIncludeWhitespace {
    #[default]
    #[serde(rename = "none")]
    None,
    #[serde(rename = "all")]
    All,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FocusParams {
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(
        rename = "backendNodeId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backend_node_id: Option<BackendNodeId>,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<super::runtime::RemoteObjectId>,
}

impl Command for FocusParams {
    const METHOD: &'static str = "DOM.focus";
    type Returns = FocusReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FocusReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetBoxModelParams {
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(
        rename = "backendNodeId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backend_node_id: Option<BackendNodeId>,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<super::runtime::RemoteObjectId>,
}

impl Command for GetBoxModelParams {
    const METHOD: &'static str = "DOM.getBoxModel";
    type Returns = GetBoxModelReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetBoxModelReturns {
    #[serde(rename = "model")]
    pub model: BoxModel,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetContentQuadsParams {
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(
        rename = "backendNodeId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backend_node_id: Option<BackendNodeId>,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<super::runtime::RemoteObjectId>,
}

impl Command for GetContentQuadsParams {
    const METHOD: &'static str = "DOM.getContentQuads";
    type Returns = GetContentQuadsReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetContentQuadsReturns {
    #[serde(rename = "quads")]
    pub quads: Vec<Quad>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetDocumentParams {
    #[serde(rename = "depth", default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<i64>,
    #[serde(rename = "pierce", default, skip_serializing_if = "Option::is_none")]
    pub pierce: Option<bool>,
}

impl Command for GetDocumentParams {
    const METHOD: &'static str = "DOM.getDocument";
    type Returns = GetDocumentReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetDocumentReturns {
    #[serde(rename = "root")]
    pub root: Node,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetFrameOwnerParams {
    #[serde(rename = "frameId")]
    pub frame_id: super::page::FrameId,
}

impl Command for GetFrameOwnerParams {
    const METHOD: &'static str = "DOM.getFrameOwner";
    type Returns = GetFrameOwnerReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetFrameOwnerReturns {
    #[serde(rename = "backendNodeId")]
    pub backend_node_id: BackendNodeId,
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetOuterHtmlParams {
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(
        rename = "backendNodeId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backend_node_id: Option<BackendNodeId>,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<super::runtime::RemoteObjectId>,
    #[serde(
        rename = "includeShadowDOM",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub include_shadow_dom: Option<bool>,
}

impl Command for GetOuterHtmlParams {
    const METHOD: &'static str = "DOM.getOuterHTML";
    type Returns = GetOuterHtmlReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetOuterHtmlReturns {
    #[serde(rename = "outerHTML")]
    pub outer_html: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Node {
    #[serde(rename = "nodeId")]
    pub node_id: NodeId,
    #[serde(rename = "parentId", default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<NodeId>,
    #[serde(rename = "backendNodeId")]
    pub backend_node_id: BackendNodeId,
    #[serde(rename = "nodeType")]
    pub node_type: i64,
    #[serde(rename = "nodeName")]
    pub node_name: String,
    #[serde(rename = "localName")]
    pub local_name: String,
    #[serde(rename = "nodeValue")]
    pub node_value: String,
    #[serde(
        rename = "childNodeCount",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub child_node_count: Option<i64>,
    #[serde(rename = "children", default, skip_serializing_if = "Option::is_none")]
    pub children: Option<Vec<Node>>,
    #[serde(
        rename = "attributes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub attributes: Option<Vec<String>>,
    #[serde(
        rename = "documentURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub document_url: Option<String>,
    #[serde(rename = "baseURL", default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(rename = "publicId", default, skip_serializing_if = "Option::is_none")]
    pub public_id: Option<String>,
    #[serde(rename = "systemId", default, skip_serializing_if = "Option::is_none")]
    pub system_id: Option<String>,
    #[serde(
        rename = "internalSubset",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub internal_subset: Option<String>,
    #[serde(
        rename = "xmlVersion",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub xml_version: Option<String>,
    #[serde(rename = "name", default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "value", default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(
        rename = "pseudoType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pseudo_type: Option<PseudoType>,
    #[serde(
        rename = "pseudoIdentifier",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pseudo_identifier: Option<String>,
    #[serde(
        rename = "shadowRootType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub shadow_root_type: Option<ShadowRootType>,
    #[serde(rename = "frameId", default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<super::page::FrameId>,
    #[serde(
        rename = "contentDocument",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub content_document: Option<Box<Node>>,
    #[serde(
        rename = "shadowRoots",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub shadow_roots: Option<Vec<Node>>,
    #[serde(
        rename = "templateContent",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub template_content: Option<Box<Node>>,
    #[serde(
        rename = "pseudoElements",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pseudo_elements: Option<Vec<Node>>,
    #[serde(
        rename = "importedDocument",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub imported_document: Option<Box<Node>>,
    #[serde(
        rename = "distributedNodes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub distributed_nodes: Option<Vec<BackendNode>>,
    #[serde(rename = "isSVG", default, skip_serializing_if = "Option::is_none")]
    pub is_svg: Option<bool>,
    #[serde(
        rename = "compatibilityMode",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub compatibility_mode: Option<CompatibilityMode>,
    #[serde(
        rename = "assignedSlot",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub assigned_slot: Option<BackendNode>,
    #[serde(
        rename = "isScrollable",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub is_scrollable: Option<bool>,
    #[serde(
        rename = "affectedByStartingStyles",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub affected_by_starting_styles: Option<bool>,
    #[serde(
        rename = "adoptedStyleSheets",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub adopted_style_sheets: Option<Vec<StyleSheetId>>,
    #[serde(
        rename = "adProvenance",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ad_provenance: Option<super::network::AdProvenance>,
}

pub type NodeId = i64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PseudoType {
    #[default]
    #[serde(rename = "first-line")]
    FirstLine,
    #[serde(rename = "first-letter")]
    FirstLetter,
    #[serde(rename = "checkmark")]
    Checkmark,
    #[serde(rename = "before")]
    Before,
    #[serde(rename = "after")]
    After,
    #[serde(rename = "expand-icon")]
    ExpandIcon,
    #[serde(rename = "picker-icon")]
    PickerIcon,
    #[serde(rename = "interest-button")]
    InterestButton,
    #[serde(rename = "marker")]
    Marker,
    #[serde(rename = "backdrop")]
    Backdrop,
    #[serde(rename = "column")]
    Column,
    #[serde(rename = "selection")]
    Selection,
    #[serde(rename = "search-text")]
    SearchText,
    #[serde(rename = "target-text")]
    TargetText,
    #[serde(rename = "spelling-error")]
    SpellingError,
    #[serde(rename = "grammar-error")]
    GrammarError,
    #[serde(rename = "highlight")]
    Highlight,
    #[serde(rename = "first-line-inherited")]
    FirstLineInherited,
    #[serde(rename = "scroll-marker")]
    ScrollMarker,
    #[serde(rename = "scroll-marker-group")]
    ScrollMarkerGroup,
    #[serde(rename = "scroll-button")]
    ScrollButton,
    #[serde(rename = "scrollbar")]
    Scrollbar,
    #[serde(rename = "scrollbar-thumb")]
    ScrollbarThumb,
    #[serde(rename = "scrollbar-button")]
    ScrollbarButton,
    #[serde(rename = "scrollbar-track")]
    ScrollbarTrack,
    #[serde(rename = "scrollbar-track-piece")]
    ScrollbarTrackPiece,
    #[serde(rename = "scrollbar-corner")]
    ScrollbarCorner,
    #[serde(rename = "resizer")]
    Resizer,
    #[serde(rename = "input-list-button")]
    InputListButton,
    #[serde(rename = "view-transition")]
    ViewTransition,
    #[serde(rename = "view-transition-group")]
    ViewTransitionGroup,
    #[serde(rename = "view-transition-image-pair")]
    ViewTransitionImagePair,
    #[serde(rename = "view-transition-group-children")]
    ViewTransitionGroupChildren,
    #[serde(rename = "view-transition-old")]
    ViewTransitionOld,
    #[serde(rename = "view-transition-new")]
    ViewTransitionNew,
    #[serde(rename = "placeholder")]
    Placeholder,
    #[serde(rename = "file-selector-button")]
    FileSelectorButton,
    #[serde(rename = "details-content")]
    DetailsContent,
    #[serde(rename = "picker")]
    Picker,
    #[serde(rename = "select-listbox")]
    SelectListbox,
    #[serde(rename = "permission-icon")]
    PermissionIcon,
    #[serde(rename = "overscroll-area-parent")]
    OverscrollAreaParent,
    #[serde(rename = "overscroll-backdrop")]
    OverscrollBackdrop,
    #[serde(rename = "skeleton")]
    Skeleton,
}

pub type Quad = Vec<f64>;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct QuerySelectorAllParams {
    #[serde(rename = "nodeId")]
    pub node_id: NodeId,
    #[serde(rename = "selector")]
    pub selector: String,
}

impl Command for QuerySelectorAllParams {
    const METHOD: &'static str = "DOM.querySelectorAll";
    type Returns = QuerySelectorAllReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct QuerySelectorAllReturns {
    #[serde(rename = "nodeIds")]
    pub node_ids: Vec<NodeId>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct QuerySelectorParams {
    #[serde(rename = "nodeId")]
    pub node_id: NodeId,
    #[serde(rename = "selector")]
    pub selector: String,
}

impl Command for QuerySelectorParams {
    const METHOD: &'static str = "DOM.querySelector";
    type Returns = QuerySelectorReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct QuerySelectorReturns {
    #[serde(rename = "nodeId")]
    pub node_id: NodeId,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Rect {
    #[serde(rename = "x")]
    pub x: f64,
    #[serde(rename = "y")]
    pub y: f64,
    #[serde(rename = "width")]
    pub width: f64,
    #[serde(rename = "height")]
    pub height: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RequestNodeParams {
    #[serde(rename = "objectId")]
    pub object_id: super::runtime::RemoteObjectId,
}

impl Command for RequestNodeParams {
    const METHOD: &'static str = "DOM.requestNode";
    type Returns = RequestNodeReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RequestNodeReturns {
    #[serde(rename = "nodeId")]
    pub node_id: NodeId,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ResolveNodeParams {
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(
        rename = "backendNodeId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backend_node_id: Option<BackendNodeId>,
    #[serde(
        rename = "objectGroup",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub object_group: Option<String>,
    #[serde(
        rename = "executionContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub execution_context_id: Option<super::runtime::ExecutionContextId>,
}

impl Command for ResolveNodeParams {
    const METHOD: &'static str = "DOM.resolveNode";
    type Returns = ResolveNodeReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ResolveNodeReturns {
    #[serde(rename = "object")]
    pub object: super::runtime::RemoteObject,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ScrollIntoViewIfNeededParams {
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(
        rename = "backendNodeId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backend_node_id: Option<BackendNodeId>,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<super::runtime::RemoteObjectId>,
    #[serde(rename = "rect", default, skip_serializing_if = "Option::is_none")]
    pub rect: Option<Rect>,
}

impl Command for ScrollIntoViewIfNeededParams {
    const METHOD: &'static str = "DOM.scrollIntoViewIfNeeded";
    type Returns = ScrollIntoViewIfNeededReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ScrollIntoViewIfNeededReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetFileInputFilesParams {
    #[serde(rename = "files")]
    pub files: Vec<String>,
    #[serde(rename = "nodeId", default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(
        rename = "backendNodeId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backend_node_id: Option<BackendNodeId>,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<super::runtime::RemoteObjectId>,
}

impl Command for SetFileInputFilesParams {
    const METHOD: &'static str = "DOM.setFileInputFiles";
    type Returns = SetFileInputFilesReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetFileInputFilesReturns {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ShadowRootType {
    #[default]
    #[serde(rename = "user-agent")]
    UserAgent,
    #[serde(rename = "open")]
    Open,
    #[serde(rename = "closed")]
    Closed,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ShapeOutsideInfo {
    #[serde(rename = "bounds")]
    pub bounds: Quad,
    #[serde(rename = "shape")]
    pub shape: Vec<serde_json::Value>,
    #[serde(rename = "marginShape")]
    pub margin_shape: Vec<serde_json::Value>,
}

pub type StyleSheetId = String;
