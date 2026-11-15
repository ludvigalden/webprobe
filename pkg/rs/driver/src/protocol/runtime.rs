//! The `Runtime` domain. Generated from the vendored protocol subset; maintained as source.

use super::{Command, Event};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AddBindingParams {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(
        rename = "executionContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub execution_context_id: Option<ExecutionContextId>,
    #[serde(
        rename = "executionContextName",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub execution_context_name: Option<String>,
}

impl Command for AddBindingParams {
    const METHOD: &'static str = "Runtime.addBinding";
    type Returns = AddBindingReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AddBindingReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BindingCalled {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "payload")]
    pub payload: String,
    #[serde(rename = "executionContextId")]
    pub execution_context_id: ExecutionContextId,
}

impl Event for BindingCalled {
    const METHOD: &'static str = "Runtime.bindingCalled";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CallArgument {
    #[serde(rename = "value", default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(
        rename = "unserializableValue",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub unserializable_value: Option<UnserializableValue>,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<RemoteObjectId>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CallFrame {
    #[serde(rename = "functionName")]
    pub function_name: String,
    #[serde(rename = "scriptId")]
    pub script_id: ScriptId,
    #[serde(rename = "url")]
    pub url: String,
    #[serde(rename = "lineNumber")]
    pub line_number: i64,
    #[serde(rename = "columnNumber")]
    pub column_number: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CallFunctionOnParams {
    #[serde(rename = "functionDeclaration")]
    pub function_declaration: String,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<RemoteObjectId>,
    #[serde(rename = "arguments", default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Vec<CallArgument>>,
    #[serde(rename = "silent", default, skip_serializing_if = "Option::is_none")]
    pub silent: Option<bool>,
    #[serde(
        rename = "returnByValue",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub return_by_value: Option<bool>,
    #[serde(
        rename = "generatePreview",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub generate_preview: Option<bool>,
    #[serde(
        rename = "userGesture",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub user_gesture: Option<bool>,
    #[serde(
        rename = "awaitPromise",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub await_promise: Option<bool>,
    #[serde(
        rename = "executionContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub execution_context_id: Option<ExecutionContextId>,
    #[serde(
        rename = "objectGroup",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub object_group: Option<String>,
    #[serde(
        rename = "throwOnSideEffect",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub throw_on_side_effect: Option<bool>,
    #[serde(
        rename = "uniqueContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub unique_context_id: Option<String>,
    #[serde(
        rename = "serializationOptions",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub serialization_options: Option<SerializationOptions>,
}

impl Command for CallFunctionOnParams {
    const METHOD: &'static str = "Runtime.callFunctionOn";
    type Returns = CallFunctionOnReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CallFunctionOnReturns {
    #[serde(rename = "result")]
    pub result: RemoteObject,
    #[serde(
        rename = "exceptionDetails",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub exception_details: Option<ExceptionDetails>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConsoleApiCalled {
    #[serde(rename = "type")]
    pub r#type: ConsoleApiCalledType,
    #[serde(rename = "args")]
    pub args: Vec<RemoteObject>,
    #[serde(rename = "executionContextId")]
    pub execution_context_id: ExecutionContextId,
    #[serde(rename = "timestamp")]
    pub timestamp: Timestamp,
    #[serde(
        rename = "stackTrace",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub stack_trace: Option<StackTrace>,
    #[serde(rename = "context", default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

impl Event for ConsoleApiCalled {
    const METHOD: &'static str = "Runtime.consoleAPICalled";
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ConsoleApiCalledType {
    #[default]
    #[serde(rename = "log")]
    Log,
    #[serde(rename = "debug")]
    Debug,
    #[serde(rename = "info")]
    Info,
    #[serde(rename = "error")]
    Error,
    #[serde(rename = "warning")]
    Warning,
    #[serde(rename = "dir")]
    Dir,
    #[serde(rename = "dirxml")]
    Dirxml,
    #[serde(rename = "table")]
    Table,
    #[serde(rename = "trace")]
    Trace,
    #[serde(rename = "clear")]
    Clear,
    #[serde(rename = "startGroup")]
    StartGroup,
    #[serde(rename = "startGroupCollapsed")]
    StartGroupCollapsed,
    #[serde(rename = "endGroup")]
    EndGroup,
    #[serde(rename = "assert")]
    Assert,
    #[serde(rename = "profile")]
    Profile,
    #[serde(rename = "profileEnd")]
    ProfileEnd,
    #[serde(rename = "count")]
    Count,
    #[serde(rename = "timeEnd")]
    TimeEnd,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CustomPreview {
    #[serde(rename = "header")]
    pub header: String,
    #[serde(
        rename = "bodyGetterId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub body_getter_id: Option<RemoteObjectId>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DeepSerializedValue {
    #[serde(rename = "type")]
    pub r#type: DeepSerializedValueType,
    #[serde(rename = "value", default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    #[serde(
        rename = "weakLocalObjectReference",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub weak_local_object_reference: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DeepSerializedValueType {
    #[default]
    #[serde(rename = "undefined")]
    Undefined,
    #[serde(rename = "null")]
    Null,
    #[serde(rename = "string")]
    String,
    #[serde(rename = "number")]
    Number,
    #[serde(rename = "boolean")]
    Boolean,
    #[serde(rename = "bigint")]
    Bigint,
    #[serde(rename = "regexp")]
    Regexp,
    #[serde(rename = "date")]
    Date,
    #[serde(rename = "symbol")]
    Symbol,
    #[serde(rename = "array")]
    Array,
    #[serde(rename = "object")]
    Object,
    #[serde(rename = "function")]
    Function,
    #[serde(rename = "map")]
    Map,
    #[serde(rename = "set")]
    Set,
    #[serde(rename = "weakmap")]
    Weakmap,
    #[serde(rename = "weakset")]
    Weakset,
    #[serde(rename = "error")]
    Error,
    #[serde(rename = "proxy")]
    Proxy,
    #[serde(rename = "promise")]
    Promise,
    #[serde(rename = "typedarray")]
    Typedarray,
    #[serde(rename = "arraybuffer")]
    Arraybuffer,
    #[serde(rename = "node")]
    Node,
    #[serde(rename = "window")]
    Window,
    #[serde(rename = "generator")]
    Generator,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableParams {}

impl Command for EnableParams {
    const METHOD: &'static str = "Runtime.enable";
    type Returns = EnableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EntryPreview {
    #[serde(rename = "key", default, skip_serializing_if = "Option::is_none")]
    pub key: Option<ObjectPreview>,
    #[serde(rename = "value")]
    pub value: ObjectPreview,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EvaluateParams {
    #[serde(rename = "expression")]
    pub expression: String,
    #[serde(
        rename = "objectGroup",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub object_group: Option<String>,
    #[serde(
        rename = "includeCommandLineAPI",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub include_command_line_api: Option<bool>,
    #[serde(rename = "silent", default, skip_serializing_if = "Option::is_none")]
    pub silent: Option<bool>,
    #[serde(rename = "contextId", default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<ExecutionContextId>,
    #[serde(
        rename = "returnByValue",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub return_by_value: Option<bool>,
    #[serde(
        rename = "generatePreview",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub generate_preview: Option<bool>,
    #[serde(
        rename = "userGesture",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub user_gesture: Option<bool>,
    #[serde(
        rename = "awaitPromise",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub await_promise: Option<bool>,
    #[serde(
        rename = "throwOnSideEffect",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub throw_on_side_effect: Option<bool>,
    #[serde(rename = "timeout", default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<TimeDelta>,
    #[serde(
        rename = "disableBreaks",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub disable_breaks: Option<bool>,
    #[serde(rename = "replMode", default, skip_serializing_if = "Option::is_none")]
    pub repl_mode: Option<bool>,
    #[serde(
        rename = "allowUnsafeEvalBlockedByCSP",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_unsafe_eval_blocked_by_csp: Option<bool>,
    #[serde(
        rename = "uniqueContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub unique_context_id: Option<String>,
    #[serde(
        rename = "serializationOptions",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub serialization_options: Option<SerializationOptions>,
}

impl Command for EvaluateParams {
    const METHOD: &'static str = "Runtime.evaluate";
    type Returns = EvaluateReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EvaluateReturns {
    #[serde(rename = "result")]
    pub result: RemoteObject,
    #[serde(
        rename = "exceptionDetails",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub exception_details: Option<ExceptionDetails>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ExceptionDetails {
    #[serde(rename = "exceptionId")]
    pub exception_id: i64,
    #[serde(rename = "text")]
    pub text: String,
    #[serde(rename = "lineNumber")]
    pub line_number: i64,
    #[serde(rename = "columnNumber")]
    pub column_number: i64,
    #[serde(rename = "scriptId", default, skip_serializing_if = "Option::is_none")]
    pub script_id: Option<ScriptId>,
    #[serde(rename = "url", default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(
        rename = "stackTrace",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub stack_trace: Option<StackTrace>,
    #[serde(rename = "exception", default, skip_serializing_if = "Option::is_none")]
    pub exception: Option<RemoteObject>,
    #[serde(
        rename = "executionContextId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub execution_context_id: Option<ExecutionContextId>,
    #[serde(
        rename = "exceptionMetaData",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub exception_meta_data: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ExceptionThrown {
    #[serde(rename = "timestamp")]
    pub timestamp: Timestamp,
    #[serde(rename = "exceptionDetails")]
    pub exception_details: ExceptionDetails,
}

impl Event for ExceptionThrown {
    const METHOD: &'static str = "Runtime.exceptionThrown";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ExecutionContextCreated {
    #[serde(rename = "context")]
    pub context: ExecutionContextDescription,
}

impl Event for ExecutionContextCreated {
    const METHOD: &'static str = "Runtime.executionContextCreated";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ExecutionContextDescription {
    #[serde(rename = "id")]
    pub id: ExecutionContextId,
    #[serde(rename = "origin")]
    pub origin: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "uniqueId")]
    pub unique_id: String,
    #[serde(rename = "auxData", default, skip_serializing_if = "Option::is_none")]
    pub aux_data: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ExecutionContextDestroyed {
    #[serde(rename = "executionContextId")]
    pub execution_context_id: ExecutionContextId,
    #[serde(rename = "executionContextUniqueId")]
    pub execution_context_unique_id: String,
}

impl Event for ExecutionContextDestroyed {
    const METHOD: &'static str = "Runtime.executionContextDestroyed";
}

pub type ExecutionContextId = i64;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ExecutionContextsCleared {}

impl Event for ExecutionContextsCleared {
    const METHOD: &'static str = "Runtime.executionContextsCleared";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetPropertiesParams {
    #[serde(rename = "objectId")]
    pub object_id: RemoteObjectId,
    #[serde(
        rename = "ownProperties",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub own_properties: Option<bool>,
    #[serde(
        rename = "accessorPropertiesOnly",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub accessor_properties_only: Option<bool>,
    #[serde(
        rename = "generatePreview",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub generate_preview: Option<bool>,
    #[serde(
        rename = "nonIndexedPropertiesOnly",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub non_indexed_properties_only: Option<bool>,
}

impl Command for GetPropertiesParams {
    const METHOD: &'static str = "Runtime.getProperties";
    type Returns = GetPropertiesReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetPropertiesReturns {
    #[serde(rename = "result")]
    pub result: Vec<PropertyDescriptor>,
    #[serde(
        rename = "internalProperties",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub internal_properties: Option<Vec<InternalPropertyDescriptor>>,
    #[serde(
        rename = "privateProperties",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub private_properties: Option<Vec<PrivatePropertyDescriptor>>,
    #[serde(
        rename = "exceptionDetails",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub exception_details: Option<ExceptionDetails>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct InternalPropertyDescriptor {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "value", default, skip_serializing_if = "Option::is_none")]
    pub value: Option<RemoteObject>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ObjectPreview {
    #[serde(rename = "type")]
    pub r#type: ObjectPreviewType,
    #[serde(rename = "subtype", default, skip_serializing_if = "Option::is_none")]
    pub subtype: Option<ObjectPreviewSubtype>,
    #[serde(
        rename = "description",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub description: Option<String>,
    #[serde(rename = "overflow")]
    pub overflow: bool,
    #[serde(rename = "properties")]
    pub properties: Vec<PropertyPreview>,
    #[serde(rename = "entries", default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<EntryPreview>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ObjectPreviewSubtype {
    #[default]
    #[serde(rename = "array")]
    Array,
    #[serde(rename = "null")]
    Null,
    #[serde(rename = "node")]
    Node,
    #[serde(rename = "regexp")]
    Regexp,
    #[serde(rename = "date")]
    Date,
    #[serde(rename = "map")]
    Map,
    #[serde(rename = "set")]
    Set,
    #[serde(rename = "weakmap")]
    Weakmap,
    #[serde(rename = "weakset")]
    Weakset,
    #[serde(rename = "iterator")]
    Iterator,
    #[serde(rename = "generator")]
    Generator,
    #[serde(rename = "error")]
    Error,
    #[serde(rename = "proxy")]
    Proxy,
    #[serde(rename = "promise")]
    Promise,
    #[serde(rename = "typedarray")]
    Typedarray,
    #[serde(rename = "arraybuffer")]
    Arraybuffer,
    #[serde(rename = "dataview")]
    Dataview,
    #[serde(rename = "webassemblymemory")]
    Webassemblymemory,
    #[serde(rename = "wasmvalue")]
    Wasmvalue,
    #[serde(rename = "deferredmodule")]
    Deferredmodule,
    #[serde(rename = "trustedtype")]
    Trustedtype,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ObjectPreviewType {
    #[default]
    #[serde(rename = "object")]
    Object,
    #[serde(rename = "function")]
    Function,
    #[serde(rename = "undefined")]
    Undefined,
    #[serde(rename = "string")]
    String,
    #[serde(rename = "number")]
    Number,
    #[serde(rename = "boolean")]
    Boolean,
    #[serde(rename = "symbol")]
    Symbol,
    #[serde(rename = "bigint")]
    Bigint,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PrivatePropertyDescriptor {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "value", default, skip_serializing_if = "Option::is_none")]
    pub value: Option<RemoteObject>,
    #[serde(rename = "get", default, skip_serializing_if = "Option::is_none")]
    pub get: Option<RemoteObject>,
    #[serde(rename = "set", default, skip_serializing_if = "Option::is_none")]
    pub set: Option<RemoteObject>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PropertyDescriptor {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "value", default, skip_serializing_if = "Option::is_none")]
    pub value: Option<RemoteObject>,
    #[serde(rename = "writable", default, skip_serializing_if = "Option::is_none")]
    pub writable: Option<bool>,
    #[serde(rename = "get", default, skip_serializing_if = "Option::is_none")]
    pub get: Option<RemoteObject>,
    #[serde(rename = "set", default, skip_serializing_if = "Option::is_none")]
    pub set: Option<RemoteObject>,
    #[serde(rename = "configurable")]
    pub configurable: bool,
    #[serde(rename = "enumerable")]
    pub enumerable: bool,
    #[serde(rename = "wasThrown", default, skip_serializing_if = "Option::is_none")]
    pub was_thrown: Option<bool>,
    #[serde(rename = "isOwn", default, skip_serializing_if = "Option::is_none")]
    pub is_own: Option<bool>,
    #[serde(rename = "symbol", default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<RemoteObject>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PropertyPreview {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "type")]
    pub r#type: PropertyPreviewType,
    #[serde(rename = "value", default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(
        rename = "valuePreview",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub value_preview: Option<ObjectPreview>,
    #[serde(rename = "subtype", default, skip_serializing_if = "Option::is_none")]
    pub subtype: Option<PropertyPreviewSubtype>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PropertyPreviewSubtype {
    #[default]
    #[serde(rename = "array")]
    Array,
    #[serde(rename = "null")]
    Null,
    #[serde(rename = "node")]
    Node,
    #[serde(rename = "regexp")]
    Regexp,
    #[serde(rename = "date")]
    Date,
    #[serde(rename = "map")]
    Map,
    #[serde(rename = "set")]
    Set,
    #[serde(rename = "weakmap")]
    Weakmap,
    #[serde(rename = "weakset")]
    Weakset,
    #[serde(rename = "iterator")]
    Iterator,
    #[serde(rename = "generator")]
    Generator,
    #[serde(rename = "error")]
    Error,
    #[serde(rename = "proxy")]
    Proxy,
    #[serde(rename = "promise")]
    Promise,
    #[serde(rename = "typedarray")]
    Typedarray,
    #[serde(rename = "arraybuffer")]
    Arraybuffer,
    #[serde(rename = "dataview")]
    Dataview,
    #[serde(rename = "webassemblymemory")]
    Webassemblymemory,
    #[serde(rename = "wasmvalue")]
    Wasmvalue,
    #[serde(rename = "deferredmodule")]
    Deferredmodule,
    #[serde(rename = "trustedtype")]
    Trustedtype,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PropertyPreviewType {
    #[default]
    #[serde(rename = "object")]
    Object,
    #[serde(rename = "function")]
    Function,
    #[serde(rename = "undefined")]
    Undefined,
    #[serde(rename = "string")]
    String,
    #[serde(rename = "number")]
    Number,
    #[serde(rename = "boolean")]
    Boolean,
    #[serde(rename = "symbol")]
    Symbol,
    #[serde(rename = "accessor")]
    Accessor,
    #[serde(rename = "bigint")]
    Bigint,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ReleaseObjectParams {
    #[serde(rename = "objectId")]
    pub object_id: RemoteObjectId,
}

impl Command for ReleaseObjectParams {
    const METHOD: &'static str = "Runtime.releaseObject";
    type Returns = ReleaseObjectReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ReleaseObjectReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RemoteObject {
    #[serde(rename = "type")]
    pub r#type: RemoteObjectType,
    #[serde(rename = "subtype", default, skip_serializing_if = "Option::is_none")]
    pub subtype: Option<RemoteObjectSubtype>,
    #[serde(rename = "className", default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(rename = "value", default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(
        rename = "unserializableValue",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub unserializable_value: Option<UnserializableValue>,
    #[serde(
        rename = "description",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub description: Option<String>,
    #[serde(
        rename = "deepSerializedValue",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub deep_serialized_value: Option<DeepSerializedValue>,
    #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<RemoteObjectId>,
    #[serde(rename = "preview", default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<ObjectPreview>,
    #[serde(
        rename = "customPreview",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub custom_preview: Option<CustomPreview>,
}

pub type RemoteObjectId = String;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RemoteObjectSubtype {
    #[default]
    #[serde(rename = "array")]
    Array,
    #[serde(rename = "null")]
    Null,
    #[serde(rename = "node")]
    Node,
    #[serde(rename = "regexp")]
    Regexp,
    #[serde(rename = "date")]
    Date,
    #[serde(rename = "map")]
    Map,
    #[serde(rename = "set")]
    Set,
    #[serde(rename = "weakmap")]
    Weakmap,
    #[serde(rename = "weakset")]
    Weakset,
    #[serde(rename = "iterator")]
    Iterator,
    #[serde(rename = "generator")]
    Generator,
    #[serde(rename = "error")]
    Error,
    #[serde(rename = "proxy")]
    Proxy,
    #[serde(rename = "promise")]
    Promise,
    #[serde(rename = "typedarray")]
    Typedarray,
    #[serde(rename = "arraybuffer")]
    Arraybuffer,
    #[serde(rename = "dataview")]
    Dataview,
    #[serde(rename = "webassemblymemory")]
    Webassemblymemory,
    #[serde(rename = "wasmvalue")]
    Wasmvalue,
    #[serde(rename = "deferredmodule")]
    Deferredmodule,
    #[serde(rename = "trustedtype")]
    Trustedtype,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RemoteObjectType {
    #[default]
    #[serde(rename = "object")]
    Object,
    #[serde(rename = "function")]
    Function,
    #[serde(rename = "undefined")]
    Undefined,
    #[serde(rename = "string")]
    String,
    #[serde(rename = "number")]
    Number,
    #[serde(rename = "boolean")]
    Boolean,
    #[serde(rename = "symbol")]
    Symbol,
    #[serde(rename = "bigint")]
    Bigint,
}

pub type ScriptId = String;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SerializationOptions {
    #[serde(rename = "serialization")]
    pub serialization: SerializationOptionsSerialization,
    #[serde(rename = "maxDepth", default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<i64>,
    #[serde(
        rename = "additionalParameters",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub additional_parameters: Option<serde_json::Value>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SerializationOptionsSerialization {
    #[default]
    #[serde(rename = "deep")]
    Deep,
    #[serde(rename = "json")]
    Json,
    #[serde(rename = "idOnly")]
    IdOnly,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StackTrace {
    #[serde(
        rename = "description",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub description: Option<String>,
    #[serde(rename = "callFrames")]
    pub call_frames: Vec<CallFrame>,
    #[serde(rename = "parent", default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Box<StackTrace>>,
    #[serde(rename = "parentId", default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<StackTraceId>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StackTraceId {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(
        rename = "debuggerId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub debugger_id: Option<UniqueDebuggerId>,
}

pub type TimeDelta = f64;

pub type Timestamp = f64;

pub type UniqueDebuggerId = String;

pub type UnserializableValue = String;
