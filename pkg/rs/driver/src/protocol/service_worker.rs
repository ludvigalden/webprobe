//! The `ServiceWorker` domain. Generated from the vendored protocol subset; maintained as source.

use super::{Command, Event};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisableParams {}

impl Command for DisableParams {
    const METHOD: &'static str = "ServiceWorker.disable";
    type Returns = DisableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisableReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableParams {}

impl Command for EnableParams {
    const METHOD: &'static str = "ServiceWorker.enable";
    type Returns = EnableReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnableReturns {}

pub type RegistrationId = String;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceWorkerRegistration {
    #[serde(rename = "registrationId")]
    pub registration_id: RegistrationId,
    #[serde(rename = "scopeURL")]
    pub scope_url: String,
    #[serde(rename = "isDeleted")]
    pub is_deleted: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceWorkerRouterCondition {
    #[serde(
        rename = "urlPattern",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub url_pattern: Option<String>,
    #[serde(
        rename = "requestMethod",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub request_method: Option<String>,
    #[serde(
        rename = "requestMode",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub request_mode: Option<String>,
    #[serde(
        rename = "requestDestination",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub request_destination: Option<String>,
    #[serde(
        rename = "runningStatus",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub running_status: Option<ServiceWorkerVersionRunningStatus>,
    #[serde(rename = "or", default, skip_serializing_if = "Option::is_none")]
    pub or: Option<Vec<ServiceWorkerRouterCondition>>,
    #[serde(rename = "not", default, skip_serializing_if = "Option::is_none")]
    pub not: Option<Box<ServiceWorkerRouterCondition>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceWorkerRouterRule {
    #[serde(rename = "condition")]
    pub condition: ServiceWorkerRouterCondition,
    #[serde(rename = "source")]
    pub source: ServiceWorkerRouterSource,
    #[serde(rename = "id")]
    pub id: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceWorkerRouterSource {
    #[serde(rename = "type")]
    pub r#type: ServiceWorkerRouterSourceType,
    #[serde(
        rename = "sourceDict",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub source_dict: Option<ServiceWorkerRouterSourceDict>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceWorkerRouterSourceDict {
    #[serde(rename = "cacheName")]
    pub cache_name: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ServiceWorkerRouterSourceType {
    #[default]
    #[serde(rename = "cache")]
    Cache,
    #[serde(rename = "fetchEvent")]
    FetchEvent,
    #[serde(rename = "network")]
    Network,
    #[serde(rename = "raceNetworkAndFetchHandler")]
    RaceNetworkAndFetchHandler,
    #[serde(rename = "raceNetworkAndCache")]
    RaceNetworkAndCache,
    #[serde(rename = "sourceDict")]
    SourceDict,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceWorkerVersion {
    #[serde(rename = "versionId")]
    pub version_id: String,
    #[serde(rename = "registrationId")]
    pub registration_id: RegistrationId,
    #[serde(rename = "scriptURL")]
    pub script_url: String,
    #[serde(rename = "runningStatus")]
    pub running_status: ServiceWorkerVersionRunningStatus,
    #[serde(rename = "status")]
    pub status: ServiceWorkerVersionStatus,
    #[serde(
        rename = "scriptLastModified",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub script_last_modified: Option<f64>,
    #[serde(
        rename = "scriptResponseTime",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub script_response_time: Option<f64>,
    #[serde(
        rename = "controlledClients",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub controlled_clients: Option<Vec<super::target::TargetId>>,
    #[serde(rename = "targetId", default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<super::target::TargetId>,
    #[serde(
        rename = "routerRules",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub router_rules: Option<String>,
    #[serde(
        rename = "typedRouterRules",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub typed_router_rules: Option<Vec<ServiceWorkerRouterRule>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ServiceWorkerVersionRunningStatus {
    #[default]
    #[serde(rename = "stopped")]
    Stopped,
    #[serde(rename = "starting")]
    Starting,
    #[serde(rename = "running")]
    Running,
    #[serde(rename = "stopping")]
    Stopping,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ServiceWorkerVersionStatus {
    #[default]
    #[serde(rename = "new")]
    New,
    #[serde(rename = "installing")]
    Installing,
    #[serde(rename = "installed")]
    Installed,
    #[serde(rename = "activating")]
    Activating,
    #[serde(rename = "activated")]
    Activated,
    #[serde(rename = "redundant")]
    Redundant,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WorkerRegistrationUpdated {
    #[serde(rename = "registrations")]
    pub registrations: Vec<ServiceWorkerRegistration>,
}

impl Event for WorkerRegistrationUpdated {
    const METHOD: &'static str = "ServiceWorker.workerRegistrationUpdated";
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WorkerVersionUpdated {
    #[serde(rename = "versions")]
    pub versions: Vec<ServiceWorkerVersion>,
}

impl Event for WorkerVersionUpdated {
    const METHOD: &'static str = "ServiceWorker.workerVersionUpdated";
}
