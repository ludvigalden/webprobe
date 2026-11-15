//! The `Emulation` domain. Generated from the vendored protocol subset; maintained as source.

use super::Command;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClearDeviceMetricsOverrideParams {}

impl Command for ClearDeviceMetricsOverrideParams {
    const METHOD: &'static str = "Emulation.clearDeviceMetricsOverride";
    type Returns = ClearDeviceMetricsOverrideReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClearDeviceMetricsOverrideReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DevicePosture {
    #[serde(rename = "type")]
    pub r#type: DevicePostureType,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DevicePostureType {
    #[default]
    #[serde(rename = "continuous")]
    Continuous,
    #[serde(rename = "folded")]
    Folded,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DisplayFeature {
    #[serde(rename = "orientation")]
    pub orientation: DisplayFeatureOrientation,
    #[serde(rename = "offset")]
    pub offset: i64,
    #[serde(rename = "maskLength")]
    pub mask_length: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DisplayFeatureOrientation {
    #[default]
    #[serde(rename = "vertical")]
    Vertical,
    #[serde(rename = "horizontal")]
    Horizontal,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MediaFeature {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "value")]
    pub value: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ScreenOrientation {
    #[serde(rename = "type")]
    pub r#type: ScreenOrientationType,
    #[serde(rename = "angle")]
    pub angle: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ScreenOrientationType {
    #[default]
    #[serde(rename = "portraitPrimary")]
    PortraitPrimary,
    #[serde(rename = "portraitSecondary")]
    PortraitSecondary,
    #[serde(rename = "landscapePrimary")]
    LandscapePrimary,
    #[serde(rename = "landscapeSecondary")]
    LandscapeSecondary,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetDeviceMetricsOverrideParams {
    #[serde(rename = "width")]
    pub width: i64,
    #[serde(rename = "height")]
    pub height: i64,
    #[serde(rename = "deviceScaleFactor")]
    pub device_scale_factor: f64,
    #[serde(rename = "mobile")]
    pub mobile: bool,
    #[serde(rename = "scale", default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<f64>,
    #[serde(
        rename = "screenWidth",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub screen_width: Option<i64>,
    #[serde(
        rename = "screenHeight",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub screen_height: Option<i64>,
    #[serde(rename = "positionX", default, skip_serializing_if = "Option::is_none")]
    pub position_x: Option<i64>,
    #[serde(rename = "positionY", default, skip_serializing_if = "Option::is_none")]
    pub position_y: Option<i64>,
    #[serde(
        rename = "dontSetVisibleSize",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub dont_set_visible_size: Option<bool>,
    #[serde(
        rename = "screenOrientation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub screen_orientation: Option<ScreenOrientation>,
    #[serde(rename = "viewport", default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<super::page::Viewport>,
    #[serde(
        rename = "displayFeature",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub display_feature: Option<DisplayFeature>,
    #[serde(
        rename = "devicePosture",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub device_posture: Option<DevicePosture>,
    #[serde(
        rename = "scrollbarType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub scrollbar_type: Option<SetDeviceMetricsOverrideParamsScrollbarType>,
    #[serde(
        rename = "screenOrientationLockEmulation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub screen_orientation_lock_emulation: Option<bool>,
    #[serde(
        rename = "viewportMeta",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub viewport_meta: Option<SetDeviceMetricsOverrideParamsViewportMeta>,
    #[serde(
        rename = "textLayoutMode",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub text_layout_mode: Option<SetDeviceMetricsOverrideParamsTextLayoutMode>,
}

impl Command for SetDeviceMetricsOverrideParams {
    const METHOD: &'static str = "Emulation.setDeviceMetricsOverride";
    type Returns = SetDeviceMetricsOverrideReturns;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SetDeviceMetricsOverrideParamsScrollbarType {
    #[default]
    #[serde(rename = "overlay")]
    Overlay,
    #[serde(rename = "default")]
    Default,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SetDeviceMetricsOverrideParamsTextLayoutMode {
    #[default]
    #[serde(rename = "mobile")]
    Mobile,
    #[serde(rename = "default")]
    Default,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SetDeviceMetricsOverrideParamsViewportMeta {
    #[default]
    #[serde(rename = "enable")]
    Enable,
    #[serde(rename = "default")]
    Default,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetDeviceMetricsOverrideReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetEmulatedMediaParams {
    #[serde(rename = "media", default, skip_serializing_if = "Option::is_none")]
    pub media: Option<String>,
    #[serde(rename = "features", default, skip_serializing_if = "Option::is_none")]
    pub features: Option<Vec<MediaFeature>>,
}

impl Command for SetEmulatedMediaParams {
    const METHOD: &'static str = "Emulation.setEmulatedMedia";
    type Returns = SetEmulatedMediaReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetEmulatedMediaReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetLocaleOverrideParams {
    #[serde(rename = "locale", default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
}

impl Command for SetLocaleOverrideParams {
    const METHOD: &'static str = "Emulation.setLocaleOverride";
    type Returns = SetLocaleOverrideReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetLocaleOverrideReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetScriptExecutionDisabledParams {
    #[serde(rename = "value")]
    pub value: bool,
}

impl Command for SetScriptExecutionDisabledParams {
    const METHOD: &'static str = "Emulation.setScriptExecutionDisabled";
    type Returns = SetScriptExecutionDisabledReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetScriptExecutionDisabledReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetTimezoneOverrideParams {
    #[serde(rename = "timezoneId")]
    pub timezone_id: String,
}

impl Command for SetTimezoneOverrideParams {
    const METHOD: &'static str = "Emulation.setTimezoneOverride";
    type Returns = SetTimezoneOverrideReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetTimezoneOverrideReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetTouchEmulationEnabledParams {
    #[serde(rename = "enabled")]
    pub enabled: bool,
    #[serde(
        rename = "maxTouchPoints",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub max_touch_points: Option<i64>,
}

impl Command for SetTouchEmulationEnabledParams {
    const METHOD: &'static str = "Emulation.setTouchEmulationEnabled";
    type Returns = SetTouchEmulationEnabledReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SetTouchEmulationEnabledReturns {}
