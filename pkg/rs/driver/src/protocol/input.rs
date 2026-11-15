//! The `Input` domain. Generated from the vendored protocol subset; maintained as source.

use super::Command;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DispatchKeyEventParams {
    #[serde(rename = "type")]
    pub r#type: DispatchKeyEventParamsType,
    #[serde(rename = "modifiers", default, skip_serializing_if = "Option::is_none")]
    pub modifiers: Option<i64>,
    #[serde(rename = "timestamp", default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<TimeSinceEpoch>,
    #[serde(rename = "text", default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(
        rename = "unmodifiedText",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub unmodified_text: Option<String>,
    #[serde(
        rename = "keyIdentifier",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub key_identifier: Option<String>,
    #[serde(rename = "code", default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(rename = "key", default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(
        rename = "windowsVirtualKeyCode",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub windows_virtual_key_code: Option<i64>,
    #[serde(
        rename = "nativeVirtualKeyCode",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub native_virtual_key_code: Option<i64>,
    #[serde(
        rename = "autoRepeat",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub auto_repeat: Option<bool>,
    #[serde(rename = "isKeypad", default, skip_serializing_if = "Option::is_none")]
    pub is_keypad: Option<bool>,
    #[serde(
        rename = "isSystemKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub is_system_key: Option<bool>,
    #[serde(rename = "location", default, skip_serializing_if = "Option::is_none")]
    pub location: Option<i64>,
    #[serde(rename = "commands", default, skip_serializing_if = "Option::is_none")]
    pub commands: Option<Vec<String>>,
}

impl Command for DispatchKeyEventParams {
    const METHOD: &'static str = "Input.dispatchKeyEvent";
    type Returns = DispatchKeyEventReturns;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DispatchKeyEventParamsType {
    #[default]
    #[serde(rename = "keyDown")]
    KeyDown,
    #[serde(rename = "keyUp")]
    KeyUp,
    #[serde(rename = "rawKeyDown")]
    RawKeyDown,
    #[serde(rename = "char")]
    Char,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DispatchKeyEventReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DispatchMouseEventParams {
    #[serde(rename = "type")]
    pub r#type: DispatchMouseEventParamsType,
    #[serde(rename = "x")]
    pub x: f64,
    #[serde(rename = "y")]
    pub y: f64,
    #[serde(rename = "modifiers", default, skip_serializing_if = "Option::is_none")]
    pub modifiers: Option<i64>,
    #[serde(rename = "timestamp", default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<TimeSinceEpoch>,
    #[serde(rename = "button", default, skip_serializing_if = "Option::is_none")]
    pub button: Option<MouseButton>,
    #[serde(rename = "buttons", default, skip_serializing_if = "Option::is_none")]
    pub buttons: Option<i64>,
    #[serde(
        rename = "clickCount",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub click_count: Option<i64>,
    #[serde(rename = "force", default, skip_serializing_if = "Option::is_none")]
    pub force: Option<f64>,
    #[serde(
        rename = "tangentialPressure",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub tangential_pressure: Option<f64>,
    #[serde(rename = "tiltX", default, skip_serializing_if = "Option::is_none")]
    pub tilt_x: Option<f64>,
    #[serde(rename = "tiltY", default, skip_serializing_if = "Option::is_none")]
    pub tilt_y: Option<f64>,
    #[serde(rename = "twist", default, skip_serializing_if = "Option::is_none")]
    pub twist: Option<i64>,
    #[serde(rename = "deltaX", default, skip_serializing_if = "Option::is_none")]
    pub delta_x: Option<f64>,
    #[serde(rename = "deltaY", default, skip_serializing_if = "Option::is_none")]
    pub delta_y: Option<f64>,
    #[serde(
        rename = "pointerType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pointer_type: Option<DispatchMouseEventParamsPointerType>,
}

impl Command for DispatchMouseEventParams {
    const METHOD: &'static str = "Input.dispatchMouseEvent";
    type Returns = DispatchMouseEventReturns;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DispatchMouseEventParamsPointerType {
    #[default]
    #[serde(rename = "mouse")]
    Mouse,
    #[serde(rename = "pen")]
    Pen,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DispatchMouseEventParamsType {
    #[default]
    #[serde(rename = "mousePressed")]
    MousePressed,
    #[serde(rename = "mouseReleased")]
    MouseReleased,
    #[serde(rename = "mouseMoved")]
    MouseMoved,
    #[serde(rename = "mouseWheel")]
    MouseWheel,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DispatchMouseEventReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DispatchTouchEventParams {
    #[serde(rename = "type")]
    pub r#type: DispatchTouchEventParamsType,
    #[serde(rename = "touchPoints")]
    pub touch_points: Vec<TouchPoint>,
    #[serde(rename = "modifiers", default, skip_serializing_if = "Option::is_none")]
    pub modifiers: Option<i64>,
    #[serde(rename = "timestamp", default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<TimeSinceEpoch>,
}

impl Command for DispatchTouchEventParams {
    const METHOD: &'static str = "Input.dispatchTouchEvent";
    type Returns = DispatchTouchEventReturns;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DispatchTouchEventParamsType {
    #[default]
    #[serde(rename = "touchStart")]
    TouchStart,
    #[serde(rename = "touchEnd")]
    TouchEnd,
    #[serde(rename = "touchMove")]
    TouchMove,
    #[serde(rename = "touchCancel")]
    TouchCancel,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DispatchTouchEventReturns {}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct InsertTextParams {
    #[serde(rename = "text")]
    pub text: String,
}

impl Command for InsertTextParams {
    const METHOD: &'static str = "Input.insertText";
    type Returns = InsertTextReturns;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct InsertTextReturns {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum MouseButton {
    #[default]
    #[serde(rename = "none")]
    None,
    #[serde(rename = "left")]
    Left,
    #[serde(rename = "middle")]
    Middle,
    #[serde(rename = "right")]
    Right,
    #[serde(rename = "back")]
    Back,
    #[serde(rename = "forward")]
    Forward,
}

pub type TimeSinceEpoch = f64;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TouchPoint {
    #[serde(rename = "x")]
    pub x: f64,
    #[serde(rename = "y")]
    pub y: f64,
    #[serde(rename = "radiusX", default, skip_serializing_if = "Option::is_none")]
    pub radius_x: Option<f64>,
    #[serde(rename = "radiusY", default, skip_serializing_if = "Option::is_none")]
    pub radius_y: Option<f64>,
    #[serde(
        rename = "rotationAngle",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub rotation_angle: Option<f64>,
    #[serde(rename = "force", default, skip_serializing_if = "Option::is_none")]
    pub force: Option<f64>,
    #[serde(
        rename = "tangentialPressure",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub tangential_pressure: Option<f64>,
    #[serde(rename = "tiltX", default, skip_serializing_if = "Option::is_none")]
    pub tilt_x: Option<f64>,
    #[serde(rename = "tiltY", default, skip_serializing_if = "Option::is_none")]
    pub tilt_y: Option<f64>,
    #[serde(rename = "twist", default, skip_serializing_if = "Option::is_none")]
    pub twist: Option<i64>,
    #[serde(rename = "id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<f64>,
}
