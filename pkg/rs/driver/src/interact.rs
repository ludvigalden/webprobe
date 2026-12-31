//! The interaction helpers: the capability gate ahead of any protocol
//! call, the per-class dispatch mechanisms and the key table. The
//! trait methods themselves live in `page.rs`'s one trait impl.

use serde_json::{Value as Json, json};
use webprobe_kdl::types::Button;
use webprobe_lease::Class;
use webprobe_plan::{Capability, Support};

use crate::Error;
use crate::page::{CdpPage, PageError};
use crate::session::Session;

impl CdpPage {
    /// Refuse unless the declaration supports `capability` outright.
    /// The check runs before any protocol call, so a refused step never
    /// reaches the browser — the boundary re-check the plan's own class
    /// table answers for first.
    pub(crate) fn gate(&self, capability: Capability) -> Result<(), PageError> {
        match self.declaration().support(capability) {
            Support::Yes => Ok(()),
            _ => Err(PageError::CapabilityRefused(capability.spelling())),
        }
    }

    /// The class mechanism: node-addressed input on light, trusted
    /// coordinate input on full.
    pub(crate) fn light(&self) -> bool {
        self.driver.class() == Class::Light
    }

    /// One node-addressed click on the light class.
    pub(crate) fn click_node(&mut self, target: &str) -> Result<String, PageError> {
        let node = self.node_id(target)?;
        self.session()?
            .call("LP.clickNode", json!({ "nodeId": node }))
            .map_err(backend)?;
        Ok(format!("clickNode {target}"))
    }

    /// One mouse event dispatch, keeping the tracked pointer current.
    pub(crate) fn mouse(&mut self, x: f64, y: f64, event: Json) -> Result<(), PageError> {
        let answer = self.session()?.call("Input.dispatchMouseEvent", event);
        // A frame of another process that goes as the pointer comes takes
        // the browser's answer with it.
        if answer.is_err() && self.frame_taken() {
            return Err(self.here()?.gone().into());
        }
        answer.map_err(backend)?;
        self.pointer = (x, y);
        Ok(())
    }

    /// One trusted click at viewport coordinates.
    pub(crate) fn dispatch_click(
        &mut self,
        x: f64,
        y: f64,
        button: Button,
        count: u64,
        modifiers: &[String],
    ) -> Result<(), PageError> {
        let button_word = match button {
            Button::Left => "left",
            Button::Middle => "middle",
            _ => "right",
        };
        let bits = click_modifier_bits(modifiers)?;
        let page = self.session()?.clone();
        // One press/release pair per click, the Nth carrying clickCount
        // N: a double click is two events, not one event with detail 2.
        for at in 1..=count.max(1) {
            let pressed = self.mouse(
                x,
                y,
                json!({
                    "type": "mousePressed",
                    "x": x,
                    "y": y,
                    "button": button_word,
                    "clickCount": at,
                    "modifiers": bits,
                }),
            );
            match sent(&page, at == 1, pressed)? {
                Took::Answered => {}
                Took::Closed => return closed_at("click", at, count),
                Took::Gone => return closed_at("click", at - 1, count),
            }
            let released = self.mouse(
                x,
                y,
                json!({
                    "type": "mouseReleased",
                    "x": x,
                    "y": y,
                    "button": button_word,
                    "clickCount": at,
                    "modifiers": bits,
                }),
            );
            // The press was taken, so the click was made however its
            // release fared.
            if sent(&page, false, released)? != Took::Answered {
                return closed_at("click", at, count);
            }
        }
        Ok(())
    }
}

/// What came of one input event sent to a page.
#[derive(PartialEq, Eq)]
pub(crate) enum Took {
    /// The browser answered for it.
    Answered,
    /// The page closed with it unanswered: a page that closes itself at the
    /// event mostly takes the answer with it, and the event was made.
    Closed,
    /// The browser refused it, the page being gone already.
    Gone,
}

/// What came of one input event sent to `page`. One refused before the
/// `first` was taken never reached a page, which is the step's error.
pub(crate) fn sent(
    page: &Session,
    first: bool,
    sent: Result<(), PageError>,
) -> Result<Took, PageError> {
    let Err(error) = sent else {
        return Ok(Took::Answered);
    };
    let refused = matches!(&error, PageError::Backend(Error::Protocol(why))
        if why.contains("Session with given id not found"));
    if (first && refused) || !page.transport().closed(&page.session_id) {
        return Err(error);
    }
    Ok(if refused { Took::Gone } else { Took::Closed })
}

/// How `what` ended whose page closed at the `at`th of its `count`: it was
/// made, unless there was more to do.
pub(crate) fn closed_at(what: &str, at: u64, count: u64) -> Result<(), PageError> {
    if at >= count {
        return Ok(());
    }
    Err(PageError::PageGone(format!(
        "the page closed itself at {what} {at} of {count}"
    )))
}

/// One key a chord names: its spelling, its code, its virtual key code,
/// and the text a press of it types.
pub(crate) struct Key {
    pub(crate) spelling: String,
    code: Option<String>,
    virtual_code: Option<i64>,
    pub(crate) text: Option<String>,
}

/// The key a chord's last segment names. The schema admits any
/// alphanumeric word; the ones without a dispatch table refuse here. A
/// held Shift changes what a character key types: the browser takes
/// the event's text as given, so the shifted character is spelled here.
pub(crate) fn key_of(chord: &str) -> Result<Key, PageError> {
    let (held, word) = parts(chord);
    let shifted = held.contains(&"Shift");
    let named = |spelling: &str, code: &str, virtual_code: i64| Key {
        spelling: spelling.to_owned(),
        code: Some(code.to_owned()),
        virtual_code: Some(virtual_code),
        text: None,
    };
    let key = match word {
        // The text a keyboard's Enter carries: without it no line breaks
        // and no form is submitted.
        "Enter" => Some(Key {
            text: Some("\r".to_owned()),
            ..named("Enter", "Enter", 13)
        }),
        "Tab" => Some(named("Tab", "Tab", 9)),
        "Escape" => Some(named("Escape", "Escape", 27)),
        "Backspace" => Some(named("Backspace", "Backspace", 8)),
        "Delete" => Some(named("Delete", "Delete", 46)),
        "Home" => Some(named("Home", "Home", 36)),
        "End" => Some(named("End", "End", 35)),
        "PageUp" => Some(named("PageUp", "PageUp", 33)),
        "PageDown" => Some(named("PageDown", "PageDown", 34)),
        "ArrowUp" => Some(named("ArrowUp", "ArrowUp", 38)),
        "ArrowDown" => Some(named("ArrowDown", "ArrowDown", 40)),
        "ArrowLeft" => Some(named("ArrowLeft", "ArrowLeft", 37)),
        "ArrowRight" => Some(named("ArrowRight", "ArrowRight", 39)),
        "Space" => Some(Key {
            spelling: " ".to_owned(),
            code: Some("Space".to_owned()),
            virtual_code: Some(32),
            text: Some(" ".to_owned()),
        }),
        _ => {
            let mut characters = word.chars();
            let one = characters.next().filter(|_| characters.next().is_none());
            one.map(|character| {
                let upper = character.to_ascii_uppercase();
                let typed = if shifted {
                    shift_of(character)
                } else {
                    character
                };
                let code = character
                    .is_ascii_alphabetic()
                    .then(|| format!("Key{}", upper))
                    .or_else(|| {
                        character
                            .is_ascii_digit()
                            .then(|| format!("Digit{character}"))
                    });
                // A sign's character number names another key to the
                // browser: a full stop's is `Delete`'s.
                let sign = SIGNS.iter().find(|s| s.0 == character || s.1 == character);
                let code = code.or_else(|| sign.map(|s| s.2.to_owned()));
                let number = if character.is_ascii_alphanumeric() {
                    Some(i64::from(u32::from(upper)))
                } else {
                    sign.map(|s| s.3)
                };
                Key {
                    spelling: typed.to_string(),
                    code,
                    virtual_code: number,
                    text: Some(typed.to_string()),
                }
            })
        }
    };
    key.ok_or_else(|| PageError::KeyUnknown(chord.to_owned()))
}

/// The character a shifted key types on the US layout the key codes
/// above already assume: a letter's upper case, a digit's symbol.
fn shift_of(character: char) -> char {
    match character {
        '1' => '!',
        '2' => '@',
        '3' => '#',
        '4' => '$',
        '5' => '%',
        '6' => '^',
        '7' => '&',
        '8' => '*',
        '9' => '(',
        '0' => ')',
        other => SIGNS
            .iter()
            .find(|sign| sign.0 == other)
            .map_or_else(|| upper_of(other), |sign| sign.1),
    }
}

/// A letter's one capital, `å`'s too; `ß` has none of one character.
fn upper_of(character: char) -> char {
    let mut upper = character.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(one), None) => one,
        _ => character,
    }
}

/// The sign keys of a US keyboard: what each types, what it types under
/// Shift, its code and its virtual key code.
const SIGNS: [(char, char, &str, i64); 11] = [
    (';', ':', "Semicolon", 186),
    ('=', '+', "Equal", 187),
    (',', '<', "Comma", 188),
    ('-', '_', "Minus", 189),
    ('.', '>', "Period", 190),
    ('/', '?', "Slash", 191),
    ('`', '~', "Backquote", 192),
    ('[', '{', "BracketLeft", 219),
    ('\\', '|', "Backslash", 220),
    (']', '}', "BracketRight", 221),
    ('\'', '"', "Quote", 222),
];

/// A chord's held prefixes and its key, which may itself be `+`.
fn parts(chord: &str) -> (Vec<&str>, &str) {
    let (held, key) = match chord.strip_suffix('+') {
        Some(held) if held.is_empty() || held.ends_with('+') => {
            (held.strip_suffix('+').unwrap_or_default(), "+")
        }
        _ => chord.rsplit_once('+').unwrap_or(("", chord)),
    };
    (held.split('+').filter(|one| !one.is_empty()).collect(), key)
}

pub(crate) fn set_key_fields(event: &mut Json, key: &Key) {
    if let Some(code) = &key.code {
        event["code"] = json!(code);
    }
    if let Some(code) = key.virtual_code {
        event["windowsVirtualKeyCode"] = json!(code);
    }
}

/// The bit of Shift, the one modifier under which a key still types.
pub(crate) const SHIFT_BIT: i64 = 8;

/// The CDP modifier bits the chord prefixes name.
fn chord_bits(chord: &str) -> Result<i64, PageError> {
    let mut bits = 0i64;
    for prefix in &parts(chord).0 {
        bits |= match *prefix {
            "Alt" => 1,
            "Control" => 2,
            "Meta" => 4,
            "Shift" => SHIFT_BIT,
            other => return Err(PageError::KeyUnknown(other.to_owned())),
        };
    }
    Ok(bits)
}

/// The CDP modifier bits a click's `modifiers` name. A chord of a key
/// press is modifiers and then the key typed, but a click types no key,
/// so every segment of a click's chord that names a modifier is held:
/// `Control`, `Shift+Alt` and `Control+Click` all hold what they name.
pub(crate) fn click_modifier_bits(modifiers: &[String]) -> Result<i64, PageError> {
    let mut bits = 0i64;
    for chord in modifiers {
        let parts: Vec<&str> = chord.split('+').collect();
        let last = parts.last().copied().unwrap_or_default();
        bits |= chord_bits(chord)?;
        bits |= match last {
            "Alt" => 1,
            "Control" => 2,
            "Meta" => 4,
            "Shift" => 8,
            _ => 0,
        };
    }
    Ok(bits)
}

pub(crate) fn modifier_bits(modifiers: &[String]) -> Result<i64, PageError> {
    modifiers.iter().map(|chord| chord_bits(chord)).sum()
}

pub(crate) fn quote(text: &str) -> Result<String, PageError> {
    serde_json::to_string(text)
        .map_err(|error| PageError::Backend(Error::Protocol(format!("the argument: {error}"))))
}

fn backend(error: Error) -> PageError {
    PageError::Backend(error)
}

/// Whether a chord pastes: Control or Meta with `v`, or Shift with Insert.
pub fn pastes(chord: &str) -> bool {
    let Some((held, key)) = chord.rsplit_once('+') else {
        return false;
    };
    let mut held = held.split('+');
    match key {
        "Insert" => held.any(|one| one == "Shift"),
        "v" | "V" => held.any(|one| matches!(one, "Control" | "Meta")),
        _ => false,
    }
}
