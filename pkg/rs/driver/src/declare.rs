//! The per-class capability declarations. They are data, declared from
//! recorded facts about each backend, never probed at run time.

use webprobe_lease::Class;
use webprobe_plan::Capability::*;
use webprobe_plan::Support::{No, Pending, Yes};
use webprobe_plan::{Declaration, declare};

/// The full class: a rendering chromium.
pub const FULL: Declaration = declare(&[
    (Dom, Yes),
    (Js, Yes),
    (ConsoleEvents, Yes),
    (NetworkEvents, Yes),
    (FetchRouting, Yes),
    (CookieJar, Yes),
    (InputElement, Yes),
    (Keyboard, Yes),
    (EmulationViewport, Yes),
    (EmulationEnvironment, Yes),
    (CertIgnore, Yes),
    (SwBlock, Yes),
    (SwRegister, Yes),
    (Downloads, Yes),
    (AxTree, Yes),
    (CspEvents, Yes),
    (Layout, Yes),
    (Paint, Yes),
    (MediaEmulation, Yes),
    (Animations, Yes),
    (HoverElement, Yes),
    (PointerCoordinate, Yes),
    (ScrollCoordinate, Yes),
    (MultiPageContext, Yes),
    (PersistentProfile, Yes),
    (Extensions, Yes),
    (ClientCert, Yes),
]);

const _: () = assert!(FULL.all_yes(), "the full class declares every capability");

/// The light class: lightpanda, as verified at revision 63665f81. DOM and
/// script without layout or paint.
pub const LIGHT: Declaration = declare(&[
    (Dom, Yes),
    (Js, Yes),
    (ConsoleEvents, Yes),
    (NetworkEvents, Yes),
    (FetchRouting, Yes),
    (CookieJar, Yes),
    (InputElement, Yes),
    (Keyboard, Yes),
    (EmulationViewport, Yes),
    // setLocaleOverride, setTimezoneOverride, setScriptExecutionDisabled:
    // absent from the backend's dispatch.
    (EmulationEnvironment, No),
    (CertIgnore, Yes),
    // No ServiceWorker domain exists and navigator.serviceWorker is
    // absent on the verified build: there is nothing to block. Recorded
    // against 63665f81 by the light capability probes.
    (SwBlock, No),
    // navigator.serviceWorker is absent; a registration cannot even be
    // attempted. Recorded against 63665f81 by the light capability
    // probes.
    (SwRegister, No),
    // Browser.setDownloadBehavior is accepted, but no file ever lands:
    // an accepted reply is not behaviour. Recorded against 63665f81 by
    // the light capability probes.
    (Downloads, No),
    // queryAXTree answers by node id and marks a display:none subtree
    // ignored — recorded against 63665f81 — but the cross-class locator
    // comparison it exists for has not been made, so support stays
    // pending that recorded verification.
    (AxTree, Pending),
    // No Log, console or loadingFailed event observes a content-security
    // policy violation on the verified build. Recorded against 63665f81
    // by the light capability probes.
    (CspEvents, No),
    (Layout, No),
    (Paint, No),
    // setEmulatedMedia is dispatched as a no-op.
    (MediaEmulation, No),
    (Animations, No),
    (HoverElement, No),
    (PointerCoordinate, No),
    (ScrollCoordinate, No),
    (MultiPageContext, No),
    (PersistentProfile, No),
    (Extensions, No),
    (ClientCert, No),
]);

/// The conservative light set: the 63665f81 declaration with its
/// pending entries floored — every verified light revision's worst
/// case in one. Recompute whenever a revision is verified or retired.
pub const CONSERVATIVE_LIGHT: Declaration = declare(&[
    (Dom, Yes),
    (Js, Yes),
    (ConsoleEvents, Yes),
    (NetworkEvents, Yes),
    (FetchRouting, Yes),
    (CookieJar, Yes),
    (InputElement, Yes),
    (Keyboard, Yes),
    (EmulationViewport, Yes),
    (EmulationEnvironment, No),
    (CertIgnore, Yes),
    (SwBlock, No),
    (SwRegister, No),
    (Downloads, No),
    (AxTree, No),
    (CspEvents, No),
    (Layout, No),
    (Paint, No),
    (MediaEmulation, No),
    (Animations, No),
    (HoverElement, No),
    (PointerCoordinate, No),
    (ScrollCoordinate, No),
    (MultiPageContext, No),
    (PersistentProfile, No),
    (Extensions, No),
    (ClientCert, No),
]);

/// The conservative set for the full class: every verified revision to
/// date declares every capability, so the worst case is all-yes.
pub const CONSERVATIVE_FULL: Declaration = declare(&[
    (Dom, Yes),
    (Js, Yes),
    (ConsoleEvents, Yes),
    (NetworkEvents, Yes),
    (FetchRouting, Yes),
    (CookieJar, Yes),
    (InputElement, Yes),
    (Keyboard, Yes),
    (EmulationViewport, Yes),
    (EmulationEnvironment, Yes),
    (CertIgnore, Yes),
    (SwBlock, Yes),
    (SwRegister, Yes),
    (Downloads, Yes),
    (AxTree, Yes),
    (CspEvents, Yes),
    (Layout, Yes),
    (Paint, Yes),
    (MediaEmulation, Yes),
    (Animations, Yes),
    (HoverElement, Yes),
    (PointerCoordinate, Yes),
    (ScrollCoordinate, Yes),
    (MultiPageContext, Yes),
    (PersistentProfile, Yes),
    (Extensions, Yes),
    (ClientCert, Yes),
]);

const _: () = assert!(
    CONSERVATIVE_FULL.all_yes(),
    "the conservative full set is every capability"
);

/// The binary identities whose behaviour the declarations record. A
/// version is verified by a recorded work test against exactly these
/// builds; anything else gets the class's conservative set.
const LIGHT_VERIFIED: &[&str] = &["1.0.0-nightly.6736+63665f81"];
const FULL_VERIFIED: &[&str] = &["156.0.8078.73"];

/// What a resolved binary's identity resolved to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The version the identity named: the managed install's recorded
    /// version, or the `--version` token an override printed.
    pub version: String,
    /// Whether that version is one the declarations were recorded
    /// against.
    pub verified: bool,
}

impl Identity {
    /// The identity of a version the resolution itself named or an
    /// override's `--version` line carried. Unknown spellings are
    /// unverified, never refused: the run proceeds on the conservative
    /// set and says so.
    pub fn of(class: Class, version: &str) -> Self {
        let verified = match class {
            Class::Light => LIGHT_VERIFIED.contains(&version),
            _ => FULL_VERIFIED.contains(&version),
        };
        Self {
            version: version.to_owned(),
            verified,
        }
    }

    /// The identity an override's version line names: the first
    /// whitespace token the verification table knows, else the whole
    /// line, unverified. The line a nightly prints is the only channel
    /// that names its revision.
    pub fn from_line(class: Class, line: &str) -> Self {
        let table = match class {
            Class::Light => LIGHT_VERIFIED,
            _ => FULL_VERIFIED,
        };
        match line.split_whitespace().find(|token| table.contains(token)) {
            Some(token) => Self::of(class, token),
            None => Self {
                version: line.to_owned(),
                verified: false,
            },
        }
    }

    /// The declaration this identity is allowed to speak for.
    pub fn declaration(&self, class: Class) -> Declaration {
        if self.verified {
            match class {
                Class::Light => LIGHT,
                _ => FULL,
            }
        } else {
            match class {
                Class::Light => CONSERVATIVE_LIGHT,
                _ => CONSERVATIVE_FULL,
            }
        }
    }
}
