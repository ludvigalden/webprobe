//! The per-class capability declarations. They are data, declared from
//! recorded facts about each backend, never probed at run time.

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
    // setBypassServiceWorker is absent and there is no ServiceWorker
    // domain: pending a recorded verification.
    (SwBlock, Pending),
    (SwRegister, Pending),
    // setDownloadBehavior is dispatched, pending a recorded verification.
    (Downloads, Pending),
    // queryAXTree is dispatched, pending a recorded verification.
    (AxTree, Pending),
    // No CSP violation reporting is known to reach the protocol.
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
