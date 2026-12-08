//! The per-class capability declarations. They are data, declared from
//! recorded facts about each backend, never probed at run time.

use webprobe_lease::Class;
use webprobe_plan::Capability::*;
use webprobe_plan::Support::{No, Yes};
use webprobe_plan::{Declaration, declare};

/// The full class: a rendering chromium.
pub const FULL: Declaration = declare(&[
    (Dom, Yes),
    (Js, Yes),
    (ConsoleEvents, Yes),
    (NetworkEvents, Yes),
    // Chromium's Network domain reports every request of a session it is
    // enabled on: `requestWillBeSent` with the method, URL, headers and
    // post data, `loadingFinished.encodedDataLength` and `loadingFailed`
    // (the vendored protocol). The driver enables it on every page it
    // attaches, so the transport's counter sees each one.
    (NetworkCounters, Yes),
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
    // The main document's response body through
    // Network.getResponseBody on the navigation request, and the
    // shadow-root-inclusive serialisation through
    // Element.getHTML({serializableShadowRoots}): both are the
    // protocol's own methods on the verified build; the drive fixtures
    // exec-html-source and exec-html-shadow pin them.
    (SourceBody, Yes),
    (ShadowSerialize, Yes),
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
    // Two created contexts live at once, pages under their own context
    // ids, jars isolated: a cookie written in one is invisible in the
    // other (recorded probe, 2026-11-10, managed 156.0.8078.73).
    (MultiBrowserContext, Yes),
    (PersistentProfile, Yes),
    (Extensions, Yes),
    (ClientCert, Yes),
    // `eval` under the layout tripwire: the read of a layout API inside
    // an eval refuses the step instead of answering faux numbers.
    (EvalScript, Yes),
    // The inspector-stylesheet channel (CSS.createStyleSheet +
    // CSS.setStyleSheetText) answers and reflows a rem-sized box on the
    // verified build (recorded probe, 2026-11-08).
    (TextZoom, Yes),
    // A `window.open` and a `target=_blank` link each announce a page
    // target whose openerId is the opener, inside the opener's own
    // browser context (recorded probe, 2026-11-13, managed
    // 156.0.8078.73).
    (Popups, Yes),
]);

const _: () = assert!(FULL.all_yes(), "the full class declares every capability");

/// The light class: lightpanda, as verified at 1.0.4 (the managed
/// default). DOM and script without layout or paint.
pub const LIGHT: Declaration = declare(&[
    (Dom, Yes),
    (Js, Yes),
    (ConsoleEvents, Yes),
    (NetworkEvents, Yes),
    // Lightpanda emits the network events the idle accounting reads, but
    // no recording shows a `loadingFinished.encodedDataLength` it can
    // be billed by (the 1.0.4 probes predate the counter): declared No
    // until a probe records them, so a light run's `net` meter is
    // `null`, never a zero.
    (NetworkCounters, No),
    // The driver's router shape (Fetch.enable patterns, requestPaused
    // answered by fail/fulfill/continue) holds at 1.0.4 with exact
    // full-class fidelity, 5/5 per mode (recorded probe, 2026-11-15),
    // superseding the 2026-11-04 "intercepts nothing" record.
    (FetchRouting, Yes),
    (CookieJar, Yes),
    (InputElement, Yes),
    (Keyboard, Yes),
    (EmulationViewport, Yes),
    // The locale and timezone overrides are accepted but change neither
    // navigator.language nor the time zone; setScriptExecutionDisabled
    // is refused by name. Recorded against 1.0.4.
    (EmulationEnvironment, No),
    (CertIgnore, Yes),
    // No ServiceWorker domain exists and navigator.serviceWorker is
    // absent on the verified build: there is nothing to block. Recorded
    // against 1.0.4 by the light capability probes.
    (SwBlock, No),
    // navigator.serviceWorker is absent; a registration cannot even be
    // attempted. Recorded against 1.0.4 by the light capability probes.
    (SwRegister, No),
    // Browser.setDownloadBehavior lands byte-exact files (recorded
    // probe, 2026-11-15, lightpanda 1.0.4), with a declared limitation:
    // the engine emits no CDP download events at all, so completion is
    // observed by polling the sink for the file's appearance and a
    // stable size, and a server Content-Disposition filename wins over
    // the link's `download` attribute (which full honours; without the
    // header the attribute names the file on both classes).
    (Downloads, Yes),
    // Not verified on 1.0.4: whether Network.getResponseBody answers the
    // main frame's navigation request, and whether getHTML takes
    // serializableShadowRoots, are unrecorded, so neither is declared.
    (SourceBody, No),
    (ShadowSerialize, No),
    // queryAXTree answers by node id and marks display:none subtrees
    // ignored, and the cross-class locator comparison passed with zero
    // differences on 2026-11-06 and again on 1.0.4: role and label
    // resolve on light.
    (AxTree, Yes),
    // No Log, console or loadingFailed event observes a content-security
    // policy violation on the verified build. Recorded against 1.0.4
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
    // 1.0.4 grants a second concurrent target in one browser context
    // and routes its events per target — console and frameNavigated
    // arrive on the owning session, never crossed (recorded probe,
    // 2026-11-15); 1.0.2 refused the second target outright.
    (MultiPageContext, Yes),
    // Target.createBrowserContext refuses a second context ("Cannot
    // have more than one browser context at a time") on the verified
    // build (recorded probe, 2026-11-10, re-recorded against 1.0.4):
    // one at a time is the recorded cardinality.
    (MultiBrowserContext, No),
    (PersistentProfile, No),
    (Extensions, No),
    (ClientCert, No),
    // The layout-API tripwire was proven on the verified light build
    // (isolated-world wrap, addBinding round-trip) and again when the
    // product form was landed: a wrapped eval answers JSON, a layout
    // read refuses.
    (EvalScript, Yes),
    // The inspector-stylesheet channel does not exist: CSS.enable is
    // accepted but CSS.createStyleSheet is not dispatched on the
    // verified build (recorded probe, 2026-11-08). An accepted reply on
    // the enable is not the channel.
    (TextZoom, No),
    // window.open answers a window object but no target is announced:
    // no Target.targetCreated, and getTargets lists the opener alone
    // (recorded probe, 2026-11-13, re-recorded against 1.0.4).
    (Popups, No),
]);

/// The conservative light set: the 1.0.4 declaration with its pending
/// entries floored — every verified light revision's worst case in
/// one. Recompute whenever a revision is verified or retired.
pub const CONSERVATIVE_LIGHT: Declaration = declare(&[
    (Dom, Yes),
    (Js, Yes),
    (ConsoleEvents, Yes),
    (NetworkEvents, Yes),
    // The verified light revision declares No.
    (NetworkCounters, No),
    // 1.0.4, the only verified light revision, routes fetches in the
    // driver's router shape, so the worst case across verified
    // revisions is Yes.
    (FetchRouting, Yes),
    (CookieJar, Yes),
    (InputElement, Yes),
    (Keyboard, Yes),
    (EmulationViewport, Yes),
    (EmulationEnvironment, No),
    (CertIgnore, Yes),
    (SwBlock, No),
    (SwRegister, No),
    // 1.0.4, the only verified light revision, lands downloads by
    // polling (no completion events), so the worst case across verified
    // revisions is Yes.
    (Downloads, Yes),
    (SourceBody, No),
    (ShadowSerialize, No),
    // 1.0.4, the only verified light revision, declares AxTree Yes, so
    // the worst case across verified revisions is Yes: an unverified
    // override runs role and label locators too.
    (AxTree, Yes),
    (CspEvents, No),
    (Layout, No),
    (Paint, No),
    (MediaEmulation, No),
    (Animations, No),
    (HoverElement, No),
    (PointerCoordinate, No),
    (ScrollCoordinate, No),
    // 1.0.4, the only verified light revision, grants concurrent page
    // targets with per-target event routing, so the worst case across
    // verified revisions is Yes.
    (MultiPageContext, Yes),
    // 1.0.4, the only verified light revision, refuses a second browser
    // context, so the worst case across verified revisions is No.
    (MultiBrowserContext, No),
    (PersistentProfile, No),
    (Extensions, No),
    (ClientCert, No),
    (EvalScript, Yes),
    (TextZoom, No),
    (Popups, No),
]);

/// The conservative set for the full class: every verified revision to
/// date declares every capability, so the worst case is all-yes.
pub const CONSERVATIVE_FULL: Declaration = declare(&[
    (Dom, Yes),
    (Js, Yes),
    (ConsoleEvents, Yes),
    (NetworkEvents, Yes),
    // Every verified full revision declares it.
    (NetworkCounters, Yes),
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
    (SourceBody, Yes),
    (ShadowSerialize, Yes),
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
    (MultiBrowserContext, Yes),
    (PersistentProfile, Yes),
    (Extensions, Yes),
    (ClientCert, Yes),
    // `eval` under the layout tripwire: the read of a layout API inside
    // an eval refuses the step instead of answering faux numbers.
    (EvalScript, Yes),
    (TextZoom, Yes),
    (Popups, Yes),
]);

const _: () = assert!(
    CONSERVATIVE_FULL.all_yes(),
    "the conservative full set is every capability"
);

/// The firefox engine at the pinned build 159.0, over WebDriver BiDi.
/// Every `Yes` is a capability the engine driver implements and the
/// engine spike proved on the pinned build (probe, 2026-11-08):
/// navigation and the DOM reads over browsing contexts and evaluate,
/// input through action sequences (fill and plain clicks are
/// `input-element`; key presses are `keyboard`), and the viewport
/// channel `browsingContext.setViewport`. Everything else stays `No` —
/// recorded absent verification, never assumed: the style and geometry
/// reads, screenshots, the network and console channels, the cookie
/// and storage surfaces, script escape hatches, and every emulation
/// beyond the viewport refuse by name.
pub const FIREFOX: Declaration = declare(&[
    (Dom, Yes),
    (Js, No),
    (ConsoleEvents, No),
    (NetworkEvents, No),
    (NetworkCounters, No),
    (FetchRouting, No),
    (CookieJar, No),
    (InputElement, Yes),
    (Keyboard, Yes),
    (EmulationViewport, Yes),
    (EmulationEnvironment, No),
    (CertIgnore, No),
    (SwBlock, No),
    (SwRegister, No),
    (Downloads, No),
    (SourceBody, No),
    (ShadowSerialize, No),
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
    (MultiBrowserContext, No),
    (PersistentProfile, No),
    (Extensions, No),
    (ClientCert, No),
    (EvalScript, No),
    (TextZoom, No),
    (Popups, No),
]);

/// The webkit engine at the pinned build (the binary's own version
/// channel prints WPE WebKit 2.55.0), over the remote-inspector
/// automation protocol. Every `Yes` is a capability the engine driver
/// implements and the engine spike proved on the pinned build (probe,
/// 2026-11-08): navigation through the browser-level navigate verb and
/// the DOM reads over the tunneled evaluate, input through the
/// page-proxy's input domain, and the viewport channel
/// `Emulation.setDeviceMetricsOverride`. Everything else stays `No`
/// for the same reason as firefox's. Recorded limitation (2026-11-09):
/// the pinned build never commits an https navigation to iana.org
/// (suspected WPE TLS behavior); such workloads need another engine.
pub const WEBKIT: Declaration = declare(&[
    (Dom, Yes),
    (Js, No),
    (ConsoleEvents, No),
    (NetworkEvents, No),
    (NetworkCounters, No),
    (FetchRouting, No),
    (CookieJar, No),
    (InputElement, Yes),
    (Keyboard, Yes),
    (EmulationViewport, Yes),
    (EmulationEnvironment, No),
    (CertIgnore, No),
    (SwBlock, No),
    (SwRegister, No),
    (Downloads, No),
    (SourceBody, No),
    (ShadowSerialize, No),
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
    (MultiBrowserContext, No),
    (PersistentProfile, No),
    (Extensions, No),
    (ClientCert, No),
    (EvalScript, No),
    (TextZoom, No),
    (Popups, No),
]);

/// The conservative firefox set: no firefox revision has a verified
/// entry, so the worst case is the all-No declaration itself.
pub const CONSERVATIVE_FIREFOX: Declaration = FIREFOX;

/// The conservative webkit set: no webkit revision has a verified
/// entry, so the worst case is the all-No declaration itself.
pub const CONSERVATIVE_WEBKIT: Declaration = WEBKIT;

/// The versions the declarations were recorded against. The
/// declaration follows the binary, never the class declared for it: a
/// lightpanda under a full declaration still refuses what only a
/// rendering engine has.
const VERIFIED: &[(&str, Declaration)] = &[
    ("1.0.4", LIGHT),
    ("156.0.8078.73", FULL),
    ("159.0", FIREFOX),
    ("2.55.0", WEBKIT),
];

/// The declaration a verified version was recorded against.
fn recorded(version: &str) -> Option<Declaration> {
    VERIFIED
        .iter()
        .find(|(known, _)| *known == version)
        .map(|(_, declaration)| *declaration)
}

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
    /// The identity of a version the resolution named or an override's
    /// `--version` line carried. Unknown spellings are unverified,
    /// never refused: the run proceeds on the conservative set.
    pub fn of(_class: Class, version: &str) -> Self {
        Self {
            version: version.to_owned(),
            verified: recorded(version).is_some(),
        }
    }

    /// The identity an override's version line names: the first
    /// whitespace token the verification table knows, else the whole
    /// line, unverified. The line a nightly prints is the only channel
    /// that names its revision.
    pub fn from_line(_class: Class, line: &str) -> Self {
        match line
            .split_whitespace()
            .find(|token| recorded(token).is_some())
        {
            Some(token) => Self::of(_class, token),
            None => Self {
                version: line.to_owned(),
                verified: false,
            },
        }
    }

    /// The declaration this identity is allowed to speak for: the one
    /// recorded against its version when it is verified, else the
    /// resolved class's conservative set.
    pub fn declaration(&self, class: Class) -> Declaration {
        recorded(&self.version).unwrap_or(match class {
            Class::Light => CONSERVATIVE_LIGHT,
            _ => CONSERVATIVE_FULL,
        })
    }

    /// The declaration's name, as the launch record prints it: the
    /// binary's own declaration when verified, the class's conservative
    /// set otherwise.
    pub fn declaration_name(&self, class: Class) -> &'static str {
        if !self.verified {
            return match class {
                Class::Light => "conservative-light",
                _ => "conservative-full",
            };
        }
        // The name follows the recorded version, never the value: two
        // engines can carry byte-identical declarations, and only the
        // version they were recorded against tells them apart.
        name_of(&self.version).unwrap_or("full")
    }
}

/// The name a verified version's declaration prints as; one row per
/// `VERIFIED` entry, the pairing the table's own order keeps honest.
fn name_of(version: &str) -> Option<&'static str> {
    match version {
        "1.0.4" => Some("light"),
        "156.0.8078.73" => Some("full"),
        "159.0" => Some("firefox"),
        "2.55.0" => Some("webkit"),
        _ => None,
    }
}
