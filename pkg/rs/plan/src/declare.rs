//! The per-class and per-engine capability declarations. They are
//! data, declared from recorded facts about each backend, never probed
//! at run time; the driver speaks for them, and vet judges documents
//! against them without reaching a browser.

use crate::capability::Capability::*;
use crate::capability::Support::{No, Yes};
use crate::capability::{Declaration, declare};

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
    (EmulationTimezone, Yes),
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
    // `Emulation.setUserAgentOverride` is a method of the vendored
    // protocol; the driver sends it on every page session and every
    // worker target of the context. The drive rows `exec-identity` pin
    // the page and worker answers against a real build and are not yet
    // recorded.
    (Identity, Yes),
    // `--proxy-server` and `--proxy-bypass-list` are chromium's own
    // switches; a proxy's challenge is answered through
    // `Fetch.authRequired` and `Fetch.continueWithAuth`, both in the
    // vendored protocol. The drive rows `exec-proxy` pin them against a
    // real build and are not yet recorded.
    (Proxy, Yes),
]);

const _: () = assert!(FULL.all_yes(), "the full class declares every capability");

/// The light class: lightpanda, as verified at 1.0.7 (the managed
/// default). DOM and script without layout or paint.
pub const LIGHT: Declaration = declare(&[
    (Dom, Yes),
    (Js, Yes),
    (ConsoleEvents, Yes),
    (NetworkEvents, Yes),
    // The counter's events mean what they mean on full (recorded probe,
    // 2026-12-09, lightpanda 1.0.4 and 1.0.7 against chromium
    // 156.0.8078.73, one page with a script, fetches answering 200, 404,
    // gzip and a 302, and a refused port): requestWillBeSent once per
    // request plus once per redirect hop, loadingFailed for the refused
    // one, and loadingFinished.encodedDataLength equal on both classes
    // and to the bytes the server wrote, headers included and the gzip
    // body at its encoded size. The light goto's own status re-fetch is
    // the driver's request and is left out of the count.
    (NetworkCounters, Yes),
    // The driver's router shape (Fetch.enable patterns, requestPaused
    // answered by fail/fulfill/continue) holds at 1.0.4 with exact
    // full-class fidelity, 5/5 per mode (recorded probe, 2026-11-15),
    // superseding the 2026-11-04 "intercepts nothing" record, and again
    // at 1.0.7 (exec-network-light, exec-route-abort-light).
    (FetchRouting, Yes),
    (CookieJar, Yes),
    (InputElement, Yes),
    (Keyboard, Yes),
    (EmulationViewport, Yes),
    // The locale override is accepted but changes no navigator.language,
    // and setScriptExecutionDisabled is refused by name. Recorded
    // against 1.0.4 and not re-probed at 1.0.7, so it stays No.
    (EmulationEnvironment, No),
    // Emulation.setTimezoneOverride changes the zone the page's Intl
    // and Date read when the browser serves with
    // `--cdp-allow-timezone-override`, which the launch of a managed or
    // served build passes; without the flag it is answered and ignored,
    // so the driver refuses the zone on a build launched without it
    // (an override, probed beside its launch). The zone is one per
    // process, so the driver moves it to the current page's own zone
    // whenever a page becomes current, and an empty zone id restores
    // the browser's own (drive rows exec-timezone-light and
    // exec-timezone-full, lightpanda 1.0.7).
    (EmulationTimezone, Yes),
    (CertIgnore, Yes),
    // No ServiceWorker domain exists and navigator.serviceWorker is
    // absent on the verified build: there is nothing to block. Recorded
    // against 1.0.4 and 1.0.7 by the light capability probes.
    (SwBlock, No),
    // navigator.serviceWorker is absent; a registration cannot even be
    // attempted. Recorded against 1.0.4 and 1.0.7 by the light
    // capability probes.
    (SwRegister, No),
    // Browser.setDownloadBehavior lands byte-exact files (recorded
    // probe, 2026-11-15, lightpanda 1.0.4; held at 1.0.7 by
    // exec-download-light), with a declared limitation:
    // the engine emits no CDP download events at all, so completion is
    // observed by polling the sink for the file's appearance and a
    // stable size, and a server Content-Disposition filename wins over
    // the link's `download` attribute (which full honours; without the
    // header the attribute names the file on both classes).
    (Downloads, Yes),
    // Network.getResponseBody answers the main frame's navigation
    // request, found by the loader Page.getFrameTree names, with the
    // body full answers for a UTF-8 document, plain and gzip-encoded
    // (recorded probe, 2026-12-09, lightpanda 1.0.4 and 1.0.7 against
    // chromium 156.0.8078.73). Declared with a limitation the light path
    // enforces: 1.0.4 answers a document of another encoding with its
    // raw bytes where full transcodes them to UTF-8 (1.0.7 transcodes as
    // full does), so on light a declared non-UTF-8 charset, a base64
    // answer or a non-UTF-8 `characterSet` refuses the read by name.
    (SourceBody, Yes),
    // getHTML takes serializableShadowRoots and shadowRoots, and the
    // driver's markup read answers byte for byte what full answers for
    // declarative, scripted and nested open roots and the whole
    // document, a closed root unreached on both (recorded probe,
    // 2026-12-09, lightpanda 1.0.4 and 1.0.7).
    (ShadowSerialize, Yes),
    // queryAXTree answers by node id and marks display:none subtrees
    // ignored, and the cross-class locator comparison passed with zero
    // differences on 2026-11-06 and again on 1.0.4 and 1.0.7: role and
    // label resolve on light.
    (AxTree, Yes),
    // No Log, console or loadingFailed event observes a content-security
    // policy violation on the verified build. Recorded against 1.0.4
    // and 1.0.7 by the light capability probes.
    (CspEvents, No),
    (Layout, No),
    (Paint, No),
    // setEmulatedMedia is dispatched as a no-op.
    (MediaEmulation, No),
    (Animations, No),
    (HoverElement, No),
    (PointerCoordinate, No),
    (ScrollCoordinate, No),
    // 1.0.4 and 1.0.7 grant a second concurrent target in one browser
    // context and route its events per target — console and
    // frameNavigated arrive on the owning session, never crossed
    // (recorded probe, 2026-11-15, held at 1.0.7 by the capability
    // probes and exec-context-jar-light); 1.0.2 refused the second
    // target outright.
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
    // (recorded probe, 2026-11-13, re-recorded against 1.0.4; held at
    // 1.0.7 by exec-popup-light-limit).
    (Popups, No),
    // `Emulation.setUserAgentOverride` on the page session changes
    // navigator.userAgent, navigator.language and the User-Agent and
    // Accept-Language headers of navigation and fetch, and a disposed
    // context takes the override with it (recorded probe, 2026-12-09,
    // lightpanda 1.0.4 and 1.0.7). A user agent naming "Mozilla", in
    // any case, is answered but silently ignored, so vet refuses one
    // under light and the driver reads the page's agent back after every
    // override. No worker target is announced and a dedicated worker's
    // script is never fetched on the verified build, so the identity
    // covers pages alone.
    (Identity, Yes),
    // `serve --http-proxy` routes every page request through the proxy,
    // a 407 surfaces as `Fetch.authRequired` with source "Proxy" and
    // `Fetch.continueWithAuth` answers it, and libcurl's NO_PROXY in the
    // browser's environment sends the bypassed hosts direct (recorded
    // probe, 2026-12-09, lightpanda 1.0.4 and 1.0.7). No recorded
    // probe reached an `https://` proxy (the option is named
    // `--http-proxy`), so vet refuses one under light.
    (Proxy, Yes),
]);

/// The conservative light set: the 1.0.7 declaration with its pending
/// entries floored — every verified light revision's worst case in
/// one. Recompute whenever a revision is verified or retired.
pub const CONSERVATIVE_LIGHT: Declaration = declare(&[
    (Dom, Yes),
    (Js, Yes),
    (ConsoleEvents, Yes),
    (NetworkEvents, Yes),
    // 1.0.7, the only verified light revision, counts network events
    // as full does, so the worst case across verified revisions is Yes.
    (NetworkCounters, Yes),
    // 1.0.7, the only verified light revision, routes fetches in the
    // driver's router shape, so the worst case across verified
    // revisions is Yes.
    (FetchRouting, Yes),
    (CookieJar, Yes),
    (InputElement, Yes),
    (Keyboard, Yes),
    (EmulationViewport, Yes),
    (EmulationEnvironment, No),
    // Only a build whose named identity declares the time zone is
    // launched with the flag that applies it; an unverified build never
    // is, and would answer the override and ignore it.
    (EmulationTimezone, No),
    (CertIgnore, Yes),
    (SwBlock, No),
    (SwRegister, No),
    // 1.0.7, the only verified light revision, lands downloads by
    // polling (no completion events), so the worst case across verified
    // revisions is Yes.
    (Downloads, Yes),
    // 1.0.7, the only verified light revision, reads the source of a
    // UTF-8 document (the light path refuses any other) and serializes
    // open shadow roots as full does, so the worst case across verified
    // revisions is Yes.
    (SourceBody, Yes),
    (ShadowSerialize, Yes),
    // 1.0.7, the only verified light revision, declares AxTree Yes, so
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
    // 1.0.7, the only verified light revision, grants concurrent page
    // targets with per-target event routing, so the worst case across
    // verified revisions is Yes.
    (MultiPageContext, Yes),
    // The light declaration refuses a second browser context (recorded
    // against 1.0.4; never asked of 1.0.7, whose declaration keeps No),
    // so the worst case across verified revisions is No.
    (MultiBrowserContext, No),
    (PersistentProfile, No),
    (Extensions, No),
    (ClientCert, No),
    (EvalScript, Yes),
    (TextZoom, No),
    (Popups, No),
    // 1.0.7, the only verified light revision, applies a page identity
    // and an http proxy with its NO_PROXY bypass (recorded probe,
    // 2026-12-09), so the worst case across verified revisions is Yes;
    // the driver's read-back still fails a build that ignores one.
    (Identity, Yes),
    (Proxy, Yes),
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
    (EmulationTimezone, Yes),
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
    (Identity, Yes),
    (Proxy, Yes),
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
    (EmulationTimezone, No),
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
    (Identity, No),
    (Proxy, No),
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
    (EmulationTimezone, No),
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
    (Identity, No),
    (Proxy, No),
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
/// Each row pairs the version with the name its declaration prints as.
pub const VERIFIED: &[Verified] = &[
    Verified {
        version: "1.0.7",
        name: "light",
        declaration: LIGHT,
    },
    Verified {
        version: "156.0.8078.73",
        name: "full",
        declaration: FULL,
    },
    Verified {
        version: "159.0",
        name: "firefox",
        declaration: FIREFOX,
    },
    Verified {
        version: "2.55.0",
        name: "webkit",
        declaration: WEBKIT,
    },
];

/// One verified build: the version a declaration was recorded
/// against, the name it prints as, and the declaration itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    pub version: &'static str,
    pub name: &'static str,
    pub declaration: Declaration,
}

/// The verified row a version was recorded against.
pub fn verified(version: &str) -> Option<&'static Verified> {
    VERIFIED.iter().find(|row| row.version == version)
}
