//! The browser-class rule and the class-needs table: what each schema
//! node needs from the browser. No `class` means full; light is only
//! declared. The table must cover exactly the schema's nodes, or the
//! build fails.

use webprobe_kdl::types::{ElementState, ExternalMode, FieldKind, GuardMode, ServiceWorkers};
use webprobe_kdl::{DECLARATIONS, Item};

use crate::capability::{Capabilities, Capability};

/// The browser class a run uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Class {
    Light,
    Full,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Class::Light => "light",
            Class::Full => "full",
        }
    }

    /// The class default memory reservation in MiB: a `reserve` below
    /// it is refused. The lease reserves the same figure.
    pub const fn default_mem_mib(self) -> u64 {
        match self {
            Class::Light => 64,
            Class::Full => 640,
        }
    }

    /// The class default CPU reservation in millicores: a `reserve`
    /// below it is refused. The lease reserves the same figure.
    pub const fn default_millicores(self) -> u64 {
        match self {
            Class::Light => 300,
            Class::Full => 1250,
        }
    }
}

/// Where the run's class came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClassSource {
    /// A `class` header.
    Declared,
    /// No `class` header: full.
    Default,
    /// The command line's `--class`: a declaration that may raise a
    /// light document to full, never lower a full one.
    CommandLine,
}

/// What a node needs from the browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Need {
    /// Nothing: host-side, plan-side, or a container whose body decides.
    None,
    /// These capabilities.
    Flags(Capabilities),
    /// A script whose browser-level effects are not statically knowable;
    /// it needs at least these.
    Opaque(Capabilities),
    /// Decided by the form the node is written in.
    Form,
}

const fn one(capability: Capability) -> Capabilities {
    Capabilities::of(&[capability])
}

const DOM: Capabilities = one(Capability::Dom);
const JS: Capabilities = one(Capability::Js);
const DOM_JS: Capabilities = Capabilities::of(&[Capability::Dom, Capability::Js]);
const INPUT_ELEMENT: Capabilities = one(Capability::InputElement);
const KEYBOARD: Capabilities = one(Capability::Keyboard);
const EMULATION_VIEWPORT: Capabilities = one(Capability::EmulationViewport);
const COOKIE_JAR: Capabilities = one(Capability::CookieJar);
const NETWORK_EVENTS: Capabilities = one(Capability::NetworkEvents);
const FETCH_ROUTING: Capabilities = one(Capability::FetchRouting);
const CERT_IGNORE: Capabilities = one(Capability::CertIgnore);
const CONSOLE_EVENTS: Capabilities = one(Capability::ConsoleEvents);
const DOWNLOADS: Capabilities = one(Capability::Downloads);
const SOURCE_BODY: Capabilities = one(Capability::SourceBody);
const SHADOW_SERIALIZE: Capabilities = one(Capability::ShadowSerialize);
const HOVER_ELEMENT: Capabilities = one(Capability::HoverElement);
const POINTER_COORDINATE: Capabilities = one(Capability::PointerCoordinate);
const CLIENT_CERT: Capabilities = one(Capability::ClientCert);
const EVAL_SCRIPT: Capabilities = one(Capability::EvalScript);
const EXTENSIONS: Capabilities = one(Capability::Extensions);
const PERSISTENT_PROFILE: Capabilities = one(Capability::PersistentProfile);
const ANIMATIONS: Capabilities = one(Capability::Animations);
const LAYOUT: Capabilities = one(Capability::Layout);
const PAINT: Capabilities = one(Capability::Paint);
const POPUPS: Capabilities = one(Capability::Popups);
const IDENTITY: Capabilities = one(Capability::Identity);
const PROXY: Capabilities = one(Capability::Proxy);

const NEEDS: &[(&str, Need)] = &[
    // Header and structure.
    ("probe", Need::None),
    ("class", Need::None),
    ("purpose", Need::None),
    ("capture-storage", Need::None),
    ("wait-cap", Need::None),
    ("base", Need::None),
    ("root", Need::None),
    ("guard", Need::Form),
    // The run-wide capture rides the browser's network events; a class
    // or engine that cannot observe them refuses the header.
    ("har", Need::Flags(NETWORK_EVENTS)),
    // The host guard pauses every request for the driver's router to
    // judge: a class or engine that cannot route refuses the header.
    ("allow-hosts", Need::Flags(FETCH_ROUTING)),
    ("timeout", Need::None),
    ("param", Need::None),
    ("serve", Need::None),
    ("reserve", Need::None),
    ("forbid", Need::None),
    ("import", Need::None),
    ("context", Need::None),
    ("close-page", Need::None),
    ("page", Need::None),
    // A popup is a page the opener creates: the backend must announce
    // the target it opened.
    ("popup", Need::Flags(POPUPS)),
    ("fragment", Need::None),
    // Values.
    ("let", Need::None),
    ("set", Need::None),
    ("const-from", Need::None),
    ("read-file", Need::None),
    ("glob", Need::None),
    ("env", Need::None),
    ("secret", Need::None),
    ("provider", Need::None),
    ("input", Need::None),
    // Flow.
    ("group", Need::None),
    ("if", Need::None),
    ("else", Need::None),
    ("each", Need::None),
    ("repeat", Need::None),
    ("until", Need::None),
    ("matrix", Need::None),
    ("axis", Need::None),
    ("include", Need::None),
    ("print", Need::None),
    ("in-frame", Need::Flags(DOM)),
    // Navigation.
    ("goto", Need::Flags(DOM)),
    ("reload", Need::Flags(DOM)),
    ("back", Need::Flags(DOM)),
    ("forward", Need::Flags(DOM)),
    // Interaction.
    ("click", Need::Form),
    ("fill", Need::Flags(INPUT_ELEMENT)),
    ("press", Need::Flags(KEYBOARD)),
    ("hover", Need::Flags(HOVER_ELEMENT)),
    ("focus", Need::Flags(DOM)),
    ("check", Need::Flags(INPUT_ELEMENT)),
    ("uncheck", Need::Flags(INPUT_ELEMENT)),
    ("tap", Need::Flags(POINTER_COORDINATE)),
    ("blur", Need::Flags(DOM)),
    ("scroll", Need::Form),
    ("select", Need::Flags(DOM)),
    ("upload", Need::Flags(DOM)),
    ("mouse-path", Need::Flags(POINTER_COORDINATE)),
    ("wheel", Need::Flags(POINTER_COORDINATE)),
    ("viewport", Need::Flags(EMULATION_VIEWPORT)),
    ("emulate", Need::Form),
    ("remove", Need::Flags(DOM)),
    ("hide", Need::Flags(DOM)),
    ("set-attr", Need::Flags(DOM)),
    ("remove-attr", Need::Flags(DOM)),
    ("clear-cookies", Need::Flags(COOKIE_JAR)),
    ("set-cookie", Need::Flags(COOKIE_JAR)),
    ("load-cookies", Need::Flags(COOKIE_JAR)),
    ("extra-headers", Need::Flags(NETWORK_EVENTS)),
    ("route", Need::Flags(FETCH_ROUTING)),
    ("client-cert", Need::Flags(CLIENT_CERT)),
    ("ignore-https-errors", Need::Flags(CERT_IGNORE)),
    ("identity", Need::Flags(IDENTITY)),
    ("proxy", Need::Flags(PROXY)),
    ("extension", Need::Flags(EXTENSIONS)),
    ("force-extension", Need::Flags(EXTENSIONS)),
    ("persistent-profile", Need::Flags(PERSISTENT_PROFILE)),
    ("service-workers", Need::Form),
    // Waits.
    ("wait", Need::Form),
    ("wait-load", Need::Flags(DOM)),
    ("wait-network-idle", Need::Flags(NETWORK_EVENTS)),
    ("wait-animations-settled", Need::Flags(ANIMATIONS)),
    ("wait-fonts", Need::Flags(DOM)),
    ("wait-url", Need::Flags(DOM)),
    ("wait-text", Need::Flags(DOM)),
    ("wait-at-least", Need::None),
    ("retry-until", Need::None),
    // Reads.
    ("url", Need::Flags(DOM)),
    ("title", Need::Flags(DOM)),
    ("text", Need::Flags(DOM)),
    ("html", Need::Form),
    ("value", Need::Flags(DOM)),
    ("attr", Need::Flags(DOM)),
    ("list", Need::Form),
    ("field", Need::None),
    ("count", Need::Flags(DOM)),
    ("style", Need::Flags(LAYOUT)),
    ("box", Need::Flags(LAYOUT)),
    ("overflow-x", Need::Flags(LAYOUT)),
    ("natural", Need::Flags(PAINT)),
    ("hit-test", Need::Flags(LAYOUT)),
    ("storage", Need::Flags(DOM_JS)),
    ("cookies", Need::Flags(COOKIE_JAR)),
    ("console", Need::Flags(CONSOLE_EVENTS)),
    ("cls", Need::Flags(LAYOUT)),
    ("stability-arm", Need::Flags(LAYOUT)),
    ("stability", Need::Flags(LAYOUT)),
    // Audits: axe reads real geometry (contrast, size) and Lighthouse
    // drives a full rendering browser; neither exists under light.
    ("axe", Need::Flags(LAYOUT)),
    ("lighthouse", Need::Flags(PAINT)),
    // Checks.
    ("expect", Need::None),
    ("expect-all-matches", Need::None),
    ("expect-fields", Need::None),
    ("is", Need::None),
    ("expect-focused", Need::Flags(DOM)),
    ("expect-ordered", Need::None),
    ("expect-same-set", Need::None),
    // Capture.
    ("screenshot", Need::Form),
    ("rect", Need::Flags(PAINT)),
    ("pixels", Need::Flags(PAINT)),
    ("download", Need::Flags(DOWNLOADS)),
    // Network.
    ("http", Need::None),
    ("fetch", Need::None),
    ("header", Need::None),
    ("response", Need::Flags(NETWORK_EVENTS)),
    ("navigation", Need::Flags(NETWORK_EVENTS)),
    ("expect-no-request", Need::Flags(NETWORK_EVENTS)),
    // Escape hatches.
    ("eval", Need::Flags(DOM_JS.union(EVAL_SCRIPT))),
    ("init-script", Need::Opaque(JS)),
    // The provider manifest.
    ("provider-spec", Need::None),
    ("secret-source", Need::None),
];

const fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn marked(name: &str) -> bool {
    let mut i = 0;
    while i < NEEDS.len() {
        if same(NEEDS[i].0, name) {
            return true;
        }
        i += 1;
    }
    false
}

/// The table names exactly the schema's nodes, each once.
const fn total() -> bool {
    let groups = DECLARATIONS.nodes;
    let mut declared = 0;
    let mut g = 0;
    while g < groups.len() {
        let mut n = 0;
        while n < groups[g].len() {
            if !marked(groups[g][n].name) {
                return false;
            }
            declared += 1;
            n += 1;
        }
        g += 1;
    }
    let mut i = 0;
    while i < NEEDS.len() {
        let mut j = i + 1;
        while j < NEEDS.len() {
            if same(NEEDS[i].0, NEEDS[j].0) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    declared == NEEDS.len()
}

const _: () = assert!(
    total(),
    "the class-needs table must name every schema node exactly once"
);

/// A node's entry; an unknown name needs paint, so it is never light.
fn entry(name: &str) -> Need {
    NEEDS
        .iter()
        .find(|(node, _)| *node == name)
        .map_or(Need::Flags(PAINT), |(_, need)| *need)
}

/// Whether the schema declares a node of this name; the other nodes a
/// document may hold are argument lists of the declared node around them.
fn declared(name: &str) -> bool {
    DECLARATIONS
        .nodes
        .iter()
        .flat_map(|group| group.iter())
        .any(|node| node.name == name)
}

/// What one written node needs, its form decided. A name the schema
/// does not declare is an argument list of the node around it and needs
/// nothing itself.
pub(crate) fn needs(name: &str, item: Option<&Item>) -> Need {
    if !declared(name) {
        return Need::None;
    }
    match entry(name) {
        Need::Form => Need::Flags(form(item)),
        other => other,
    }
}

/// What a form-decided node needs from its typed value; a form the
/// table cannot see needs paint.
fn form(item: Option<&Item>) -> Capabilities {
    let plus = |base: Capabilities, extra: Capabilities, when: bool| {
        if when { base.union(extra) } else { base }
    };
    match item {
        Some(Item::Click(click)) => plus(
            INPUT_ELEMENT,
            POINTER_COORDINATE,
            !matches!(click.button, webprobe_kdl::types::Button::Left)
                || click.count.is_some_and(|count| count > 1)
                || click
                    .modifiers
                    .as_ref()
                    .is_some_and(|keys| !keys.is_empty()),
        ),
        Some(Item::Scroll(scroll)) => {
            if scroll.x.is_some() || scroll.y.is_some() {
                one(Capability::ScrollCoordinate)
            } else {
                DOM
            }
        }
        Some(Item::ListRead(list)) => plus(
            DOM,
            LAYOUT,
            list.fields.as_ref().is_some_and(|fields| {
                fields
                    .iter()
                    .any(|field| matches!(field.kind, FieldKind::Style))
            }),
        ),
        Some(Item::HtmlRead(read)) => plus(
            plus(DOM, SOURCE_BODY, read.source),
            SHADOW_SERIALIZE,
            read.shadow,
        ),
        Some(Item::Emulate(emulate)) => {
            let media = plus(
                EMULATION_VIEWPORT,
                one(Capability::MediaEmulation),
                emulate.color_scheme.is_some()
                    || emulate.reduced_motion.is_some()
                    || emulate.media.is_some(),
            );
            let environment = plus(
                media,
                one(Capability::EmulationEnvironment),
                emulate.locale.is_some() || emulate.javascript.is_some(),
            );
            let environment = plus(
                environment,
                one(Capability::EmulationTimezone),
                emulate.timezone.is_some(),
            );
            plus(
                environment,
                one(Capability::TextZoom),
                emulate.text_zoom.is_some(),
            )
        }
        Some(Item::Screenshot(shot)) => plus(
            PAINT,
            ANIMATIONS,
            matches!(
                shot.animations,
                webprobe_kdl::types::ShotAnimations::Disabled
            ),
        ),
        Some(Item::WaitFor(wait)) => {
            if matches!(wait.state, ElementState::Stable) {
                LAYOUT
            } else {
                DOM
            }
        }
        Some(Item::SwPolicy(policy)) => match policy.policy {
            ServiceWorkers::Allow => one(Capability::SwRegister),
            _ => one(Capability::SwBlock),
        },
        // A failing CSP guard cannot be honoured where CSP is not observed.
        Some(Item::Guard(guard)) => {
            let base = plus(
                CONSOLE_EVENTS,
                one(Capability::CspEvents),
                matches!(guard.csp_violation, GuardMode::Fail),
            );
            // `external=block` observes every request through the
            // network events; without them the guard claims what no
            // executor could deliver.
            plus(
                base,
                NETWORK_EVENTS,
                matches!(guard.external, ExternalMode::Block),
            )
        }
        _ => PAINT,
    }
}
