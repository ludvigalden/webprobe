//! The browser-class rule and the per-node class-mark table. No `class`
//! means full; light is only declared. The table must cover exactly the
//! schema's nodes, or the build fails.

use webprobe_kdl::types::{ElementState, FieldKind, GuardMode, ServiceWorkers};
use webprobe_kdl::{DECLARATIONS, Item};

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
}

/// Where the run's class came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClassSource {
    /// A `class` header.
    Declared,
    /// No `class` header: full.
    Default,
}

/// What a node needs from the browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    /// Nothing: host-side, plan-side, or a container whose body decides.
    Neutral,
    /// Runs on the light class.
    Light,
    /// Needs layout, paint, or a rendering browser.
    Full,
    /// A script whose browser-level effects are not statically knowable.
    Opaque,
    /// Decided by the form the node is written in.
    Form,
}

const MARKS: &[(&str, Mark)] = &[
    // Header and structure.
    ("probe", Mark::Neutral),
    ("class", Mark::Neutral),
    ("wait-cap", Mark::Neutral),
    ("base", Mark::Neutral),
    ("root", Mark::Neutral),
    ("guard", Mark::Form),
    ("timeout", Mark::Neutral),
    ("param", Mark::Neutral),
    ("serve", Mark::Neutral),
    ("reserve", Mark::Neutral),
    ("forbid", Mark::Neutral),
    ("import", Mark::Neutral),
    ("context", Mark::Neutral),
    ("close-page", Mark::Neutral),
    ("page", Mark::Neutral),
    ("fragment", Mark::Neutral),
    // Values.
    ("let", Mark::Neutral),
    ("const-from", Mark::Neutral),
    ("read-file", Mark::Neutral),
    ("glob", Mark::Neutral),
    ("env", Mark::Neutral),
    ("provider", Mark::Neutral),
    ("input", Mark::Neutral),
    // Flow.
    ("group", Mark::Neutral),
    ("if", Mark::Neutral),
    ("else", Mark::Neutral),
    ("each", Mark::Neutral),
    ("repeat", Mark::Neutral),
    ("until", Mark::Neutral),
    ("matrix", Mark::Neutral),
    ("axis", Mark::Neutral),
    ("include", Mark::Neutral),
    ("print", Mark::Neutral),
    ("in-frame", Mark::Light),
    // Navigation.
    ("goto", Mark::Light),
    ("reload", Mark::Light),
    ("back", Mark::Light),
    ("forward", Mark::Light),
    // Interaction.
    ("click", Mark::Form),
    ("fill", Mark::Light),
    ("press", Mark::Light),
    ("hover", Mark::Full),
    ("focus", Mark::Light),
    ("check", Mark::Light),
    ("uncheck", Mark::Light),
    ("tap", Mark::Full),
    ("blur", Mark::Light),
    ("scroll", Mark::Form),
    ("select", Mark::Light),
    ("upload", Mark::Light),
    ("mouse-path", Mark::Full),
    ("wheel", Mark::Full),
    ("viewport", Mark::Light),
    ("emulate", Mark::Form),
    ("remove", Mark::Light),
    ("hide", Mark::Light),
    ("set-attr", Mark::Light),
    ("remove-attr", Mark::Light),
    ("clear-cookies", Mark::Light),
    ("set-cookie", Mark::Light),
    ("extra-headers", Mark::Light),
    ("route", Mark::Light),
    ("client-cert", Mark::Full),
    ("ignore-https-errors", Mark::Light),
    ("extension", Mark::Full),
    ("persistent-profile", Mark::Full),
    ("service-workers", Mark::Form),
    // Waits.
    ("wait", Mark::Form),
    ("wait-load", Mark::Light),
    ("wait-network-idle", Mark::Light),
    ("wait-animations-settled", Mark::Full),
    ("wait-fonts", Mark::Light),
    ("wait-url", Mark::Light),
    ("wait-at-least", Mark::Neutral),
    ("retry-until", Mark::Neutral),
    // Reads.
    ("url", Mark::Light),
    ("title", Mark::Light),
    ("text", Mark::Light),
    ("html", Mark::Light),
    ("value", Mark::Light),
    ("attr", Mark::Light),
    ("list", Mark::Form),
    ("field", Mark::Neutral),
    ("count", Mark::Light),
    ("style", Mark::Full),
    ("box", Mark::Full),
    ("overflow-x", Mark::Full),
    ("natural", Mark::Full),
    ("hit-test", Mark::Full),
    ("storage", Mark::Light),
    ("cookies", Mark::Light),
    ("console", Mark::Light),
    ("cls", Mark::Full),
    // Checks.
    ("expect", Mark::Neutral),
    ("expect-fields", Mark::Neutral),
    ("is", Mark::Neutral),
    ("expect-focused", Mark::Light),
    ("expect-ordered", Mark::Neutral),
    ("expect-same-set", Mark::Neutral),
    // Capture.
    ("screenshot", Mark::Full),
    ("rect", Mark::Full),
    ("pixels", Mark::Full),
    ("download", Mark::Light),
    // Network.
    ("http", Mark::Neutral),
    ("header", Mark::Neutral),
    ("response", Mark::Light),
    // Escape hatches.
    ("eval", Mark::Opaque),
    ("init-script", Mark::Opaque),
    // The provider manifest.
    ("provider-spec", Mark::Neutral),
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
    while i < MARKS.len() {
        if same(MARKS[i].0, name) {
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
    while i < MARKS.len() {
        let mut j = i + 1;
        while j < MARKS.len() {
            if same(MARKS[i].0, MARKS[j].0) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    declared == MARKS.len()
}

const _: () = assert!(
    total(),
    "the class-mark table must name every schema node exactly once"
);

/// A node's mark; an unknown name is full, never light.
fn mark(name: &str) -> Mark {
    MARKS
        .iter()
        .find(|(node, _)| *node == name)
        .map_or(Mark::Full, |(_, mark)| *mark)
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

/// What one written node needs, its form decided. `None` for a node
/// that needs nothing of the browser beyond its parent's needs.
pub(crate) fn requirement(name: &str, item: Option<&Item>) -> Option<Mark> {
    if !declared(name) {
        return None;
    }
    let mark = match mark(name) {
        Mark::Form => form(item),
        other => other,
    };
    match mark {
        Mark::Neutral | Mark::Light => None,
        other => Some(other),
    }
}

/// The mark of a form-marked node from its typed value; a form the
/// table cannot see is full.
fn form(item: Option<&Item>) -> Mark {
    let full = |is_full: bool| if is_full { Mark::Full } else { Mark::Light };
    match item {
        Some(Item::Click(click)) => full(
            !matches!(click.button, webprobe_kdl::types::Button::Left)
                || click.count.is_some_and(|count| count > 1)
                || click
                    .modifiers
                    .as_ref()
                    .is_some_and(|keys| !keys.is_empty()),
        ),
        Some(Item::Scroll(scroll)) => full(scroll.x.is_some() || scroll.y.is_some()),
        Some(Item::ListRead(list)) => full(list.fields.as_ref().is_some_and(|fields| {
            fields
                .iter()
                .any(|field| matches!(field.kind, FieldKind::Style))
        })),
        Some(Item::Emulate(emulate)) => full(
            emulate.color_scheme.is_some()
                || emulate.reduced_motion.is_some()
                || emulate.media.is_some(),
        ),
        Some(Item::WaitFor(wait)) => full(matches!(wait.state, ElementState::Stable)),
        Some(Item::SwPolicy(policy)) => full(matches!(policy.policy, ServiceWorkers::Allow)),
        // A failing CSP guard cannot be honoured where CSP is not observed.
        Some(Item::Guard(guard)) => full(matches!(guard.csp_violation, GuardMode::Fail)),
        _ => Mark::Full,
    }
}
